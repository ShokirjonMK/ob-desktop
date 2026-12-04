#!/usr/bin/env python3
"""Imzolangan ObOvoz.app ni STRUKTURAVIY tekshiradi (plistlib; matn grep'i emas). build-dev-signed.sh va build-mac.sh chaqiradi.

  python3 -I scripts/verify_signed_app.py <ObOvoz.app> --identity apple-development --env development     (build-dev-signed.sh)
  python3 -I scripts/verify_signed_app.py <ObOvoz.app> --identity developer-id --env production           (build-mac.sh Release)
  python3 -I scripts/verify_signed_app.py <ObOvoz.app> --identity app-store --env production              (build-appstore.sh, 1.1.10)
  python3 -I scripts/verify_signed_app.py --preflight-release --profile "<profil nomi>" --env production   (build-mac.sh, yig'ishdan oldin)

Tekshiruvlar (har biri aniq sabab bilan; bittasi o'tmasa chiqish 1):
  imzo:        codesign --verify --strict; Identifier = uz.openbudget.desktop; TeamIdentifier = V845339WXU; birinchi Authority =
               "Apple Development: ..." yoki "Developer ID Application: ..."; CodeDirectory flags'da runtime (0x10000) biti.
  entitlement: appattest-environment AYNAN kutilgan satr; keychain-access-groups AYNAN ["V845339WXU.uz.openbudget.desktop"] (bitta element,
               qo'shimcha guruh yoki shu satrni o'z ichiga olgan boshqa qiymat O'TMAYDI); application-identifier = TEAM.BUNDLE;
               team-identifier = TEAM; faqat ruxsat etilgan kalitlar (get-task-allow faqat Apple Development'da, bool).
               app-store: yuqoridagilar MAJBURIY + app-sandbox, network.client, network.server AYNAN true (boshqa sandbox kaliti yo'q).
  profil:      Contents/embedded.provisionprofile (CMS) — jamoa, aniq App ID (wildcard emas), muddati, macOS platformasi, App Attest muhiti,
               keychain guruhi profil ruxsatiga mos, imzolovchi sertifikat profil sertifikatlari ichida, turi (development: qurilmalar ro'yxati
               va shu Mac ichida; Developer ID: ProvisionsAllDevices).
Chop etilmaydi: qurilma UDID, sertifikat tarkibi, kalitlar. Profil nomi va muddati chop etiladi (maxfiy emas).
"""
import datetime
import fnmatch
import glob
import os
import plistlib
import re
import subprocess
import sys
import tempfile

BUNDLE = "uz.openbudget.desktop"
TEAM = "V845339WXU"
APPATTEST = "com.apple.developer.devicecheck.appattest-environment"
KEYCHAIN = "keychain-access-groups"
APP_ID = "com.apple.application-identifier"
TEAM_ID = "com.apple.developer.team-identifier"
GET_TASK = "com.apple.security.get-task-allow"
ALLOWED = {APPATTEST, KEYCHAIN, APP_ID, TEAM_ID}
AUTHORITY = {"apple-development": "Apple Development: ", "developer-id": "Developer ID Application: ", "app-store": "Apple Distribution: "}
# 1.1.10: Mac App Store yig'masi (ObOvoz-AppStore.entitlements bilan bir xil minimal sandbox to'plami)
MAS_SANDBOX = ("com.apple.security.app-sandbox", "com.apple.security.network.client", "com.apple.security.network.server")
RUNTIME_FLAG = 0x10000
PROFILE_DIRS = ("~/Library/Developer/Xcode/UserData/Provisioning Profiles", "~/Library/MobileDevice/Provisioning Profiles")


def parse_codesign_info(text):
    """`codesign -dvv` (stderr) -> {identifier, team, authorities[], flags (int|None)}."""
    info = {"identifier": None, "team": None, "authorities": [], "flags": None}
    for ln in text.splitlines():
        if ln.startswith("Identifier="):
            info["identifier"] = ln[len("Identifier="):]
        elif ln.startswith("TeamIdentifier="):
            info["team"] = ln[len("TeamIdentifier="):]
        elif ln.startswith("Authority="):
            info["authorities"].append(ln[len("Authority="):])
        elif ln.startswith("CodeDirectory "):
            m = re.search(r"\bflags=0x([0-9a-fA-F]+)", ln)
            if m:
                info["flags"] = int(m.group(1), 16)
    return info


def check_signature(info, identity):
    errs = []
    if info["identifier"] != BUNDLE:
        errs.append(f"imzo identifikatori '{info['identifier']}', kutilgan {BUNDLE}")
    if info["team"] != TEAM:
        errs.append(f"TeamIdentifier '{info['team']}', kutilgan {TEAM}")
    want = AUTHORITY[identity]
    first = info["authorities"][0] if info["authorities"] else ""
    if not first.startswith(want):
        errs.append(f"imzolovchi sertifikat '{want.rstrip(': ')}' emas (birinchi Authority: '{first or 'yoq'}')")
    if info["flags"] is None or not info["flags"] & RUNTIME_FLAG:
        errs.append("hardened runtime yo'q (CodeDirectory flags'da runtime biti yo'q)")
    return errs


def check_entitlements(ent, identity, env):
    if not isinstance(ent, dict):
        return ["imzolangan entitlement'lar o'qilmadi (plist dict emas)"]
    errs = []
    v = ent.get(APPATTEST)
    if not isinstance(v, str) or v != env:
        errs.append(f"{APPATTEST} = {v!r}, kutilgan '{env}'")
    want_group = f"{TEAM}.{BUNDLE}"
    g = ent.get(KEYCHAIN)
    if not (isinstance(g, list) and len(g) == 1 and isinstance(g[0], str) and g[0] == want_group):
        errs.append(f"{KEYCHAIN} = {g!r}, kutilgan aynan ['{want_group}']")
    if ent.get(APP_ID) != want_group:
        errs.append(f"{APP_ID} = {ent.get(APP_ID)!r}, kutilgan '{want_group}'")
    if ent.get(TEAM_ID) != TEAM:
        errs.append(f"{TEAM_ID} = {ent.get(TEAM_ID)!r}, kutilgan '{TEAM}'")
    if identity == "app-store":
        for k in MAS_SANDBOX:
            if ent.get(k) is not True:
                errs.append(f"{k} = {ent.get(k)!r}, kutilgan true (App Store sandbox)")
    allowed = ALLOWED | ({GET_TASK} if identity == "apple-development" else set()) | (set(MAS_SANDBOX) if identity == "app-store" else set())
    extra = sorted(set(ent) - allowed)
    if extra:
        errs.append("kutilmagan entitlement(lar): " + ", ".join(extra))
    if GET_TASK in ent and not isinstance(ent[GET_TASK], bool):
        errs.append(f"{GET_TASK} bool emas")
    return errs


def check_profile(profile, identity, env, ent=None, leaf_der=None, device_udid=None, now=None):
    """Provisioning profile (dict, `security cms -D` natijasi). ent: imzolangan entitlement'lar (bo'lsa keychain guruhi solishtiriladi)."""
    if not isinstance(profile, dict):
        return ["provisioning profile yo'q yoki o'qilmadi (Contents/embedded.provisionprofile)"]
    errs = []
    name = profile.get("Name", "?")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if TEAM not in (profile.get("TeamIdentifier") or []):
        errs.append(f"profil '{name}': jamoa {TEAM} emas ({profile.get('TeamIdentifier')})")
    pent = profile.get("Entitlements") or {}
    if pent.get(APP_ID) != f"{TEAM}.{BUNDLE}":
        errs.append(f"profil '{name}': App ID {pent.get(APP_ID)!r}, kutilgan '{TEAM}.{BUNDLE}' (wildcard App ID App Attest'ni bermaydi)")
    exp = profile.get("ExpirationDate")
    if isinstance(exp, datetime.datetime):
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=datetime.timezone.utc)
        if exp <= now:
            errs.append(f"profil '{name}': muddati o'tgan ({exp.date()})")
    else:
        errs.append(f"profil '{name}': ExpirationDate yo'q")
    if "OSX" not in (profile.get("Platform") or []):
        errs.append(f"profil '{name}': macOS (OSX) platformasi uchun emas ({profile.get('Platform')})")
    penv = pent.get(APPATTEST)
    envs = penv if isinstance(penv, list) else [penv]
    if env not in envs:
        errs.append(f"profil '{name}': App Attest capability '{env}' bilan yo'q ({penv!r}); portalda App ID'ga App Attest yoqilib profil yangilansin")
    if ent is not None:
        pats = pent.get(KEYCHAIN) or []
        for grp in ent.get(KEYCHAIN) or []:
            if not any(isinstance(p, str) and fnmatch.fnmatchcase(grp, p) for p in pats):
                errs.append(f"profil '{name}': keychain guruhi '{grp}' profil ruxsatida yo'q ({pats})")
    if leaf_der is not None and leaf_der not in (profile.get("DeveloperCertificates") or []):
        errs.append(f"profil '{name}': imzolovchi sertifikat profil sertifikatlari ichida yo'q (boshqa sertifikat bilan imzolangan)")
    if identity == "apple-development":
        if profile.get("ProvisionsAllDevices"):
            errs.append(f"profil '{name}': Developer ID profili, Apple Development (development) profili kerak")
        devs = profile.get("ProvisionedDevices") or []
        if not devs:
            errs.append(f"profil '{name}': qurilmalar ro'yxati bo'sh (development profili emas)")
        elif device_udid and device_udid not in devs:
            errs.append(f"profil '{name}': shu Mac profil qurilmalari ro'yxatida yo'q (Xcode -allowProvisioningUpdates bilan qayta yig'ing)")
    elif identity == "app-store":
        if profile.get("ProvisionsAllDevices") or profile.get("ProvisionedDevices"):
            errs.append(f"profil '{name}': Mac App Store (distribution) profili emas (ProvisionsAllDevices/ProvisionedDevices bor)")
    else:
        if not profile.get("ProvisionsAllDevices"):
            errs.append(f"profil '{name}': Developer ID profili emas (ProvisionsAllDevices yo'q)")
    return errs


def find_profile(profiles, name):
    """[(path, dict)] ichidan nomi aynan `name` bo'lgan va muddati eng uzog'i."""
    hits = [(p, d) for p, d in profiles if isinstance(d, dict) and d.get("Name") == name]
    if not hits:
        return None
    return max(hits, key=lambda x: x[1].get("ExpirationDate") or datetime.datetime.min)


# --- tizim chaqiruvlari (faqat Mac'da) ---

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, **kw)


def decode_profile(path):
    r = run(["security", "cms", "-D", "-i", path])
    if r.returncode != 0 or not r.stdout:
        return None
    try:
        return plistlib.loads(r.stdout)
    except Exception:
        return None


def signed_entitlements(app):
    for cmd in (["codesign", "-d", "--entitlements", "-", "--xml", app], ["codesign", "-d", "--entitlements", ":-", app]):
        r = run(cmd)
        if r.returncode == 0 and r.stdout.strip():
            try:
                return plistlib.loads(r.stdout)
            except Exception:
                continue
    return None


def leaf_certificate(app):
    with tempfile.TemporaryDirectory() as d:
        pre = os.path.join(d, "c")
        run(["codesign", "-d", f"--extract-certificates={pre}", app])
        try:
            with open(pre + "0", "rb") as f:
                return f.read()
        except OSError:
            return None


def provisioning_udid():
    r = run(["system_profiler", "SPHardwareDataType", "-json"], timeout=60)
    try:
        import json
        hw = json.loads(r.stdout)["SPHardwareDataType"][0]
        return hw.get("provisioning_UDID")
    except Exception:
        return None


def verify_app(app, identity, env):
    if not os.path.isdir(app):
        return [f"{app} topilmadi"]
    r = run(["codesign", "--verify", "--strict", "--deep", app])
    errs = [] if r.returncode == 0 else ["codesign --verify --strict o'tmadi: " + r.stderr.decode("utf-8", "replace").strip()[:300]]
    info = parse_codesign_info(run(["codesign", "-dvv", app]).stderr.decode("utf-8", "replace"))
    errs += check_signature(info, identity)
    ent = signed_entitlements(app)
    errs += check_entitlements(ent, identity, env)
    prof = decode_profile(os.path.join(app, "Contents", "embedded.provisionprofile"))
    udid = provisioning_udid() if identity == "apple-development" else None
    if identity == "apple-development" and not udid:
        print("OGOHLANTIRISH: shu Mac'ning provisioning UDID'i o'qilmadi, qurilma ro'yxati tekshirilmadi", file=sys.stderr)
    leaf = leaf_certificate(app)
    if leaf is None:
        errs.append("imzolovchi sertifikat ajratib olinmadi (codesign --extract-certificates)")
    errs += check_profile(prof, identity, env, ent=ent if isinstance(ent, dict) else None, leaf_der=leaf, device_udid=udid)
    if not errs and isinstance(prof, dict):
        print(f"imzo OK: {BUNDLE}, {TEAM}, {AUTHORITY[identity].rstrip(': ')}, App Attest {env}, hardened runtime; "
              f"profil '{prof.get('Name')}' ({prof.get('ExpirationDate')} gacha)")
    return errs


def installed_profiles():
    out = []
    for d in PROFILE_DIRS:
        for p in glob.glob(os.path.join(os.path.expanduser(d), "*.provisionprofile")):
            out.append((p, decode_profile(p)))
    return out


def preflight_release(profile_name, env, app_cert, pkg_cert):
    """Yig'ishdan OLDIN: Developer ID sertifikatlari keychain'da va nomli profil o'rnatilgan, Developer ID turi, App Attest `env` bilan."""
    errs = []
    ids = run(["security", "find-identity", "-v", "-p", "codesigning"]).stdout.decode("utf-8", "replace")
    if app_cert not in ids:
        errs.append(f"keychain'da '{app_cert}' imzo sertifikati yo'q (Xcode > Settings > Accounts > Manage Certificates yoki .p12 import)")
    allids = run(["security", "find-identity", "-v"]).stdout.decode("utf-8", "replace")
    if pkg_cert not in allids:
        errs.append(f"keychain'da '{pkg_cert}' sertifikati yo'q (.pkg imzosi uchun)")
    hit = find_profile(installed_profiles(), profile_name)
    if not hit:
        errs.append(f"'{profile_name}' nomli provisioning profile o'rnatilmagan (portalda Developer ID profili, App Attest bilan; yuklab ikki marta bosing)")
    else:
        errs += check_profile(hit[1], "developer-id", env)
    return errs


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("app", nargs="?")
    ap.add_argument("--identity", choices=sorted(AUTHORITY))
    ap.add_argument("--env", choices=["development", "production"], required=True)
    ap.add_argument("--preflight-release", action="store_true")
    ap.add_argument("--profile")
    ap.add_argument("--app-cert", default="Developer ID Application")
    ap.add_argument("--pkg-cert", default="Developer ID Installer")
    a = ap.parse_args(argv[1:])
    if a.preflight_release:
        if not a.profile:
            ap.error("--preflight-release uchun --profile kerak")
        errs = preflight_release(a.profile, a.env, a.app_cert, a.pkg_cert)
    else:
        if not a.app or not a.identity:
            ap.error("<app> va --identity kerak")
        errs = verify_app(a.app, a.identity, a.env)
    for e in errs:
        print("XATO:", e, file=sys.stderr)
    if errs:
        print(f"verify_signed_app: {len(errs)} ta xato, yig'ma ishlatilmaydi", file=sys.stderr)
        return 1
    if a.preflight_release:
        print("preflight OK: Developer ID sertifikatlari va profil joyida")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
