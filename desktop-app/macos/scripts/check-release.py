#!/usr/bin/env python3
"""Release/Dev yig'ma sozlamalarini STATIK tekshiradi (Linux'da ishlaydi, Mac kerak emas). Mac'da haqiqiy imzo/notarizatsiyani build-mac.sh tekshiradi
(codesign/spctl/stapler); bu skript esa manba fayllardagi sozlama xatolari (masalan Release'ga development entitlement yoki OB_DEV tushib qolishi)
Mac'da build bo'lishidan OLDIN to'xtatadi.

  python3 -I scripts/check-release.py [--root <macos papkasi>] [Release|Dev|all]     (standart: all)

Chiqish 0 = hammasi joyida, 1 = xato(lar) (stderr: faqat qoida nomi; maxfiy qiymat yo'q), 2 = foydalanish xatosi.

Release qoidalari (server preflight: App Attest `development` muhiti prodda rad etiladi; M2 2026-12-01):
  1. entitlements: com.apple.developer.devicecheck.appattest-environment = production; faqat ruxsat etilgan kalitlar; hardened runtime istisnolari,
     get-task-allow, sandbox YO'Q.
  2. project.yml Release: Developer ID Application, Resources/ObOvoz.entitlements, Resources/Info.plist, bootstrap.prod.json, OB_DEV/DEBUG YO'Q,
     hardened runtime (ENABLE_HARDENED_RUNTIME YES va `--options runtime` + `--timestamp`), qo'lda imzo, base entitlement inject yo'q, -Osize, strip.
  3. Info.plist (Release): NSAppTransportSecurity YO'Q (http/ws faqat Dev'da: Info-Dev.plist), LSUIElement, obvote sxemasi, arm64.
  4. manba: BuildConfig prod'da http base/Origin ruxsat bermaydi (`prod: !dev`, `allowHTTP: dev`); OB_DEV faqat #if OB_DEV ichida; MacNetwork http'ni policy bilan rad etadi.
  5. build-mac.sh: Release'da notarizatsiya MAJBURIY (OB_ALLOW_UNNOTARIZED Release'da ishlamaydi), hardened runtime/Developer ID/Team/entitlement muhiti tekshiruvi,
     bu skriptni chaqirishi.
Dev: appattest-environment = development (server dev muhiti), Developer ID + hardened runtime + notarizatsiya (Dev ham notarizatsiyalanadi).
"""
import os, plistlib, re, sys

ALLOWED_ENT = {"com.apple.developer.devicecheck.appattest-environment", "keychain-access-groups",
               "com.apple.application-identifier", "com.apple.developer.team-identifier"}
FORBIDDEN_ENT_PREFIX = ("com.apple.security.cs.",)
FORBIDDEN_ENT = {"com.apple.security.get-task-allow", "com.apple.security.app-sandbox", "com.apple.security.cs.disable-library-validation",
                 "com.apple.security.cs.allow-jit", "com.apple.security.cs.allow-unsigned-executable-memory",
                 "com.apple.security.cs.allow-dyld-environment-variables", "com.apple.security.cs.disable-executable-page-protection",
                 "com.apple.security.cs.debugger"}
APPATTEST = "com.apple.developer.devicecheck.appattest-environment"


def read(root, rel):
    with open(os.path.join(root, rel), "rb") as f:
        return f.read().decode("utf-8")


def yaml_block(text, path):
    """Minimal indentatsiyali YAML: `path` = ["targets","ObOvoz","settings","configs","Release"] -> shu kalit ostidagi {kalit: qiymat} (faqat skalyar satrlar)."""
    lines = text.split("\n")
    start, indent = 0, -1
    for n, key in enumerate(path):
        found = None
        for i in range(start, len(lines)):
            ln = lines[i]
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            ind = len(ln) - len(ln.lstrip())
            if ind <= indent and i > start:
                break
            if ind > indent and (n > 0 or ind == 0) and ln.strip().rstrip(":") == key and ln.strip().endswith(":"):
                found = (i, ind); break
        if not found:
            return None
        start, indent = found[0] + 1, found[1]
    out = {}
    for ln in lines[start:]:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip())
        if ind <= indent:
            break
        m = re.match(r"\s*([A-Za-z0-9_]+):\s*(.*?)\s*(?:#.*)?$", ln)
        if m and m.group(2) != "":
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out[m.group(1)] = v
    return out


def ents(root, rel):
    try:
        return plistlib.loads(read(root, rel).replace("$(AppIdentifierPrefix)", "TEAMID.").encode("utf-8"))
    except Exception as e:  # noqa
        return None


def check_entitlements(root, rel, expect_env, tag, errs):
    d = ents(root, rel)
    if d is None:
        errs.append("%s: %s o'qilmadi/plist emas" % (tag, rel)); return
    if d.get(APPATTEST) != expect_env:
        errs.append("%s: %s appattest-environment '%s' bo'lishi shart" % (tag, rel, expect_env))
    for k in d:
        if k in FORBIDDEN_ENT or k.startswith(FORBIDDEN_ENT_PREFIX) or k not in ALLOWED_ENT:
            errs.append("%s: %s taqiqlangan/kutilmagan entitlement (%s)" % (tag, rel, k))


def check_config(root, cfg, errs):
    """cfg: Release | Dev"""
    yml = read(root, "project.yml")
    base = yaml_block(yml, ["targets", "ObOvoz", "settings", "base"]) or {}
    top = yaml_block(yml, ["settings", "base"]) or {}
    blk = yaml_block(yml, ["targets", "ObOvoz", "settings", "configs", cfg])
    tag = cfg
    if blk is None:
        errs.append("%s: project.yml da %s bloki yo'q" % (tag, cfg)); return
    if yaml_block(yml, ["configs"]) is None or yaml_block(yml, ["configs"]).get(cfg) != "release":
        errs.append("%s: project.yml `configs: %s` 'release' turida bo'lishi shart (debug emas)" % (tag, cfg))
    eff = dict(base); eff.update(blk)
    # hardened runtime + imzo
    if eff.get("ENABLE_HARDENED_RUNTIME") != "YES":
        errs.append("%s: ENABLE_HARDENED_RUNTIME = YES shart" % tag)
    flags = eff.get("OTHER_CODE_SIGN_FLAGS", "")
    if "--options runtime" not in flags or "--timestamp" not in flags:
        errs.append("%s: OTHER_CODE_SIGN_FLAGS '--timestamp --options runtime' bo'lishi shart" % tag)
    if eff.get("CODE_SIGN_STYLE") != "Manual":
        errs.append("%s: CODE_SIGN_STYLE = Manual shart" % tag)
    if eff.get("CODE_SIGN_IDENTITY") != "Developer ID Application":
        errs.append("%s: CODE_SIGN_IDENTITY = 'Developer ID Application' shart (Apple Development/ad-hoc emas)" % tag)
    if eff.get("CODE_SIGN_INJECT_BASE_ENTITLEMENTS") != "NO":
        errs.append("%s: CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO shart (get-task-allow qo'shilmasin)" % tag)
    if eff.get("ENABLE_APP_SANDBOX") != "NO":
        errs.append("%s: ENABLE_APP_SANDBOX = NO (IOKit/loopback; sandbox'da App Attest isSupported=false)" % tag)
    if not eff.get("PROVISIONING_PROFILE_SPECIFIER"):
        errs.append("%s: PROVISIONING_PROFILE_SPECIFIER yo'q (App Attest entitlement profil bilan keladi)" % tag)
    if eff.get("ARCHS") != "arm64" and top.get("ARCHS") != "arm64":
        errs.append("%s: ARCHS = arm64 shart" % tag)
    if eff.get("SWIFT_OPTIMIZATION_LEVEL") in (None, "-Onone"):
        errs.append("%s: SWIFT_OPTIMIZATION_LEVEL optimallashtirilgan bo'lishi shart" % tag)
    conds = eff.get("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "")
    if cfg == "Release":
        if "OB_DEV" in conds or "DEBUG" in conds:
            errs.append("Release: SWIFT_ACTIVE_COMPILATION_CONDITIONS da OB_DEV/DEBUG bo'lmasligi shart (dev kodi prod'ga tushmasin)")
        if eff.get("INFOPLIST_FILE") != "Resources/Info.plist":
            errs.append("Release: INFOPLIST_FILE = Resources/Info.plist (ATS istisnosiz) shart")
        if eff.get("CODE_SIGN_ENTITLEMENTS") != "Resources/ObOvoz.entitlements":
            errs.append("Release: CODE_SIGN_ENTITLEMENTS = Resources/ObOvoz.entitlements (production App Attest) shart")
        if eff.get("OB_BOOTSTRAP_FILE") != "bootstrap.prod.json":
            errs.append("Release: OB_BOOTSTRAP_FILE = bootstrap.prod.json shart")
        if eff.get("COPY_PHASE_STRIP") != "YES" and (yaml_block(yml, ["settings", "configs", "Release"]) or {}).get("COPY_PHASE_STRIP") != "YES":
            errs.append("Release: COPY_PHASE_STRIP = YES shart")
        check_entitlements(root, "Resources/ObOvoz.entitlements", "production", tag, errs)
    else:
        if "OB_DEV" not in conds:
            errs.append("Dev: SWIFT_ACTIVE_COMPILATION_CONDITIONS da OB_DEV bo'lishi shart")
        if "DEBUG" in conds:
            errs.append("Dev: DEBUG bo'lmasligi shart (Developer ID imzo talabi o'chib qolmasin)")
        if eff.get("CODE_SIGN_ENTITLEMENTS") != "Resources/ObOvoz-Dev.entitlements":
            errs.append("Dev: CODE_SIGN_ENTITLEMENTS = Resources/ObOvoz-Dev.entitlements shart")
        check_entitlements(root, "Resources/ObOvoz-Dev.entitlements", "development", tag, errs)


def check_plist_and_sources(root, errs):
    try:
        info = plistlib.loads(read(root, "Resources/Info.plist").encode("utf-8"))
    except Exception:
        errs.append("Release: Resources/Info.plist o'qilmadi"); return
    if "NSAppTransportSecurity" in info:
        errs.append("Release: Info.plist da NSAppTransportSecurity BO'LMASLIGI shart (http/ws faqat Dev: Info-Dev.plist)")
    if info.get("LSUIElement") is not True:
        errs.append("Release: Info.plist LSUIElement = true shart (faqat menyu satri)")
    schemes = [s for t in info.get("CFBundleURLTypes", []) for s in t.get("CFBundleURLSchemes", [])]
    if "obvote" not in schemes:
        errs.append("Release: Info.plist da obvote sxemasi yo'q")
    if info.get("LSRequiresNativeExecution") is not True:
        errs.append("Release: LSRequiresNativeExecution = true shart (Rosetta yo'q)")
    # manba qoidalari (M5): prodda http yo'q
    bc = read(root, "Sources/ObMac/BuildConfig.swift")
    for needle in ("prod: !dev, allowHTTP: dev, allowHTTPOrigins: dev",):
        if needle not in bc:
            errs.append("manba: BuildConfig.swift da '%s' yo'q (prod'da http base/Origin taqiqi)" % needle)
    mn = read(root, "Sources/ObMac/MacNetwork.swift")
    if mn.count("base.isHTTP && !policy.allowHTTP") < 2:
        errs.append("manba: MacNetwork.swift: http base HTTP VA WebSocket yo'lida policy.allowHTTP bilan rad etilishi shart")
    mm = read(root, "Sources/ObOvozApp/main.swift")
    if not re.search(r"#if OB_DEV\s*\nlet obDevBuild = true\s*\n#else\s*\nlet obDevBuild = false", mm):
        errs.append("manba: main.swift: obDevBuild faqat #if OB_DEV da true bo'lishi shart")
    if "BuildPolicy(allowHTTP: bc.dev)" not in mm:
        errs.append("manba: main.swift: BuildPolicy(allowHTTP: bc.dev) shart")
    ex = read(root, "Resources/bootstrap.prod.json.example")
    if "http://" in ex.replace("https://", ""):
        errs.append("Release: bootstrap.prod.json.example da http:// bo'lmasligi shart")


def check_build_script(root, errs):
    b = read(root, "scripts/build-mac.sh")
    need = [
        ("notarizatsiya majburiy", r'OB_NOTARY_PROFILE shart'),
        ("Release'da OB_ALLOW_UNNOTARIZED ishlamaydi", r'"\$OB_CONFIG" = "Release".{0,200}OB_ALLOW_UNNOTARIZED|OB_ALLOW_UNNOTARIZED.{0,200}"\$OB_CONFIG" = "Release"'),
        ("production App Attest kutiladi", r"EXPECT_ENV=production"),
        ("development faqat Dev", r"EXPECT_ENV=development"),
        ("hardened runtime tekshiruvi", r"flags=\.\*runtime"),
        ("Developer ID imzo tekshiruvi", r"Authority=Developer ID Application"),
        ("Team ID tekshiruvi", r"TeamIdentifier="),
        ("notarytool", r"notarytool submit"),
        ("stapler", r"stapler staple"),
        ("check-release chaqiruvi", r"check-release\.py"),
        ("check-bootstrap chaqiruvi", r"check-bootstrap\.py"),
        ("ATS tekshiruvi (Release)", r"NSAppTransportSecurity"),
    ]
    flat = b.replace("\n", " ")
    for name, rx in need:
        if not re.search(rx, flat):
            errs.append("build-mac.sh: '%s' yo'q" % name)


def check_build_number(root, errs):
    """CFBundleVersion = $(CURRENT_PROJECT_VERSION), musbat butun son, RELEASED-BUILDS.txt dagi har tarqatilgan builddan katta (MAC-JAVOBLAR-2 §4)."""
    m = re.search(r'^\s*CURRENT_PROJECT_VERSION:\s*"?([^"\s]*)"?\s*$', read(root, "project.yml"), re.M)
    cur = m.group(1) if m else ""
    if not re.fullmatch(r"[1-9][0-9]{0,8}", cur):
        errs.append("build: CURRENT_PROJECT_VERSION musbat butun son emas")
        return
    for pl in ("Resources/Info.plist", "Resources/Info-Dev.plist"):
        v = plistlib.loads(read(root, pl).encode()).get("CFBundleVersion")
        if v != "$(CURRENT_PROJECT_VERSION)":
            errs.append("build: %s CFBundleVersion = $(CURRENT_PROJECT_VERSION) emas" % pl)
    p = os.path.join(root, "RELEASED-BUILDS.txt")
    if not os.path.exists(p):
        errs.append("build: RELEASED-BUILDS.txt yo'q")
        return
    prev = 0
    with open(p, encoding="utf-8") as f:
        lines = f.read().splitlines()
    for line in lines:
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        b = t.split()[0]
        if not re.fullmatch(r"[1-9][0-9]{0,8}", b) or int(b) <= prev:
            errs.append("build: RELEASED-BUILDS.txt monoton emas yoki yaroqsiz qator")
            return
        prev = int(b)
    if int(cur) <= prev:
        errs.append("build: CURRENT_PROJECT_VERSION oxirgi tarqatilgan builddan katta emas (monoton oshirilsin)")


def run(root, which="all"):
    errs = []
    check_build_number(root, errs)
    cfgs = ["Release", "Dev"] if which == "all" else [which]
    for c in cfgs:
        check_config(root, c, errs)
    if "Release" in cfgs:
        check_plist_and_sources(root, errs)
    check_build_script(root, errs)
    return errs


def main(argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    args = argv[1:]
    if args[:1] == ["--root"] and len(args) >= 2:
        root = args[1]; args = args[2:]
    which = args[0] if args else "all"
    if which not in ("Release", "Dev", "all") or len(args) > 1:
        print("foydalanish: check-release.py [--root <dir>] [Release|Dev|all]", file=sys.stderr); return 2
    errs = run(root, which)
    for e in errs:
        print("XATO: " + e, file=sys.stderr)
    if not errs:
        print("check-release: OK (%s)" % which)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
