#!/usr/bin/env python3
"""Dev tunnel bazasini BITTA joyda almashtirish: Resources/bootstrap.dev.json -> alt_bases[0] (Cloudflare tunnel).

1.1.10 demo bosqichi: bootstrap'larda alt_bases YO'Q (backend va Origin faqat https://demo.openbudget.uz). Skript bunda hech narsa yozmaydi (chiqish 1).

  python3 -I scripts/set_dev_base.py https://<yangi-tunnel-host> [--dry-run]
  python3 -I scripts/set_dev_base.py https://<host> --accept-new-pins --root "<ildiz CA nomi>" --root "<zaxira ildiz CA nomi>" [--dry-run]

Bootstrap'dagi boshqa maydonlar (asosiy base_url va pinlar, kalitlar, local_origins, alt_bases[1:] masalan LAN) o'zgarmaydi. Ilova (BuildConfig), --selfcheck, testlar
va field-test.sh manzilni faqat shu fayldan oladi, boshqa joyni tahrirlash kerak emas.

Pinlar (PROTOCOL §2.4 band 6: https alt_bases uchun >= 1 SPKI pin SHART): leaf EMAS, zanjirdagi CA kalitlari (oraliq + ildiz) —
leaf sertifikati aylanishiga chidamli. Yangi host zanjirida joriy CA pinlaridan kamida bittasi bo'lsa, yangi host o'sha CA pinlari bilan yoziladi.
Bo'lmasa (boshqa CA), skript TO'XTAYDI va yangi zanjirni ko'rsatadi (fail-closed). Yangi CA'ga o'tish (masalan nomli tunnel) faqat
--accept-new-pins va kamida IKKITA --root bilan (MAC-JAVOBLAR-2 §5: joriy beruvchi ildiz + zaxira ildiz; bitta oraliq CA'ga bog'lanib qolinmaydi).
Ildizlar macOS tizim ishonch omboridan (SystemRootCertificates.keychain) nomi bo'yicha olinadi; kamida bittasi zanjirga bog'langan bo'lishi shart
(zanjirdagi sertifikatning subject yoki issuer CN'i). Ilova pinni baholangan zanjirda (ildiz ham) tekshiradi (MacNetwork.PinningDelegate).
Natija: scripts/check-bootstrap.py dev qoidasidan o'tmasa fayl o'zgartirilmaydi. Maxfiy qiymat chop etilmaydi (url va pinlar ochiq ma'lumot).
"""
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
BOOT = ROOT / "Resources" / "bootstrap.dev.json"
CHECK = ROOT / "scripts" / "check-bootstrap.py"
DEMO = ROOT / "Resources" / "bootstrap.prod-demo.json"  # 1.1.9: Release (demo domen) namunasi; alt_bases[0] shu bilan birga yangilanadi
URL_RE = re.compile(r"https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)")
ROOTS_KEYCHAIN = "/System/Library/Keychains/SystemRootCertificates.keychain"
ALT_BLOCK = re.compile(r'(\n  "alt_bases": )\[.*?\n  \](,?\n)', re.S)


def spki_pin(pem):
    pub = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=pem, capture_output=True, text=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub.encode(), capture_output=True).stdout
    return "sha256/" + base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("=") if der else None


def cn(dn):
    m = re.search(r"CN\s*=\s*([^,/]+)", dn or "")
    return m.group(1).strip() if m else ""


def system_root(name):
    """Tizim ishonch omboridagi ildiz CA (aniq CN mosligi): (cn, pin) yoki None."""
    out = subprocess.run(["security", "find-certificate", "-a", "-c", name, "-p", ROOTS_KEYCHAIN], capture_output=True, text=True).stdout
    for pem in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S):
        subj = subprocess.run(["openssl", "x509", "-noout", "-subject"], input=pem, capture_output=True, text=True).stdout
        if cn(subj) == name:
            p = spki_pin(pem)
            if p:
                return (name, p)
    return None


def choose_root_pins(chain_names, roots):
    """chain_names: zanjirdagi subject/issuer CN'lar; roots: [(cn, pin)] (tizim ombordan). Natija: (pinlar, xato)."""
    pins = list(dict.fromkeys(p for _, p in roots))
    if len(roots) < 2 or len(pins) < 2:
        return None, "kamida 2 ta turli ildiz kerak (--root, joriy beruvchi + zaxira)"
    if not any(n in chain_names for n, _ in roots):
        return None, "--root ildizlaridan hech biri zanjirga bog'lanmagan"
    return pins, None


def chain_pins(host):
    """Server yuborgan zanjir: [(subject, pin)], 0 = leaf."""
    out = subprocess.run(["openssl", "s_client", "-connect", f"{host}:443", "-servername", host, "-showcerts"],
                         input=b"", capture_output=True, timeout=30).stdout.decode("utf-8", "replace")
    res = []
    for pem in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S):
        subj = subprocess.run(["openssl", "x509", "-noout", "-subject"], input=pem, capture_output=True, text=True).stdout.strip()
        pub = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=pem, capture_output=True, text=True).stdout
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub.encode(), capture_output=True).stdout
        if not der:
            continue
        iss = subprocess.run(["openssl", "x509", "-noout", "-issuer"], input=pem, capture_output=True, text=True).stdout.strip()
        res.append((subj, "sha256/" + base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("="), iss))
    return res


def render_entry(url, pins):
    if not pins:
        return ['    {', f'      "base_url": {json.dumps(url)},', '      "tls_pins": []', '    }']
    lines = ['    {', f'      "base_url": {json.dumps(url)},', '      "tls_pins": [']
    lines += [f'        {json.dumps(p)}' + ("," if i < len(pins) - 1 else "") for i, p in enumerate(pins)]
    return lines + ['      ]', '    }']


def render_alt(url, pins, rest=()):
    """alt_bases[0] = (url, pins); qolgan yozuvlar (`rest`, masalan LAN http zaxira) o'zgarmasdan qayta yoziladi."""
    entries = [render_entry(url, pins)] + [render_entry(o["base_url"], o.get("tls_pins") or []) for o in rest]
    lines = ['[']
    for i, e in enumerate(entries):
        lines += e[:-1] + [e[-1] + ("," if i < len(entries) - 1 else "")]
    return "\n".join(lines + ['  ]'])


def main(argv):
    args, flags, root_names, it = [], set(), [], iter(argv[1:])
    for a in it:
        if a == "--root":
            root_names.append(next(it, ""))
        elif a.startswith("--"):
            flags.add(a)
        else:
            args.append(a)
    if len(args) != 1 or flags - {"--accept-new-pins", "--dry-run"} or any(not n for n in root_names):
        print(__doc__)
        return 2
    url = args[0].rstrip("/")
    m = URL_RE.fullmatch(url)
    if not m:
        print("xato: faqat https://<host> (yo'lsiz, portsiz, kichik harf)")
        return 1
    host = m.group(1)
    text = BOOT.read_text()
    cur = json.loads(text)
    if not cur.get("alt_bases"):
        # 1.1.10 demo bosqichi (egasi qarori): backend faqat https://demo.openbudget.uz, LAN/tunnel alt_bases yo'q. Tunnel qo'shilmaydi.
        print("to'xtatildi: bootstrap.dev.json da alt_bases yo'q (demo bosqichi: faqat demo domen); tunnel qo'shilmaydi")
        return 1
    old_alt = (cur.get("alt_bases") or [{}])[0]
    old_pins = set(old_alt.get("tls_pins") or [])

    chain = chain_pins(host)
    if len(chain) < 2:
        print(f"xato: {host} zanjiri olinmadi (TLS yoki tarmoq)")
        return 1
    ca = [(s, p) for s, p, _ in chain[1:]]
    ca_pins = [p for _, p in ca]
    if old_pins & set(ca_pins):
        pins = [p for p in ca_pins if p in old_pins] + [p for p in ca_pins if p not in old_pins]
        print("CA zanjiri joriy pinlar bilan mos:", ", ".join(s for s, _ in ca))
    elif "--accept-new-pins" in flags:
        roots = []
        for n in root_names:
            r = system_root(n)
            if not r:
                print(f"xato: '{n}' tizim ishonch omborida topilmadi")
                return 1
            roots.append(r)
        names = {cn(s) for s, _, _ in chain} | {cn(i) for _, _, i in chain}
        pins, err = choose_root_pins(names, roots)
        if err:
            print("TO'XTADI:", err)
            return 1
        print("OGOHLANTIRISH: yangi CA — ildiz pinlari qabul qilindi:")
        for n, p in roots:
            print("  ", n, p)
    else:
        print("TO'XTADI: yangi host boshqa CA zanjirida. Tekshirib, --accept-new-pins va kamida 2 ta --root bilan qayta ishga tushiring:")
        for s, _, i in chain:
            print("  ", s, "|", i)
        return 1

    new_text, n = ALT_BLOCK.subn(lambda mm: mm.group(1) + render_alt(url, pins, (cur.get("alt_bases") or [])[1:]) + mm.group(2), text, count=1)
    if n != 1:
        print("xato: bootstrap.dev.json da alt_bases bloki topilmadi (format o'zgargan)")
        return 1
    new = json.loads(new_text)
    for k in cur:
        if k != "alt_bases" and cur[k] != new.get(k):
            print(f"xato: {k} kutilmaganda o'zgardi")
            return 1

    tmp = BOOT.with_suffix(".json.tmp")
    tmp.write_text(new_text)
    chk = subprocess.run([sys.executable, "-I", str(CHECK), str(tmp), "dev"], capture_output=True, text=True)
    if chk.returncode != 0:
        tmp.unlink()
        print("xato: check-bootstrap.py dev rad etdi:", chk.stdout + chk.stderr)
        return 1
    try:
        with urllib.request.urlopen(url + "/api/desktop/v1/time", timeout=10) as r:
            code = r.status
    except Exception as e:
        code = getattr(e, "code", 0)
        if hasattr(e, "close"):
            e.close()
    print(f"GET /api/desktop/v1/time -> {code}")
    if "--dry-run" in flags:
        tmp.unlink()
        print("dry-run: fayl o'zgartirilmadi")
        return 0 if code == 200 else 3
    tmp.replace(BOOT)
    print(f"yangilandi: {BOOT.relative_to(ROOT)} alt_bases[0] = {url}")
    if DEMO.exists():
        dtext = DEMO.read_text()
        drest = (json.loads(dtext).get("alt_bases") or [])[1:]
        dnew, n = ALT_BLOCK.subn(lambda mm: mm.group(1) + render_alt(url, pins, drest) + mm.group(2), dtext, count=1)
        chk = subprocess.run([sys.executable, "-I", str(CHECK), "/dev/stdin", "prod"], input=dnew, capture_output=True, text=True)
        if n != 1 or chk.returncode != 0:
            print(f"xato: {DEMO.name} yangilanmadi (alt_bases bloki yoki prod qoidasi); qo'lda tekshiring")
            return 1
        DEMO.write_text(dnew)
        print(f"yangilandi: {DEMO.relative_to(ROOT)} alt_bases[0] = {url}")
    print("keyingi qadam: bash scripts/build-local.sh && dist/local/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck")
    return 0 if code == 200 else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
