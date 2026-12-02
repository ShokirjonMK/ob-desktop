#!/usr/bin/env python3
"""Dev tunnel bazasini BITTA joyda almashtirish: Resources/bootstrap.dev.json -> alt_bases[0] (Cloudflare tunnel).

  python3 -I scripts/set_dev_base.py https://<yangi-tunnel-host> [--accept-new-pins] [--dry-run]

Bootstrap'dagi boshqa maydonlar (LAN base_url, kalitlar, local_origins) o'zgarmaydi. Ilova (BuildConfig), --selfcheck, testlar
va field-test.sh manzilni faqat shu fayldan oladi, boshqa joyni tahrirlash kerak emas.

Pinlar (PROTOCOL §2.4 band 6: https alt_bases uchun >= 1 SPKI pin SHART): leaf EMAS, zanjirdagi CA kalitlari (oraliq + ildiz) —
leaf sertifikati aylanishiga chidamli. Yangi host zanjirida joriy CA pinlaridan kamida bittasi bo'lsa, yangi host o'sha CA pinlari bilan yoziladi.
Bo'lmasa (boshqa CA), skript TO'XTAYDI va yangi CA pinlarini ko'rsatadi: odam tekshirib, --accept-new-pins bilan qayta ishga tushiradi (fail-closed).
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
URL_RE = re.compile(r"https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)")
ALT_BLOCK = re.compile(r'(\n  "alt_bases": )\[.*?\n  \](,?\n)', re.S)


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
        res.append((subj, "sha256/" + base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")))
    return res


def render_alt(url, pins):
    lines = ['[', '    {', f'      "base_url": {json.dumps(url)},', '      "tls_pins": [']
    lines += [f'        {json.dumps(p)}' + ("," if i < len(pins) - 1 else "") for i, p in enumerate(pins)]
    lines += ['      ]', '    }', '  ]']
    return "\n".join(lines)


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    flags = {a for a in argv[1:] if a.startswith("--")}
    if len(args) != 1 or flags - {"--accept-new-pins", "--dry-run"}:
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
    old_alt = (cur.get("alt_bases") or [{}])[0]
    old_pins = set(old_alt.get("tls_pins") or [])

    chain = chain_pins(host)
    if len(chain) < 2:
        print(f"xato: {host} zanjiri olinmadi (TLS yoki tarmoq)")
        return 1
    ca = [(s, p) for s, p in chain[1:]]
    ca_pins = [p for _, p in ca]
    if old_pins & set(ca_pins):
        pins = [p for p in ca_pins if p in old_pins] + [p for p in ca_pins if p not in old_pins]
        print("CA zanjiri joriy pinlar bilan mos:", ", ".join(s for s, _ in ca))
    elif "--accept-new-pins" in flags:
        pins = ca_pins
        print("OGOHLANTIRISH: yangi CA pinlari qabul qilindi (--accept-new-pins):")
        for s, p in ca:
            print("  ", s, p)
    else:
        print("TO'XTADI: yangi host boshqa CA zanjirida. Tekshirib, --accept-new-pins bilan qayta ishga tushiring:")
        for s, p in ca:
            print("  ", s, p)
        return 1

    new_text, n = ALT_BLOCK.subn(lambda mm: mm.group(1) + render_alt(url, pins) + mm.group(2), text, count=1)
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
        code = urllib.request.urlopen(url + "/api/desktop/v1/time", timeout=10).status
    except Exception as e:
        code = getattr(e, "code", 0)
    print(f"GET /api/desktop/v1/time -> {code}")
    if "--dry-run" in flags:
        tmp.unlink()
        print("dry-run: fayl o'zgartirilmadi")
        return 0
    tmp.replace(BOOT)
    print(f"yangilandi: {BOOT.relative_to(ROOT)} alt_bases[0] = {url}")
    print("keyingi qadam: bash scripts/build-local.sh && dist/local/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck")
    return 0 if code == 200 else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
