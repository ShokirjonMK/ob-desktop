#!/usr/bin/env python3
"""Bootstrap pinlarini JONLI server zanjiri bilan solishtirish (reliz oldidan, domen yoki sertifikat beruvchi almashganda).

  python3 -I scripts/check_pins_live.py Resources/bootstrap.dev.json

Har https manzil (asosiy base_url + alt_bases) uchun: server yuborgan zanjir (leaf, oraliq, cross-sign) + eng yuqori beruvchining
tizim ishonch omboridagi ildizi (ilova pinni BAHOLANGAN zanjirda tekshiradi: MacNetwork.PinningDelegate, SecTrustCopyCertificateChain).
Kamida bitta pin zanjirda bo'lishi SHART (aks holda ilova `pin_mismatch`, DK-NET-2). Faqat leaf pini mos kelsa ogohlantirish:
Let's Encrypt/Caddy yangilanishda leaf kalitini almashtirishi mumkin.
Chiqish: 0 = hamma yetib borilgan manzil mos; 1 = pin mos emas; 3 = birorta manzil yetib borilmadi (mos kelmaganlar yo'q).
Chop etiladi: manzil, zanjirdagi CN'lar va mos kelgan pin(lar) — bular ochiq ma'lumot, sir yo'q.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from set_dev_base import chain_pins, cn, system_root  # noqa: E402


def targets(boot):
    out = []
    if isinstance(boot.get("base_url"), str) and boot["base_url"].startswith("https://"):
        out.append(("base_url", boot["base_url"], boot.get("pins") or []))
    for i, o in enumerate(boot.get("alt_bases") or []):
        u = o.get("base_url") if isinstance(o, dict) else None
        if isinstance(u, str) and u.startswith("https://"):
            out.append((f"alt_bases[{i}]", u, o.get("tls_pins") or []))
    return out


def evaluate(chain, anchor, pins):
    """chain: [(subject, pin, issuer)] 0 = leaf; anchor: (cn, pin) | None. Natija: (holat, mos CN'lar). holat: ok | leaf_only | mismatch."""
    items = [(cn(s), p) for s, p, _ in chain] + ([anchor] if anchor else [])
    hit = [(i, n) for i, (n, p) in enumerate(items) if p in set(pins)]
    if not hit:
        return "mismatch", []
    if all(i == 0 for i, _ in hit):
        return "leaf_only", [n for _, n in hit]
    return "ok", list(dict.fromkeys(n for _, n in hit))


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        boot = json.load(f)
    rc = 0
    for name, url, pins in targets(boot):
        host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        try:
            chain = chain_pins(host)
        except Exception:
            chain = []
        if not chain:
            print(f"YETIB BORILMADI: {name} {host} (DNS/TLS)")
            rc = rc or 3
            continue
        anchor = system_root(cn(chain[-1][2]))
        state, names = evaluate(chain, anchor, pins)
        path = " > ".join([cn(s) for s, _, _ in chain] + ([f"[tizim] {anchor[0]}"] if anchor else []))
        if state == "mismatch":
            print(f"XATO: {name} {host}: hech bir pin zanjirda yo'q ({path})")
            rc = 1
        elif state == "leaf_only":
            print(f"OGOHLANTIRISH: {name} {host}: faqat leaf pini mos ({path}); CA pinlarini qo'shing")
        else:
            print(f"OK: {name} {host}: mos: {', '.join(names)} ({path})")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
