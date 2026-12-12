#!/usr/bin/env python3
"""bootstrap.json tekshiruvi (build-mac.sh va Linux testi uchun). Qoidalar ObCore bilan BIR XIL:
BaseURL.check + BaseURL.validPins (Rules.swift), BootstrapList.parse (alt_bases), BuildConfig.load (asosiy base/pins).

  python3 -I scripts/check-bootstrap.py <fayl> <prod|dev>

Chiqish kodi 0 = yaroqli, 1 = yaroqsiz (sabab stderr'da, FAQAT indeks/qoida nomi: pin, kalit va url qiymatlari chop etilmaydi), 2 = foydalanish xatosi.
Qoidalar:
  asosiy: base_url BaseURL.check dan o'tadi (prod: faqat https; dev: http ham). https bo'lsa >= 2 yaroqli noyob SPKI pin ("sha256/" + 43 belgi base64url).
          (Ilova xom `pins` sonini sanaydi; skript yaroqli noyob pinlarni sanaydi: biroz qattiqroq, bu atayin.)
  alt_bases: massiv; har element obyekt, base_url BaseURL.check dan o'tadi (prodda http YO'Q); https bo'lsa >= 1 yaroqli pin (tls_pins);
          http faqat dev'da (pinsiz). Noto'g'ri element = butun bootstrap yaroqsiz (Windows Bootstrap.Parse / BootstrapList.parse kabi).
          Takror base_url (asosiy yoki avvalgi) tekshiruvdan KEYIN jim tashlanadi (xato emas; lekin yaroqli bo'lishi shart).
          XOM yozuvlar soni > 4 = butun bootstrap yaroqsiz (spec 3e721c6: takrorlar ham sanaladi; Windows/ObCore bilan bir xil).
"""
import json, re, sys

MAX_ALT = 4
LOOPBACK = ("localhost", "127.0.0.1", "[::1]")
PIN_RE = re.compile(r"sha256/[A-Za-z0-9_-]{43}")
IP4_RE = re.compile(r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])")
HOST_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
URL_RE = re.compile(r"https?://(\[::1\]|[a-z0-9.-]+)(?::([0-9]+))?((?:/[A-Za-z0-9._~-]+){0,4})")
SPECIAL_SUFFIX = re.compile(r".*\.(localhost|local|internal|home\.arpa)")


def check_url(url, prod, allow_http):
    """BaseURL.check (allowed=nil) porti: "ok" yoki xato kodi."""
    if not isinstance(url, str) or len(url.encode("utf-8")) > 300:
        return "not_canonical"
    http = (not prod) and allow_http and url.startswith("http://")
    if not http and not url.startswith("https://"):
        return "not_https"
    m = URL_RE.fullmatch(url)
    if not m:
        return "not_canonical"
    host, port, prefix = m.group(1), m.group(2) or "", m.group(3) or ""
    if port:
        n = int(port) if port.isdigit() else 1 << 62
        if port.startswith("0") or len(port) > 5 or n > 65535 or n == (80 if http else 443):
            return "bad_port"
    if any(seg in (".", "..") for seg in prefix.split("/")):
        return "bad_prefix"
    ip4 = IP4_RE.fullmatch(host) is not None
    if not ip4 and host != "[::1]" and (len(host) > 253 or HOST_RE.fullmatch(host) is None):
        return "not_canonical"
    special = ip4 or host == "[::1]" or "." not in host or SPECIAL_SUFFIX.fullmatch(host) is not None
    if special and not http and (prod or host not in LOOPBACK):
        return "host_forbidden"
    return "ok"


def valid_pins(lst):
    out = []
    for p in lst:
        if isinstance(p, str) and PIN_RE.fullmatch(p) and p not in out:
            out.append(p)
    return out


def check_update(u, profile):
    """CRYPTO-v2 12: `update` = {enabled, roots[{kid,pub}], signers[Team ID]}. ObCore.UpdateConfig.parse bilan bir xil: rol root, bitta kanal,
    pub 32 bayt (b64url), Team ID ^[A-Z0-9]{10}$. profile == "prod" (Store/Release): faqat ShokirjonMK-root-* (MKdev-* dev ROOT rad)."""
    if u is None:
        return []
    if not isinstance(u, dict):
        return ["bootstrap: update obyekt emas"]
    errs, envs = [], set()
    for i, r in enumerate(u.get("roots") or []):
        kid = r.get("kid") if isinstance(r, dict) else None
        if not (isinstance(kid, str) and re.fullmatch(r"(ShokirjonMK|MKdev)-root-[0-9]{4}([0-9]{4})?[a-z]?", kid)):
            errs.append("update.roots[%d]: kid yaroqsiz (rol root bo'lishi shart)" % i); continue
        envs.add("prod" if kid.startswith("ShokirjonMK-") else "dev")
        pub = r.get("pub")
        if not (isinstance(pub, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", pub)):
            errs.append("update.roots[%d]: pub 32 bayt (base64url) emas" % i)
    if len(envs) > 1:
        errs.append("update.roots: prod va dev ROOT aralash")
    if profile == "prod" and "dev" in envs:
        errs.append("update.roots: prod profilda MKdev-* ROOT yo'q")
    for i, t in enumerate(u.get("signers") or []):
        if not (isinstance(t, str) and re.fullmatch(r"[A-Z0-9]{10}", t)):
            errs.append("update.signers[%d]: Team ID emas" % i)
    return errs


def check(j, prod):
    """(errors, warnings). Xabarlarda qiymatlar yo'q."""
    errs, warns = [], []
    if not isinstance(j, dict):
        return ["bootstrap: JSON obyekt emas"], warns
    allow_http = not prod
    ch = j.get("channel")   # CRYPTO-v2 12.2.6: kanal bo'sh bo'lsa ilova kanal tekshiruvi ma'nosiz (prodda matn va bo'sh emas)
    if prod and not (isinstance(ch, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", ch)):
        errs.append("bootstrap: channel (masalan stable) bo'sh yoki yaroqsiz")
    errs += check_update(j.get("update"), j.get("profile"))
    base = j.get("base_url")
    if not isinstance(base, str):
        return ["bootstrap: base_url (matn) yo'q"], warns
    c = check_url(base, prod, allow_http)
    if c != "ok":
        errs.append("bootstrap: base_url yaroqsiz (%s)%s" % (c, "; prodda faqat https" if prod and base.startswith("http://") else ""))
    elif base.startswith("https://"):
        pins = j.get("pins", [])
        n = len(valid_pins(pins)) if isinstance(pins, list) else 0
        if n < 2:
            errs.append("bootstrap: https asosiy base uchun kamida 2 ta yaroqli noyob SPKI pin shart (topildi: %d)" % n)
    seen = {base}
    alt = j.get("alt_bases", [])
    if "alt_bases" in j and not isinstance(alt, list):
        errs.append("bootstrap: alt_bases massiv emas")
        alt = []
    if len(alt) > MAX_ALT:
        errs.append("alt_bases: %d ta xom yozuv; ko'pi bilan %d (ortig'i = bootstrap yaroqsiz)" % (len(alt), MAX_ALT))
    for i, o in enumerate(alt):
        tag = "alt_bases[%d]" % i
        if not isinstance(o, dict):
            errs.append("%s: obyekt emas" % tag); continue
        u = o.get("base_url")
        if not isinstance(u, str):
            errs.append("%s: base_url (matn) yo'q" % tag); continue
        c = check_url(u, prod, allow_http)
        if c != "ok":
            errs.append("%s: base_url yaroqsiz (%s)%s" % (tag, c, "; prodda http taqiqlangan" if prod and u.startswith("http://") else "")); continue
        tp = o.get("tls_pins", [])
        if u.startswith("https://") and not (isinstance(tp, list) and valid_pins(tp)):
            errs.append("%s: https uchun kamida 1 ta yaroqli SPKI pin (tls_pins, 'sha256/' + 43 belgi base64url) shart" % tag); continue
        if u in seen:
            continue  # takror: jim tashlanadi (parser kabi)
        seen.add(u)
    return errs, warns


def main(argv):
    if len(argv) != 3 or argv[2] not in ("prod", "dev"):
        print("foydalanish: check-bootstrap.py <fayl> <prod|dev>", file=sys.stderr); return 2
    try:
        with open(argv[1], "rb") as f:
            j = json.loads(f.read().decode("utf-8"))
    except (OSError, ValueError) as e:
        print("bootstrap o'qilmadi/JSON emas (%s)" % type(e).__name__, file=sys.stderr); return 1
    errs, warns = check(j, argv[2] == "prod")
    for w in warns:
        print("OGOHLANTIRISH: " + w, file=sys.stderr)
    for e in errs:
        print("XATO: " + e, file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
