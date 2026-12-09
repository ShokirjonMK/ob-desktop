#!/usr/bin/env python3
"""OB desktop protocol v1 - INDEPENDENT vector checker (second implementation of CRYPTO.md / INVENTORY.md).

    python -I desktop-app/spec/tools/check_vectors.py

Re-derives every expected value in spec/test-vectors/*.json without using gen_vectors.mjs code. Needs the
`cryptography` package (RSA-OAEP, AES-CFB, RSA/Ed25519 verify). Exit code 0 = all vectors agree.
"""
import base64
import hashlib
import hmac as _hmac
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidSignature

try:  # AES-CFB lives in "decrepit" since cryptography 43 (TPM 2.0 still mandates CFB for credential protection)
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:  # older cryptography
    CFB = modes.CFB

VEC = Path(__file__).resolve().parent.parent / "test-vectors"
FAIL = []


def check(cond, what):
    if not cond:
        FAIL.append(what)


def load(name):
    return json.loads((VEC / name).read_text(encoding="utf-8"))


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


sha256 = lambda b: hashlib.sha256(b).digest()
hmac256 = lambda k, m: _hmac.new(k, m, hashlib.sha256).digest()

# ------------------------------------------------------------------ OB-CJ1 canonical JSON
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")
MAX_SAFE = 9007199254740991


class CE(Exception):
    pass


def _pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise CE("dup_key")
        seen.add(k)
    return dict(pairs)


def _int(s):
    if s == "-0":
        raise CE("neg_zero")
    v = int(s)
    if abs(v) > MAX_SAFE:
        raise CE("int_range")
    return v


def _float(_s):
    raise CE("float")


def _const(_s):
    raise CE("syntax")


def parse(text):
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_int=_int, parse_float=_float, parse_constant=_const)
    except CE:
        raise
    except ValueError:
        raise CE("syntax")


def canon(v, depth=1):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise CE("int_range")
        return str(v)
    if isinstance(v, float):
        raise CE("float")
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise CE("bad_unicode")
        for ch in v:
            o = ord(ch)
            if o < 0x20 or o == 0x7F or o in (0x2028, 0x2029):
                raise CE("bad_char")
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if depth > 16:
        raise CE("too_deep")
    if isinstance(v, list):
        return "[" + ",".join(canon(x, depth + 1) for x in v) + "]"
    if isinstance(v, dict):
        if not v:
            raise CE("empty_object")
        for k in v:
            if not KEY_RE.match(k):
                raise CE("bad_key")
        return "{" + ",".join('"' + k + '":' + canon(v[k], depth + 1) for k in sorted(v)) + "}"
    raise CE("bad_type")


def M(label, doc):
    return label.encode() + b"\x00" + canon(doc).encode("utf-8")


for c in load("canonical.json")["cases"]:
    try:
        got = canon(parse(c["input"]))
    except CE as e:
        got = {"error": str(e)}
    check(got == c["expect"], f"canonical {c['name']}: {got!r}")
    if isinstance(c["expect"], str):
        check(hashlib.sha256(c["expect"].encode()).hexdigest() == c["expect_sha256"], f"canonical sha {c['name']}")

# ------------------------------------------------------------------ normalisation
SPACE = [(0x0, 0x20), (0x7F, 0xA0), (0x1680, 0x1680), (0x2000, 0x200A), (0x2028, 0x2029), (0x202F, 0x202F), (0x205F, 0x205F), (0x3000, 0x3000), (0xFEFF, 0xFEFF)]
nv = load("normalization.json")
INVALID = set(nv["invalid_values"])
BOGUS = nv["bogus_uuids"]


def n_disp(raw):
    if raw is None:
        return None
    out, pend = [], False
    for ch in str(raw):
        if any(a <= ord(ch) <= b for a, b in SPACE):
            pend = True
            continue
        if pend and out:
            out.append(" ")
        pend = False
        out.append(ch)
    return "".join(out)


def n_text(raw):
    d = n_disp(raw)
    if not d:
        return None
    u = "".join(c.upper() if "a" <= c <= "z" else c for c in d)
    return None if u in INVALID else u


def n_serial(raw):
    u = n_text(raw)
    if u is None:
        return None
    core = re.sub(r"[ \-._:/]", "", u)
    if len(core) < 3 or len(set(core)) == 1:
        return None
    return u


def n_uuid(raw):
    u = n_text(raw)
    if u is None:
        return None
    h = re.sub(r"\}$", "", re.sub(r"^\{", "", u)).replace("-", "")
    if not re.fullmatch(r"[0-9A-F]{32}", h) or set(h) <= {"0"} or set(h) <= {"F"}:
        return None
    f = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
    return None if f in BOGUS else f


def n_mac(raw):
    u = n_text(raw)
    if u is None:
        return None
    h = re.sub(r"[-:. ]", "", u)
    if not re.fullmatch(r"[0-9A-F]{12}", h) or set(h) <= {"0"} or set(h) <= {"F"}:
        return None
    return h


def n_hexid(raw):
    u = n_text(raw)
    if u is None:
        return None
    return u if re.fullmatch(r"[0-9A-F]{32}", u) and set(u) != {"0"} else None


NORM = {"serial": n_serial, "uuid": n_uuid, "mac": n_mac, "hexid": n_hexid}


def fhash(path, typ, raw):
    n = NORM[typ](raw)
    return None if n is None else hashlib.sha256(f"ob-dk-h1|{path}|{n}".encode()).hexdigest()


for c in nv["text_cases"]:
    check(n_text(c["raw"]) == c["text"], f"text {c['raw']!r}")
    check((None if n_text(c["raw"]) is None else n_disp(c["raw"])) == c["display"], f"display {c['raw']!r}")
for c in nv["hash_cases"]:
    check(NORM[c["type"]](c["raw"]) == c["normalized"], f"norm {c['raw']!r}")
    check(fhash(c["path"], c["type"], c["raw"]) == c["hash"], f"hash {c['raw']!r}")

# ------------------------------------------------------------------ raw -> wire, fingerprint
HF = {  # section.field -> (type, path); lists use the same field names for every element
    ("firmware", "smbios_uuid"): ("uuid", "firmware.smbios_uuid"), ("system", "serial"): ("serial", "system.serial"),
    ("board", "serial"): ("serial", "board.serial"), ("cpu", "id"): ("serial", "cpu.id"), ("gpu", "serial"): ("serial", "gpu.serial"),
    ("ram.modules", "serial"): ("serial", "ram.modules.serial"), ("storage", "serial"): ("serial", "storage.serial"),
    ("storage", "wwn"): ("serial", "storage.wwn"), ("network.adapters", "mac"): ("mac", "network.adapters.mac"),
    ("network.adapters", "perm_mac"): ("mac", "network.adapters.perm_mac"), ("displays", "serial"): ("serial", "displays.serial"),
    ("peripherals", "serial"): ("serial", "peripherals.serial"), ("ids", "machine_guid"): ("uuid", "ids.machine_guid"),
    ("ids", "machine_id"): ("hexid", "ids.machine_id"),
}
TEXT = {"platform": {"os_name", "os_version", "os_build", "kernel", "distro_id", "distro_version", "distro_id_like"}, "tpm": {"spec", "manufacturer", "vendor_string", "fw_version"},
        "firmware": {"vendor", "version", "date"}, "system": {"manufacturer", "product", "family"}, "board": {"vendor", "product", "version"},
        "cpu": {"vendor", "model"}, "gpu": {"name"}, "ram.modules": {"slot", "manufacturer", "part"}, "storage": {"bus", "model"},
        "displays": {"manufacturer", "product_code"}, "virt": {"hypervisor_vendor"}}
HEX = {"gpu": {"vendor_id", "device_id", "subsys_id"}, "peripherals": {"class", "vid", "pid"}}


def wire_obj(sec, raw):
    out = {}
    for k, v in raw.items():
        if (sec, k) in HF:
            t, p = HF[(sec, k)]
            out[k + "_h"] = fhash(p, t, v)
        elif k in TEXT.get(sec, ()):
            out[k] = None if n_text(v) is None else n_disp(v)
        elif k in HEX.get(sec, ()):
            out[k] = None if v is None else str(v).lower()
        elif sec == "ram" and k == "modules":
            out[k] = [wire_obj("ram.modules", x) for x in v]
        elif sec == "network" and k in ("adapters", "lan"):
            out[k] = [wire_obj("network." + k, x) for x in v]
        else:
            out[k] = v
    return out


def to_wire(raw):
    w = {"schema": "dk-inv-1", "collected_at": raw["collected_at"]}
    for sec, v in raw.items():
        if sec == "collected_at":
            continue
        w[sec] = [wire_obj(sec, x) for x in v] if isinstance(v, list) else wire_obj(sec, v)
    return w


g = lambda o, k: None if o is None else o.get(k)
tx = lambda x: None if x is None else n_text(x)
sc = lambda a: None if all(x is None for x in a) else a
sortc = lambda lst: sorted(lst, key=lambda x: canon(x).encode())


def lan_prefix(ip):
    m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", ip)
    if m:
        return f"{int(m[1])}.{int(m[2])}.{int(m[3])}.0/24"
    import ipaddress
    try:
        a = ipaddress.IPv6Address(ip)
    except ValueError:
        return None
    gs = a.exploded.split(":")[:4]
    return ":".join(format(int(x, 16), "x") for x in gs) + "::/64"


def proj(w):
    s, f, p, t, st = w.get("system"), w.get("firmware"), w.get("platform"), w.get("tpm"), w.get("storage")
    net = w.get("network")
    P = {
        "manufacturer": sc([tx(g(s, "manufacturer"))]) if s else None,
        "model": sc([tx(g(s, "product"))]) if s else None,
        "board": sc([tx(g(w.get("board"), "vendor")), tx(g(w.get("board"), "product")), g(w.get("board"), "serial_h")]) if w.get("board") else None,
        "serial": sc([g(f, "smbios_uuid_h"), g(s, "serial_h")]),
        "cpu": sortc([[tx(c.get("vendor")), tx(c.get("model")), c.get("family"), c.get("model_id"), c.get("stepping"), c.get("cores"), c.get("threads"), c.get("id_h")] for c in w["cpu"]]) if "cpu" in w else None,
        "os": sc([g(p, "os"), g(p, "arch")]) if p else None,
        "tpm_mfr": sc([tx(g(t, "manufacturer")), g(t, "kind")]) if t else None,
        "ram": [w["ram"].get("total_mb"), None if "modules" not in w["ram"] else sortc([[tx(m.get("slot")), tx(m.get("manufacturer")), tx(m.get("part")), m.get("size_mb"), m.get("serial_h")] for m in w["ram"]["modules"]])] if "ram" in w else None,
        "gpu": sortc([[x.get("vendor_id"), x.get("device_id"), x.get("subsys_id"), x.get("serial_h")] for x in w["gpu"]]) if "gpu" in w else None,
        "disk": sortc([[tx(d.get("model")), d.get("serial_h"), d.get("type"), d.get("size_gb")] for d in st if d.get("system") is not True and d.get("type") != "usb"]) if st is not None else None,
        "screen": sortc([[tx(d.get("manufacturer")), tx(d.get("product_code")), d.get("serial_h"), d.get("internal")] for d in w["displays"]]) if "displays" in w else None,
        "usb": sortc([[x.get("bus"), x.get("vid"), x.get("pid"), x.get("serial_h")] for x in w["peripherals"]]) if "peripherals" in w else None,
        "net": sortc([[a.get("kind"), a.get("perm_mac_h") if a.get("perm_mac_h") is not None else a.get("mac_h")] for a in net["adapters"] if a.get("virtual") is not True]) if net and "adapters" in net else None,
        "bios": sc([tx(g(f, "vendor")), tx(g(f, "version")), tx(g(f, "date"))]) if f else None,
        "os_build": sc([tx(g(p, "os_version")), tx(g(p, "os_build"))]) if p else None,
        "tpm_fw": sc([tx(g(t, "fw_version"))]) if t else None,
        "lan": sortc([[lan_prefix(str(x["ip"]))] for x in net["lan"]]) if net and "lan" in net else None,
        "virt": sc([g(w.get("virt"), k) if k != "hypervisor_vendor" else tx(g(w.get("virt"), k)) for k in ("hypervisor_bit", "hypervisor_vendor", "vm_vendor_class", "container", "wsl", "emulation")]) if "virt" in w else None,
        "remote": sc([g(w.get("virt"), "remote_session")]) if "virt" in w else None,
        "machine_id": sc([g(w.get("ids"), "machine_guid_h"), g(w.get("ids"), "machine_id_h")]) if "ids" in w else None,
        "secure_boot": sc([g(f, "uefi"), g(f, "secure_boot")]) if f else None,
    }
    if st is None:
        P["sysdisk"] = None
    else:
        sd = [d for d in st if d.get("system") is True]
        P["sysdisk"] = [tx(sd[0].get("model")), sd[0].get("serial_h"), sd[0].get("type")] if len(sd) == 1 else None
    return P


fpv = load("fingerprint.json")
NAMES = sorted(proj({"schema": "x"}).keys())
check(NAMES == fpv["component_names"], "component names")
for c in fpv["cases"]:
    w = to_wire(c["raw"])
    check(w == c["wire"], f"wire {c['name']}")
    check(hashlib.sha256(canon(w).encode()).hexdigest() == c["wire_canonical_sha256"], f"wire sha {c['name']}")
    P = proj(w)
    comps = {n: None if P[n] is None else hashlib.sha256(M("ob.dk.fp.v1", {"c": n, "v": P[n]})).hexdigest() for n in NAMES}
    for n in NAMES:
        check(P[n] == c["projections"][n], f"projection {c['name']}.{n}: {P[n]!r}")
        check(comps[n] == c["components"][n], f"component {c['name']}.{n}")
    agg = lambda tag, names: hashlib.sha256(M("ob.dk.fp.v1", {"c": tag, "v": [[n, comps[n]] for n in sorted(names)]})).hexdigest()
    check(agg("_all", NAMES) == c["fp_all"], f"fp_all {c['name']}")
    check(agg("_hard", fpv["default_hard"]) == c["fp_hard"], f"fp_hard {c['name']}")

# ------------------------------------------------------------------ drift
for c in load("drift.json")["cases"]:
    pol, o, nw = c["policy"], c["old_components"], c["new_components"]
    hard, soft = pol.get("hard", fpv["default_hard"]), pol.get("soft", fpv["default_soft"])
    r = {"hard": [], "soft": [], "signal": []}
    for n in sorted(set(o) | set(nw)):
        a, b = o.get(n), nw.get(n)
        if a == b:
            continue
        if n in hard:
            if a is not None and b is not None:
                r["hard"].append(n)
            elif a is not None:
                r["soft" if pol.get("hard_missing") == "soft" else "hard"].append(n)
            else:
                r["soft"].append(n)
        elif n in soft:
            r["soft"].append(n)
        else:
            r["signal"].append(n)
    if r["hard"]:
        v, why = ("quarantine" if pol.get("hard_action", "quarantine") == "quarantine" else "flag"), "hard_drift"
    elif r["soft"]:
        burst = pol.get("soft_burst", 3)
        v, why = ("quarantine", "soft_burst") if burst > 0 and pol.get("prior_soft_24h", 0) + len(r["soft"]) > burst else ("flag", "soft_drift")
    elif r["signal"]:
        v, why = "note", "signal"
    else:
        v, why = "none", None
    check({**r, "verdict": v, "reason": why} == c["expect"], f"drift {c['name']}")

# ------------------------------------------------------------------ registry number
rv = load("reg_number.json")
K = bytes.fromhex(rv["k_device_hex_TEST_ONLY"])
A = rv["alphabet"]


def regno(dev):
    n = int(hmac256(K, ("regno|" + dev).encode()).hex()[:10], 16)
    sym = [(n >> (5 * i)) & 31 for i in range(7, -1, -1)]
    body = "".join(A[v] for v in sym)
    return f"OB-{body[:4]}-{body[4:]}-{A[sum(v * (i + 1) for i, v in enumerate(sym)) % 32]}"


def reg_valid(s):
    m = re.fullmatch(r"OB-([0-9A-HJKMNP-TV-Z]{4})-([0-9A-HJKMNP-TV-Z]{4})-([0-9A-HJKMNP-TV-Z])", s)
    if not m:
        return False
    sym = [A.index(ch) for ch in m[1] + m[2]]
    return A[sum(v * (i + 1) for i, v in enumerate(sym)) % 32] == m[3]


for c in rv["cases"]:
    fp = hmac256(K, ("reg1|desktop|" + c["ek_hash"]).encode()).hex()
    check(fp == c["fingerprint"] and fp[:32] == c["device_id"] and regno(fp[:32]) == c["reg_number"], f"regno {c['name']}")
for c in rv["validity"]:
    check(reg_valid(c["reg_number"]) == c["valid"], f"reg validity {c['reg_number']}")

# ------------------------------------------------------------------ keys, TPM structures
keys = load("keys.json")


def priv_from_jwk(j):
    i = lambda k: int.from_bytes(b64u_dec(j[k]), "big")
    pub = rsa.RSAPublicNumbers(i("e"), i("n"))
    return rsa.RSAPrivateNumbers(i("p"), i("q"), i("d"), i("dp"), i("dq"), i("qi"), pub).private_key()


def pub_from_n(nbytes):
    return rsa.RSAPublicNumbers(65537, int.from_bytes(nbytes, "big")).public_key()


def parse_tpmt(b):
    o = 0

    def r(n):
        nonlocal o
        v = b[o:o + n]
        o += n
        return v
    t = {"type": int.from_bytes(r(2), "big"), "nameAlg": int.from_bytes(r(2), "big"), "attrs": int.from_bytes(r(4), "big")}
    t["policy"] = r(int.from_bytes(r(2), "big"))
    t["sym"] = int.from_bytes(r(2), "big")
    if t["sym"] != 0x10:
        t["symBits"], t["symMode"] = int.from_bytes(r(2), "big"), int.from_bytes(r(2), "big")
    t["scheme"] = int.from_bytes(r(2), "big")
    if t["scheme"] != 0x10:
        t["schemeHash"] = int.from_bytes(r(2), "big")
    t["keyBits"], t["exponent"] = int.from_bytes(r(2), "big"), int.from_bytes(r(4), "big")
    t["n"] = r(int.from_bytes(r(2), "big"))
    assert o == len(b)
    return t


for role in ("ek", "ak", "dsk"):
    k = keys[role]
    tp = b64u_dec(k["tpmt_public_b64u"])
    t = parse_tpmt(tp)
    check(t["n"].hex() == k["n_hex"], f"{role} modulus")
    check(("000b" + hashlib.sha256(tp).hexdigest()) == k["tpm_name_hex"], f"{role} name")
    rule = keys["attr_rules"][role]
    req, forb = int(rule["required"], 16), int(rule["forbidden"], 16)
    check(t["attrs"] & req == req and t["attrs"] & forb == 0, f"{role} attribute rules")
    der = priv_from_jwk(k["private_jwk_TEST_ONLY"]).public_key().public_bytes(
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).Encoding.DER,
        __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).PublicFormat.SubjectPublicKeyInfo)
    check(b64u(der) == k["spki_der_b64u"] and hashlib.sha256(der).hexdigest() == k["key_hash"], f"{role} spki")
ek_t = parse_tpmt(b64u_dec(keys["ek"]["tpmt_public_b64u"]))
check(ek_t["policy"].hex() == keys["ek_policy_hex"] and ek_t["sym"] == 6 and ek_t["symBits"] == 128 and ek_t["symMode"] == 0x43, "ek template L-1")

# ------------------------------------------------------------------ credential activation
cv = load("credential.json")
inp = cv["inputs"]


def kdfa(key, label, cu, cv_, bits):
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += hmac256(key, i.to_bytes(4, "big") + label.encode() + b"\x00" + cu + cv_ + bits.to_bytes(4, "big"))
        i += 1
    return out[:bits // 8]


ak_name = bytes.fromhex(inp["ak_name_hex"])
check(ak_name.hex() == keys["ak"]["tpm_name_hex"], "credential ak name")
seed, secret = bytes.fromhex(inp["seed_hex"]), bytes.fromhex(inp["secret_hex"])
ek_priv = priv_from_jwk(keys["ek"]["private_jwk_TEST_ONLY"])
es = bytes.fromhex(cv["expect"]["encrypted_secret_hex"])
check(int.from_bytes(es[:2], "big") == len(es) - 2 == 256, "encrypted secret TPM2B")
rec = ek_priv.decrypt(es[2:], padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"IDENTITY\x00"))
check(rec == seed, "OAEP decrypts to the seed")
sym = kdfa(seed, "STORAGE", ak_name, b"", 128)
hk = kdfa(seed, "INTEGRITY", b"", b"", 256)
check(sym.hex() == cv["intermediate"]["sym_key_hex"] and hk.hex() == cv["intermediate"]["hmac_key_hex"], "KDFa")
enc = Cipher(algorithms.AES(sym), CFB(b"\x00" * 16)).encryptor()
enc_id = enc.update(len(secret).to_bytes(2, "big") + secret) + enc.finalize()
outer = hmac256(hk, enc_id + ak_name)
blob = (2 + 32 + len(enc_id)).to_bytes(2, "big") + (32).to_bytes(2, "big") + outer + enc_id
check(enc_id.hex() == cv["intermediate"]["enc_identity_hex"] and outer.hex() == cv["intermediate"]["outer_hmac_hex"], "encIdentity/outerHMAC")
check(blob.hex() == cv["expect"]["credential_blob_hex"] and b64u(blob) == cv["expect"]["credential_blob_b64u"], "credential blob")
check(b64u(es) == cv["expect"]["encrypted_secret_b64u"], "encrypted secret b64u")
bad = bytes.fromhex(cv["negative"]["activation_with_other_name_hex"])
check(hmac256(hk, enc_id + bad) != outer, "activation with other name fails integrity")

# ------------------------------------------------------------------ signatures
sv = load("signatures.json")
dsk_pub = pub_from_n(bytes.fromhex(keys["dsk"]["n_hex"]))
ed_pub = Ed25519PublicKey.from_public_bytes(b64u_dec(keys["server_ed25519"]["public_raw_b64u"]))


def verify(alg, label, frame):
    doc = {k: v for k, v in frame.items() if k != "sig"}
    msg, sig = M(label, doc), b64u_dec(frame["sig"])
    try:
        if alg == "rs256":
            dsk_pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
        else:
            ed_pub.verify(sig, msg)
        return "ok"
    except InvalidSignature:
        return "bad_signature"


for c in sv["cases"]:
    msg = M(c["label"], c["doc"])
    check(msg.hex() == c["message_hex"] and canon(c["doc"]) == c["canonical"], f"message {c['name']}")
    check(verify(c["alg"], c["label"], c["frame"]) == "ok", f"signature {c['name']}")
    if c["alg"] == "rs256":  # PKCS#1 v1.5 is deterministic: re-sign with the test private key
        s = priv_from_jwk(keys["dsk"]["private_jwk_TEST_ONLY"]).sign(msg, padding.PKCS1v15(), hashes.SHA256())
        check(b64u(s) == c["sig_b64u"], f"resign {c['name']}")
for c in sv["negative"]:
    check(verify(c["alg"], c["label"], c["frame"]) == c["expect"], f"negative {c['name']}")

# ------------------------------------------------------------------ config seq rule (CRYPTO.md 8.2, 2026-12-02)
cs = load("config-seq.json")


def cfg_decide(held, new):
    if new["seq"] < held["seq"]:
        return "stale_seq"
    if new["seq"] > held["seq"]:
        return "accept"
    if canon(new) == canon(held):
        return "accept"
    if canon(new["settings"]) != canon(held["settings"]):
        return "seq_conflict"
    return "accept" if new["issued_at"] > held["issued_at"] else "stale_seq"


check(verify("ed25519", cs["label"], cs["held"]) == "ok", "config seq: held signature")
held_doc = {k: v for k, v in cs["held"].items() if k != "sig"}
check(len(cs["cases"]) == 6, "config seq: six cases")
for c in cs["cases"]:
    check(verify("ed25519", cs["label"], c["frame"]) == "ok", f"config seq signature {c['name']}")
    doc = {k: v for k, v in c["frame"].items() if k != "sig"}
    got = cfg_decide(held_doc, doc)
    check(got == c["expect"], f"config seq {c['name']}: {got}")
    check((c["expires_at_after"] == doc["expires_at"]) if got == "accept" else c["expires_at_after"] is None, f"config seq expires {c['name']}")

# ------------------------------------------------------------------ attestation
av = load("attestation.json")
ak_t = parse_tpmt(b64u_dec(av["ak_tpmt_public_b64u"]))
ak_pub = pub_from_n(ak_t["n"])


def parse_attest(b):
    o = 0

    def r(n):
        nonlocal o
        if o + n > len(b):
            raise ValueError("short")
        v = b[o:o + n]
        o += n
        return v
    i = lambda n: int.from_bytes(r(n), "big")
    a = {"magic": i(4), "type": i(2)}
    a["signer"] = r(i(2))
    a["extra"] = r(i(2))
    a["clock"], a["reset"], a["restart"], a["safe"], a["fw"] = i(8), i(4), i(4), i(1), i(8)
    if a["type"] == 0x8018:
        sels = []
        for _ in range(i(4)):
            h, sz = i(2), i(1)
            m = r(sz)
            sels.append((h, [p for p in range(sz * 8) if m[p >> 3] & (1 << (p & 7))]))
        a["sels"], a["digest"] = sels, r(i(2))
    elif a["type"] == 0x8017:
        a["name"], a["qname"] = r(i(2)), r(i(2))
    if o != len(b):
        raise ValueError("trailing")
    return a


def vsig(attest, sig):
    try:
        ak_pub.verify(sig, attest, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


reg_extra = hashlib.sha256(M(av["reg_binding_label"], av["reg_binding_doc"])).hexdigest()
check(reg_extra == av["reg_extra_hex"], "reg extra")
check(hashlib.sha256(M(av["certify_label"], av["certify_doc"])).hexdigest() == av["certify_extra_hex"], "certify extra")
vote_case = next(c for c in sv["cases"] if c["name"] == "vote_intent")
check(hashlib.sha256(M("ob.dk.vote.v1", vote_case["doc"])).hexdigest() == av["vote_extra_hex"], "vote extra")
for q in av["quotes"]:
    at, sg = b64u_dec(q["attest_b64u"]), b64u_dec(q["sig_b64u"])
    if not vsig(at, sg):
        got = "bad_signature"
    else:
        try:
            a = parse_attest(at)
            if a["magic"] != 0xFF544347:
                got = "bad_magic"
            elif a["type"] != 0x8018:
                got = "bad_type"
            elif a["extra"].hex() != q["expected_extra_hex"]:
                got = "nonce_mismatch"
            elif len(a["sels"]) != 1 or a["sels"][0][0] != 0x000B:
                got = "pcr_bank"
            elif a["sels"][0][1] != sorted(av["required_pcrs"]):
                got = "pcr_selection"
            elif hashlib.sha256(b"".join(bytes.fromhex(q["pcrs"][str(p)]) for p in a["sels"][0][1])).digest() != a["digest"]:
                got = "pcr_digest"
            else:
                got = "ok"
        except ValueError:
            got = "bad_structure"
    check(got == q["expect"], f"quote {q['name']}: {got}")
dsk_rule = keys["attr_rules"]["dsk"]
for q in av["certify"]:
    at, sg = b64u_dec(q["attest_b64u"]), b64u_dec(q["sig_b64u"])
    subj = b64u_dec(q["subject_tpmt_public_b64u"])
    if not vsig(at, sg):
        got = "bad_signature"
    else:
        a = parse_attest(at)
        if a["type"] != 0x8017:
            got = "bad_type"
        elif a["extra"].hex() != q["expected_extra_hex"]:
            got = "nonce_mismatch"
        elif a["name"] != b"\x00\x0b" + hashlib.sha256(subj).digest():
            got = "name_mismatch"
        else:
            st = parse_tpmt(subj)["attrs"]
            got = "ok" if st & int(dsk_rule["required"], 16) == int(dsk_rule["required"], 16) and st & int(dsk_rule["forbidden"], 16) == 0 else "dsk_attributes"
    check(got == q["expect"], f"certify {q['name']}: {got}")

# ------------------------------------------------------------------ misc
mv = load("misc.json")
for c in mv["version_compare"]:
    def pv(v):
        m = re.fullmatch(r"(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})", v)
        if not m:
            raise ValueError
        return tuple(map(int, m.groups()))
    try:
        x, y = pv(c["a"]), pv(c["b"])
        got = (x > y) - (x < y)
    except ValueError:
        got = "bad_version"
    check(got == c["expect"], f"version {c}")
def vpol(policies, app):  # PROTOCOL.md 4.2: most specific row, force_update = latest is the minimum, verdict order
    pick = lambda d: next((p for p in policies if (p["os"], p["arch"], p["channel"], p["distro"]) == (app["os"], app["arch"], app["channel"], d)), None)
    pol = (pick(app["distro"]) if app["os"] == "linux" and app["distro"] else None) or pick("*")
    if pol is None:
        return {"verdict": "unsupported", "error": "os_unsupported", "policy": None, "min_version": None}
    pv = lambda v: tuple(map(int, re.fullmatch(r"(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})", v).groups()))
    eff = pol["latest"] if pol["force_update"] and pv(pol["latest"]) > pv(pol["min_version"]) else pol["min_version"]
    key = "/".join([pol["os"], pol["arch"], pol["channel"], pol["distro"]])
    if not re.fullmatch(r"(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})", app["version"]):
        return {"verdict": "bad_version", "error": "bad_request", "policy": key, "min_version": eff}
    if app["version"] in pol["blocked_versions"]:
        return {"verdict": "blocked", "error": "app_version_blocked", "policy": key, "min_version": eff}
    if pv(app["version"]) < pv(eff):
        return {"verdict": "outdated", "error": "app_outdated", "policy": key, "min_version": eff}
    if pv(app["version"]) < pv(pol["recommended_version"]):
        return {"verdict": "update_available", "error": None, "policy": key, "min_version": eff}
    return {"verdict": "ok", "error": None, "policy": key, "min_version": eff}


for c in mv.get("version_policy", []):
    check(vpol(c["policies"], c["app"]) == c["expect"], f"version policy {c['app']}")
for c in mv["clock_skew"]:
    check((abs(c["ts"] - c["now"]) <= c["skew_s"] * 1000) == c["ok"], f"skew {c}")
for c in mv["local_origin"]:
    check((isinstance(c["origin"], str) and c["origin"] in c["allow"]) == c["ok"], f"origin {c['origin']}")
for c in mv["local_host"]:
    p = c["port"]
    check((c["host"] in (f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}")) == c["ok"], f"host {c['host']}")


# ------------------------------------------------------------------ base URL and consent (PROTOCOL.md 2.4 / 2.5)
LOOPBACK = ("localhost", "127.0.0.1", "[::1]")
PINRE = re.compile(r"^sha256/[A-Za-z0-9_-]{43}$")


def base_check(url, allowed, prod, allow_http=False):
    if not isinstance(url, str) or len(url) > 300:
        return "not_canonical"
    http = (not prod) and allow_http and url.startswith("http://")
    if not http and not url.startswith("https://"):
        return "not_https"
    m = re.fullmatch(r"https?://(\[::1\]|[a-z0-9.-]+)(?::([0-9]+))?((?:/[A-Za-z0-9._~-]+){0,4})", url)
    if not m:
        return "not_canonical"
    host, port, prefix = m.group(1), m.group(2) or "", m.group(3) or ""
    if port != "" and (port[0] == "0" or len(port) > 5 or int(port) > 65535 or int(port) == (80 if http else 443)):
        return "bad_port"
    if any(x in (".", "..") for x in prefix.split("/")):
        return "bad_prefix"
    ip4 = re.fullmatch(r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])", host) is not None
    if not ip4 and host != "[::1]" and (len(host) > 253 or not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*", host)):
        return "not_canonical"
    special = ip4 or host == "[::1]" or "." not in host or re.search(r"\.(localhost|local|internal|home\.arpa)$", host) is not None
    if special and not http and (prod or host not in LOOPBACK):
        return "host_forbidden"
    if allowed is not None and host not in allowed and not (not prod and allowed == [] and host in LOOPBACK):
        return "host_not_allowed"
    return "ok"


def base_pins(lst):
    out = []
    for x in lst:
        if isinstance(x, str) and PINRE.match(x) and x not in out:
            out.append(x)
    return out


def authority(u):
    return re.sub(r"^https?://([^/]+).*$", r"\1", u)


def accept_pins(held, url, pins, prod, allow_http=False):
    if base_check(url, None, prod, allow_http) != "ok":
        return "bad_url"
    if url.startswith("http://"):
        return "ok"
    if len(base_pins(pins)) < 2:
        return "few_pins"
    if held and authority(held["url"]) == authority(url) and not (set(base_pins(held["pins"])) & set(base_pins(pins))):
        return "pin_no_overlap"
    return "ok"


def base_decide(st, cfg):
    if not cfg["sig_ok"]:
        return {"action": "ignore", "reason": "bad_signature"}
    b = cfg.get("base")
    if not b:
        return {"action": "keep", "reason": "no_base"}
    nxt = b["next"] if b.get("next") and st["now"] >= b["next"]["not_before"] else None
    target = {"url": nxt["url"], "pins": nxt["pins"]} if nxt else {"url": b["url"], "pins": b["pins"]}
    r = accept_pins(st["held"], target["url"], target["pins"], st["prod"], bool(st.get("allow_http")))
    if r != "ok":
        return {"action": "ignore", "reason": r}
    if target["url"] == st["held"]["url"]:
        return {"action": "update_pins", "reason": "same_url"}
    if not st["probe"]:
        return {"action": "keep", "reason": "probe_failed"}
    return {"action": "switch", "reason": "proven"}


bv = load("base.json")
for c in bv["url_rules"]:
    check(base_check(c["url"], c["allowed_hosts"], c["prod"], c["allow_http"]) == c["expect"], f"base url {c['url']!r}")
for c in bv["derive"]:
    check(c["api_time"] == c["base"] + "/api/desktop/v1/time" and c["ws"] == (("ws://" + c["base"][7:]) if c["base"].startswith("http://") else ("wss://" + c["base"][8:])) + "/api/desktop/v1/ws", f"base derive {c['base']}")
for c in bv["config_decisions"]:
    check(base_decide(c["state"], c["config"]) == c["expect"], f"base decision {c['name']}")
for c in bv["transport_failure"]:
    ra = c.get("retry_after_s", 0)
    check((c["status"] == 0 or 520 <= c["status"] <= 530 or (c["status"] in (502, 504) and ra <= 0)) == c["expect"], f"base transport {c['status']} ra={ra}")
def _next(ring, held):
    if not ring:
        return None
    i = ring.index(held) if held in ring else -1
    n = ring[(i + 1) % len(ring)]
    return None if n == held else n
for c in bv["ring_rotation"]:
    n = _next(c["ring"], c["held"])
    exp = {"action": "rotate", "next": n} if c["failures"] >= bv["rotate_after"] and n else {"action": "keep"}
    check(exp == c["expect"], f"base ring {c['name']}")
for c in bv["ring_sequences"]:
    r, h, seq = list(c["ring"]), c["held"], []
    for _ in range(c["rotations"]):
        if h not in r:
            r.append(h)
        n = _next(r, h)
        if n is None:
            break
        h = n
        seq.append(h)
    check(seq == c["expect_held_after_each_rotation"], f"base ring seq {c['name']}")
for c in bv["alt_bases"]:
    ok, out = True, []
    if len(c["alt_bases"]) > bv["max_alt_bases"]:
        ok = False
    else:
        for a in c["alt_bases"]:
            if base_check(a["base_url"], None, c["prod"], c["allow_http"]) != "ok" or (not a["base_url"].startswith("http://") and len(base_pins(a.get("tls_pins", []))) < 1):
                ok = False
                break
            if a["base_url"] != c["bootstrap_base"] and a["base_url"] not in out:
                out.append(a["base_url"])
    check(({"valid": True, "alternates": out} if ok else {"valid": False}) == c["expect"], f"base alt_bases {c['name']}")
cfg_base = next(c for c in sv["cases"] if c["name"] == "server_config_base")["doc"]["settings"]["base"]
check(base_check(cfg_base["url"], None, True) == "ok" and base_check(cfg_base["next"]["url"], None, True) == "ok" and len(base_pins(cfg_base["pins"])) == 2, "signed base doc is valid")

cv = load("consent.json")
for c in cv["cases"]:
    ok = c["mode"] == "off" or (c["consent"] is not None and c["consent"]["version"] == c["current"] and c["consent"]["lang"] in ("uz", "oz", "ru", "en", "kp"))
    check(c["download_ok"] == (c["mode"] != "site" or ok), f"consent download {c}")
    check(c["register_ok"] == (c["mode"] not in ("app_short", "app_full") or ok), f"consent register {c}")

errs = load("errors.json")["codes"]
check(len({e["code"] for e in errs}) == len(errs), "error codes unique")

# ------------------------------------------------------------------ JSON Schema (the 2020-12 subset the spec schemas use)
SCH_DIR = VEC.parent / "schemas"
SCHEMAS = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCH_DIR.glob("*.json")}
TYPES = {"object": dict, "array": list, "string": str, "null": type(None), "boolean": bool}


def resolve(ref, base):
    file, _, ptr = ref.partition("#")
    file = file or base
    node = SCHEMAS[file]
    for part in [p for p in ptr.split("/") if p]:
        node = node[part]
    return node, file


def type_ok(v, t):
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, TYPES[t])


def validate(v, s, base, path="$"):
    errs = []
    if "$ref" in s:
        node, nb = resolve(s["$ref"], base)
        errs += validate(v, node, nb, path)
    if "type" in s:
        ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(type_ok(v, t) for t in ts):
            return errs + [f"{path}: type {type(v).__name__} not in {ts}"]
    if "const" in s and v != s["const"]:
        errs.append(f"{path}: const")
    if "enum" in s and v not in s["enum"]:
        errs.append(f"{path}: enum {v!r}")
    if isinstance(v, str):
        if "pattern" in s and not re.search(s["pattern"], v):
            errs.append(f"{path}: pattern {s['pattern']}")
        if len(v) > s.get("maxLength", 10 ** 9) or len(v) < s.get("minLength", 0):
            errs.append(f"{path}: length")
    if isinstance(v, int) and not isinstance(v, bool):
        if v < s.get("minimum", -10 ** 30) or v > s.get("maximum", 10 ** 30):
            errs.append(f"{path}: range {v}")
    if isinstance(v, dict):
        for r in s.get("required", []):
            if r not in v:
                errs.append(f"{path}: missing {r}")
        props, pats = s.get("properties", {}), s.get("patternProperties", {})
        for k, x in v.items():
            if k in props:
                errs += validate(x, props[k], base, f"{path}.{k}")
                continue
            m = [ps for pp, ps in pats.items() if re.search(pp, k)]
            for ps in m:
                errs += validate(x, ps, base, f"{path}.{k}")
            if not m and s.get("additionalProperties") is False:
                errs.append(f"{path}: unknown {k}")
    if isinstance(v, list):
        if len(v) < s.get("minItems", 0) or len(v) > s.get("maxItems", 10 ** 9):
            errs.append(f"{path}: items count")
        if "items" in s:
            for i, x in enumerate(v):
                errs += validate(x, s["items"], base, f"{path}[{i}]")
    if "oneOf" in s:
        ok = [i for i, sub in enumerate(s["oneOf"]) if not validate(v, sub, base, path)]
        if len(ok) != 1:
            errs.append(f"{path}: oneOf matched {len(ok)}")
    if "not" in s and not validate(v, s["not"], base, path):
        errs.append(f"{path}: not")
    return errs


def vschema(doc, ref, what):
    e = validate(doc, {"$ref": ref}, "common.json")
    check(not e, f"schema {what}: {e[:3]}")


for c in fpv["cases"]:
    vschema(c["wire"], "inventory.json", f"inventory {c['name']}")
    vschema({"v": 1, "components": c["components"], "all": c["fp_all"]}, "common.json#/$defs/fp", f"fp {c['name']}")
frame_refs = {"ws_hello": "ws-frames.json#/$defs/hello", "heartbeat": "ws-frames.json#/$defs/hb", "vote_intent": "vote-intent.json#/$defs/intent_doc",
              "server_config": "server-docs.json#/$defs/config_doc", "server_config_base": "server-docs.json#/$defs/config_doc", "server_revoke": "server-docs.json#/$defs/revoke_doc", "server_vote_offer": "server-docs.json#/$defs/offer_doc"}
for c in sv["cases"]:
    if c["name"] in frame_refs:
        vschema(c["frame"], frame_refs[c["name"]], c["name"])
vschema({"t": "vote_offer", "offer": next(c for c in sv["cases"] if c["name"] == "server_vote_offer")["frame"]}, "ws-frames.json", "ws frame oneOf")
vschema(load("errors.json")["envelope_example"], "error.json", "error envelope")

# ------------------------------------------------------------------ tamper (TAMPER.md)
tv = load("tamper.json")
dsk_priv = priv_from_jwk(keys["dsk"]["private_jwk_TEST_ONLY"])
for c in tv["signed"]:
    msg = M(c["label"], c["doc"])
    check(msg.hex() == c["message_hex"] and canon(c["doc"]) == c["canonical"], f"tamper message {c['name']}")
    check(verify("rs256", c["label"], c["frame"]) == "ok", f"tamper signature {c['name']}")
    check(b64u(dsk_priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())) == c["sig_b64u"], f"tamper resign {c['name']}")
    vschema(c["frame"], c["schema"], f"tamper frame {c['name']}")


def tamper_shape_ok(t):  # the server's extra checks next to the schema: sorted (bytewise) and unique lists
    for k in ("flags", "mods"):
        if k in t:
            xs = t[k]
            if xs != sorted(set(xs), key=lambda s: s.encode()) or (k == "mods" and not xs):
                return False
    return True


signed_by_name = {c["name"]: c for c in tv["signed"]}
for n in tv["negative"]:
    base = signed_by_name[n["frame_ref"]]
    frame = json.loads(json.dumps(base["frame"]))
    frame["tamper"].update(n["mutate"])
    if n.get("keep_sig"):
        got = "bad_signature" if verify("rs256", base["label"], frame) != "ok" else "ok"
    else:
        got = "bad_schema" if (validate(frame, {"$ref": base["schema"]}, "common.json") or not tamper_shape_ok(frame["tamper"])) else "ok"
    check(got == n["expect"], f"tamper negative {n['name']}: {got}")

T_SEV = {"ignore": 0, "flag": 1, "block_vote": 2, "quarantine": 3}


def tverdict(rep, ctx):
    s = set()
    if rep is None:
        s.add("report_missing")
    else:
        for f in rep["flags"]:
            s.add(f if f in tv["client_flags"] else "unknown_flag")
        if not any(b["os"] == ctx["os"] and b["version"] == ctx["version"] and b["sha256"] == rep["bin_sha256"] for b in ctx["release_bins"]):
            s.add("bin_unknown")
        if ctx["os"] == "windows":
            ok = rep.get("signer") in ctx["signers"] and (rep["code_sig"] == "valid" or (rep["code_sig"] == "untrusted_root" and ctx["dev_signing"] == "allow"))
        else:
            ok = rep["code_sig"] in ("unsupported", "valid")
        if not ok:
            s.add("code_sig")
        if any(m not in ctx["modules_allowed"] for m in rep.get("mods", [])):
            s.add("injected_module")
    s |= set(ctx["server_signals"])
    out = [{"signal": x, "action": ctx["actions"].get(x, tv["default_actions"].get(x, "block_vote"))} for x in sorted(s)]
    out = [o for o in out if o["action"] != "ignore"]
    top = max((o["action"] for o in out), key=lambda a: T_SEV[a], default=None)
    return {"signals": out, "action": top or "none"}


for c in tv["policy"]:
    check(tverdict(c["report"], c["ctx"]) == c["expect"], f"tamper policy {c['name']}")
    if c["report"] is not None:
        vschema(c["report"], "common.json#/$defs/tamper", f"tamper report {c['name']}")


def pstd(xs):
    m = sum(xs) / len(xs)
    return (sum((x - m) ** 2 for x in xs) / len(xs)) ** 0.5


for c in tv["hb_rhythm"]:
    a, w = c["arrivals"], c["window"]
    if c["min_jitter_ms"] == 0 or len(a) < w + 1:
        got = False
    else:
        a = a[-(w + 1):]
        d = [y - x for x, y in zip(a, a[1:])]
        got = pstd(d) < c["min_jitter_ms"] or sum(d) / len(d) < 0.7 * c["hb_s"] * 1000
    check(got == c["expect"], f"hb rhythm {c['name']}")
for c in tv["vote_speed"]:
    got = ["vote_speed"] if c["confirm_ms"] < c["min_confirm_ms"] else []
    xs = c["history"][-4:] + [c["confirm_ms"]]
    if c["confirm_rhythm_ms"] > 0 and len(xs) >= 3 and pstd(xs) < c["confirm_rhythm_ms"]:
        got.append("vote_rhythm")
    check(got == c["expect"], f"vote speed {c['name']}")
check(any(e["code"] == "tamper_blocked" and e["http"] == 403 for e in errs), "tamper_blocked in the catalogue")
vschema({"t": "hb_ack", "seq": 3, "n_next": "A" * 43, "server_time": 1795651200000, "vote_block": {"signals": ["remote_session"], "until": 1795654800000}}, "ws-frames.json", "hb_ack vote_block")
vschema({"status": "accepted", "next": "site_confirm", "expires_in": 90}, "vote-intent.json#/$defs/response", "intent response")
vschema({"t": "hello", "proto": 1}, "local-port.json", "local hello")
vschema({"t": "link", "challenge": "A" * 43}, "local-port.json", "local link")
# ------------------------------------------------------------------ url_scheme link (PROTOCOL.md 4.4, LOCAL-PORT.md 8; link.json)
lv = load("link.json")


def link_tag(base):
    return b64u(hashlib.sha256(b"ob-dk-b1\x00" + base.encode()).digest()[:8])


def link_parse(url, base):  # LOCAL-PORT.md 8.3, written independently of the generator
    if len(url) > 256:
        return {"action": "ignore", "reason": "too_long"}
    if url[:9].lower() != "obvote://":
        return {"action": "ignore", "reason": "bad_scheme"}
    rest = url[9:]
    m = re.match(r"link/?\?(.*)\Z", rest, re.S)
    if not m:
        return {"action": "ignore", "reason": "bad_host"}
    q = m[1]
    if re.search(r"[#%+\s]", q):
        return {"action": "ignore", "reason": "bad_param"}
    got = {}
    for part in q.split("&"):
        k, sep, v = part.partition("=")
        if not sep or not k:
            return {"action": "ignore", "reason": "bad_param"}
        if k not in ("l", "c", "b"):
            continue
        if k in got:
            return {"action": "ignore", "reason": "dup_param"}
        got[k] = v
    if "l" not in got or "c" not in got:
        return {"action": "ignore", "reason": "missing_param"}
    if not re.fullmatch(r"[A-Za-z0-9_-]{22}", got["l"]) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", got["c"]) or ("b" in got and not re.fullmatch(r"[A-Za-z0-9_-]{11}", got["b"])):
        return {"action": "ignore", "reason": "bad_param"}
    if "b" in got and got["b"] != link_tag(base):
        return {"action": "ignore", "reason": "base_mismatch"}
    return {"action": "claim", "link_id": got["l"], "challenge": got["c"]}


def link_decide(s):  # PROTOCOL.md 4.4 step 3: first failure wins
    link, conn, cl = s["link"], s["conn"], s["claim"]
    keep = None if link is None else link["status"]
    checks = [
        (not s["rate_ok"], "rate_limited", None, False),
        (link is None, "link_gone", "unknown", False),
        (link is not None and link["status"] != "pending", "link_gone", "used", False),
        (link is not None and s["now"] > link["expires_at"], "link_gone", "expired", False),
        (link is not None and cl["challenge"] != link["challenge"], "link_gone", "challenge_mismatch", True),
        (cl["reg"] != conn["reg"], "bad_signature", "reg_mismatch", True),
        (abs(cl["ts"] - s["now"]) > s["skew_s"] * 1000, "clock_skew", None, True),
        (not cl["sig_ok"], "bad_signature", None, True),
        (not conn["presence"], "device_offline", None, True),
        (conn["status"] != "active", "device_" + conn["status"], None, True),
        (not conn["version_ok"], "app_outdated", None, True),
        (conn["vote_block"], "tamper_blocked", None, True),
        (link is not None and conn["ip"] != link["session_ip"], "link_gone", "ip_mismatch", True),
    ]
    for bad_, code, reason, consumed in checks:
        if bad_:
            return {"result": "failed", "code": code, "reason": reason, "link_status": "failed" if consumed else keep}
    return {"result": "linked", "code": None, "reason": None, "link_status": "linked"}


u = lv["url"]
check(u["b"] == link_tag(u["base_url"]) and u["url"] == f"obvote://link?l={u['link_id']}&c={u['challenge']}&b={u['b']}", "link url")
check(len(b64u_dec(u["link_id"])) >= 16 and len(b64u_dec(u["challenge"])) == 32, "link_id >= 128 bit, challenge 32 B")
for c in lv["url_parse"]:
    check(link_parse(c["url"], c["base_url"]) == c["expect"], f"link url parse {c['name']}")
cl = lv["claim"]
cmsg = M(cl["label"], cl["doc"])
check(cl["label"] == "ob.dk.link.claim.v1" and sorted(cl["doc"]) == ["challenge", "link_id", "reg", "ts"], "link claim doc shape")
check(cmsg.hex() == cl["message_hex"] and canon(cl["doc"]) == cl["canonical"], "link claim message")
check(regno(cl["device_id"]) == cl["reg"] == cl["doc"]["reg"], "link claim reg = reg_number(device_id)")
check({k: v for k, v in cl["frame"].items() if k not in ("t", "sig")} == cl["doc"], "link claim frame = doc + t + sig")
check(verify("rs256", cl["label"], {k: v for k, v in cl["frame"].items() if k != "t"}) == "ok", "link claim signature")
check(b64u(dsk_priv.sign(cmsg, padding.PKCS1v15(), hashes.SHA256())) == cl["sig_b64u"], "link claim resign")
for n in lv["negative"]:
    check(verify("rs256", cl["label"], {k: v for k, v in n["frame"].items() if k != "t"}) == n["expect"], f"link negative {n['name']}")
for c in lv["decisions"]:
    check(link_decide(c["state"]) == c["expect"], f"link decision {c['name']}")
vschema(cl["frame"], "ws-frames.json", "link_claim frame (oneOf)")
vschema(dict(cl["frame"], app_attest={"key_id": "AAAA", "assertion": "BBBB"}), "ws-frames.json#/$defs/link_claim", "link_claim with app_attest")
for a in lv["acks"]:
    vschema(a, "ws-frames.json", f"link_claim_ack {a['result']}")
pv = lv["preview"]
vschema(pv["request"], "ws-frames.json", "link_preview request")
for a in pv["acks_valid"]:
    vschema(a, "ws-frames.json", "link_preview_ack " + (a.get("error") or "hint"))
for n in pv["invalid"]:
    check(validate(n["frame"], {"$ref": "ws-frames.json"}, "common.json"), "link_preview invalid must fail: " + n["name"])
vschema(u["begin_request"], "site-and-device.json#/$defs/link_begin_request", "link begin request")
vschema({}, "site-and-device.json#/$defs/link_begin_request", "link begin request (empty = local_port)")
vschema(u["begin_response"], "site-and-device.json#/$defs/link_begin_response", "link begin url_scheme")
vschema({"challenge": u["challenge"], "ports": [53211], "expires_in": 60}, "site-and-device.json#/$defs/link_begin_response", "link begin local_port (old shape)")
vschema({"mode": "local_port", "challenge": u["challenge"], "ports": [], "expires_in": 60, "state": "DESKTOP_OFFLINE"}, "site-and-device.json#/$defs/link_begin_response", "link begin local_port (mode)")
check(validate({"mode": "url_scheme", "challenge": u["challenge"], "ports": [1], "expires_in": 60}, {"$ref": "site-and-device.json#/$defs/link_begin_response"}, "common.json") != [], "url_scheme without link_id/url refused")
for s_ in lv["status"]:
    vschema(s_, "site-and-device.json#/$defs/link_status_response", f"link status {s_['state']}")
codes = {e["code"] for e in errs}
check(all(c["expect"]["code"] in codes for c in lv["decisions"] if c["expect"]["code"]), "link failure codes are in the catalogue")
vschema(dict(next(c for c in sv["cases"] if c["name"] == "server_config")["doc"]["settings"], link_url_scheme=True), "server-docs.json#/$defs/settings", "config settings.link_url_scheme")

# ------------------------------------------------------------------ AK scheme rule (CRYPTO.md 5.3, 2026-11-27: RSASSA + SHA-256 only)
ak_rule = keys["attr_rules"]["ak"]


def ak_scheme(tp):
    try:
        t = parse_tpmt(tp)
    except Exception:
        return "ak_invalid", "structure"
    if t["type"] != 1 or t["nameAlg"] != 0x0B or t["keyBits"] != 2048 or t["sym"] != 0x10 or t["exponent"] not in (0, 65537):
        return "ak_invalid", "structure"
    req, forb = int(ak_rule["required"], 16), int(ak_rule["forbidden"], 16)
    if t["attrs"] & req != req or t["attrs"] & forb:
        return "ak_invalid", "attributes"
    if t["scheme"] != 0x14 or t.get("schemeHash") != 0x0B:
        return "ak_invalid", "scheme"
    return "ok", None


for c in keys["ak_scheme_cases"]:
    check(ak_scheme(b64u_dec(c["tpmt_public_b64u"])) == (c["expect"], c["reason"]), f"ak scheme {c['name']}")
check(next(c for c in keys["ak_scheme_cases"] if c["name"] == "test_ak")["tpmt_public_b64u"] == keys["ak"]["tpmt_public_b64u"], "ak scheme: test AK is keys.json ak")
new_codes = {"aead_failed": (None, 4421), "rekey_required": (None, 4422), "entry_required": (403, None), "session_unbound": (403, None), "update_unavailable": (404, None), "update_token_gone": (410, None)}
for e in errs:
    if e["code"] in new_codes:
        check((e["http"], e["ws_close"]) == new_codes[e["code"]], f"error {e['code']}")
check(set(new_codes) <= codes, "v2 / audit error codes in the catalogue")

# ------------------------------------------------------------------ protocol v2 (CRYPTO-v2.md), written independently of gen_vectors_v2.mjs
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

DAY = 86400000
KIDV2 = re.compile(r"^(ShokirjonMK|MKdev)-(root|srv|rel|upd)-[0-9]{4}([0-9]{4})?[a-z]?\Z")
LP = {"prod": "ShokirjonMK/ob-desktop/v2", "dev": "MKdev/ob-desktop/v2"}
LIFE = {"srv": 30 * DAY, "upd": 30 * DAY, "rel": 400 * DAY}
dsk_priv2 = priv_from_jwk(keys["dsk"]["private_jwk_TEST_ONLY"])
ak_priv2 = priv_from_jwk(keys["ak"]["private_jwk_TEST_ONLY"])


def lab(env, s):
    return LP[env] + "/" + s


def nosig(d):
    return {k: v for k, v in d.items() if k != "sig"}


def ed_ok(pub_raw, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def rs_ok(pub, msg, sig):
    try:
        pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def env_of(kid):
    return "prod" if kid.startswith("ShokirjonMK-") else "dev" if kid.startswith("MKdev-") else None


def role_of(kid):
    m = KIDV2.match(kid)
    return m[2] if m else None


def sha_hex(b):
    return hashlib.sha256(b).hexdigest()


def kch_of(kc):
    return sha_hex(canon(kc).encode())


kv = load("v2-kcert.json")
check(kv["kid_pattern"] == KIDV2.pattern.replace("\\Z", "$"), "kid_v2 pattern = common.json")
check(SCHEMAS["common.json"]["$defs"]["kid_v2"]["pattern"] == kv["kid_pattern"], "kid_v2 pattern in common.json")
for k in kv["keys"]:  # every test key is SHA-256("ob-dk-v2-test|" + kid)
    sd = hashlib.sha256(("ob-dk-v2-test|" + k["kid"]).encode()).digest()
    pub = Ed25519PrivateKey.from_private_bytes(sd).public_key().public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).Encoding.Raw, __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).PublicFormat.Raw)
    check(sd.hex() == k["seed_hex_TEST_ONLY"] and b64u(pub) == k["public_raw_b64u"], f"v2 key {k['kid']}")
KEYPUB = {k["kid"]: b64u_dec(k["public_raw_b64u"]) for k in kv["keys"]}
check(all(KEYPUB[r["kid"]] == b64u_dec(r["pub"]) for ch in ("prod", "dev") for r in kv["roots"][ch]), "pinned roots = test keys")


def kcert_check(kc, c):  # CRYPTO-v2.md 3.4, first failure wins
    if kc.get("typ") != "dk-kcert-2" or kc.get("alg") != "ed25519" or not KIDV2.match(kc["kid"]) or not KIDV2.match(kc["iss"]):
        return "bad_schema"
    if env_of(kc["kid"]) != c["channel"] or kc["env"] != c["channel"] or env_of(kc["iss"]) != c["channel"]:
        return "E-KC-2"
    root = next((r for r in kv["roots"][c["channel"]] if r["kid"] == kc["iss"]), None)
    if root is None or not ed_ok(b64u_dec(root["pub"]), M(lab(c["channel"], "kcert"), nosig(kc)), b64u_dec(kc["sig"])):
        return "E-KC-1"
    if role_of(kc["kid"]) != kc["role"] or kc["role"] not in c["role"]:
        return "E-KC-5"
    if kc["na"] <= kc["nb"] or kc["na"] - kc["nb"] > LIFE[kc["role"]] or not (kc["nb"] <= c["now"] < kc["na"]):
        return "E-KC-3"
    if kc["kid"] in c["revoked"]:
        return "E-KC-4"
    return "ok"


def krl_check(krl, c):
    if krl.get("typ") != "dk-krl-2" or not KIDV2.match(krl["iss"]):
        return "bad_schema"
    if env_of(krl["iss"]) != c["channel"]:
        return "E-KC-2"
    root = next((r for r in kv["roots"][c["channel"]] if r["kid"] == krl["iss"]), None)
    if root is None or not ed_ok(b64u_dec(root["pub"]), M(lab(c["channel"], "krl"), nosig(krl)), b64u_dec(krl["sig"])):
        return "E-KC-1"
    return "E-KC-6" if krl["seq"] < c["held_seq"] else "ok"


for c in kv["cases"]:
    check(kcert_check(c["kcert"], c["ctx"]) == c["expect"], f"v2 kcert {c['name']}")
for c in kv["krl_cases"]:
    check(krl_check(c["krl"], c["ctx"]) == c["expect"], f"v2 krl {c['name']}")
for n, x in kv["kcerts"].items():
    check(kch_of(x["kcert"]) == x["kch"], f"v2 kch {n}")
    vschema(x["kcert"], "server-docs.json#/$defs/kcert", f"v2 kcert {n}")
vschema(kv["krl"], "server-docs.json#/$defs/krl", "v2 krl")
check(M(lab("prod", "krl"), nosig(kv["krl"])).hex() == kv["krl_message_hex"], "v2 krl message")
check(M(lab("prod", "kcert"), nosig(kv["kcerts"]["srv_prod"]["kcert"])).hex() == kv["srv_prod_kcert_message_hex"], "v2 kcert message")
KC2 = {n: x["kcert"] for n, x in kv["kcerts"].items()}
NOW2 = kv["now"]


def ctx_prod(role, **o):
    return dict({"channel": "prod", "now": NOW2, "role": role, "revoked": kv["krl"]["revoked"]}, **o)


def doc_check(doc, name, kc, c):
    r = kcert_check(kc, c)
    if r != "ok":
        return r
    if doc["kid"] != kc["kid"] or doc["kch"] != kch_of(kc):
        return "kid_mismatch"
    return "ok" if ed_ok(b64u_dec(kc["pub"]), M(lab(c["channel"], name), nosig(doc)), b64u_dec(doc["sig"])) else "bad_signature"


# time and REST v2
tv2 = load("v2-time-resp.json")
check(tv2["kch"] == kch_of(KC2["srv_prod"]), "v2 time kch")
vschema(tv2["time"]["response"], "server-docs.json#/$defs/time_doc", "v2 time doc")
check(M(lab("prod", "time"), nosig(tv2["time"]["response"])).hex() == tv2["time"]["message_hex"], "v2 time message")
for c in tv2["time_cases"]:
    i = c["input"]
    r = i["response"]
    if r["n"] != i["sent_n"]:
        got = {"ok": False, "code": "E-TM-1", "reason": "n_mismatch"}
    else:
        d = doc_check(r, "time", KC2["srv_prod"], ctx_prod(["srv"], now=r["server_time"]))
        if d != "ok":
            got = {"ok": False, "code": "E-TM-1", "reason": d}
        elif i["t_recv"] - i["t_send"] > 5000:
            got = {"ok": False, "code": "E-TM-1", "reason": "rtt"}
        else:
            got = {"ok": True, "offset": r["server_time"] - (i["t_send"] + i["t_recv"]) // 2}
    check(got == c["expect"], f"v2 time {c['name']}")
rq = tv2["rest_request"]
check(sorted(rq["doc"]) == ["a", "b", "d", "k", "m", "n", "p", "s", "ts", "v"] and rq["doc"]["v"] == 2, "v2 request doc fields")
check(rq["doc"]["b"] == sha_hex(rq["body"].encode()) and rq["doc"]["a"] == rq["headers"]["X-DK-App"] and rq["doc"]["s"] == rq["headers"]["X-DK-Sid"] and rq["doc"]["k"] == rq["headers"]["X-DK-Kid"] and rq["doc"]["n"] == rq["headers"]["X-DK-Nonce"], "v2 request doc = headers")
rmsg = M(lab("prod", "req"), rq["doc"])
check(rmsg.hex() == rq["message_hex"] and b64u(dsk_priv2.sign(rmsg, padding.PKCS1v15(), hashes.SHA256())) == rq["sig_b64u"] == rq["headers"]["X-DK-Sig"], "v2 request signature")
for n in tv2["rest_request_negative"]:
    check(("ok" if rs_ok(dsk_pub, M(lab("prod", "req"), n["doc"]), b64u_dec(n["sig_b64u"])) else "bad_signature") == n["expect"], f"v2 request negative {n['name']}")
rs = tv2["rest_response"]
srv_pub = b64u_dec(KC2["srv_prod"]["pub"])
check(rs["doc"] == {"n": rq["doc"]["n"], "st": rs["status"], "b": sha_hex(rs["body"].encode()), "t": int(rs["headers"]["X-DK-Server-Time"])}, "v2 response doc")
check(M(lab("prod", "resp"), rs["doc"]).hex() == rs["message_hex"] and ed_ok(srv_pub, M(lab("prod", "resp"), rs["doc"]), b64u_dec(rs["headers"]["X-DK-Resp-Sig"])), "v2 response signature")
for n in tv2["rest_response_negative"]:
    check(("ok" if ed_ok(srv_pub, M(lab("prod", "resp"), n["doc"]), b64u_dec(n["sig_b64u"])) else "ignore") == n["expect"], f"v2 response negative {n['name']}")

# negotiation
nv2 = load("v2-negotiation.json")


def min_eff(s):
    return max(s["min_version"], 2 if s["v1_sunset"] > 0 and s["now"] >= s["v1_sunset"] else 1)


def nego(s, offers):
    ok = [v for v in offers if min_eff(s) <= v <= s["max_version"]]
    return {"proto": max(ok)} if ok else {"error": "proto_unsupported"}


for c in nv2["cases"]:
    s = c["server"]
    check(c["min_eff"] == min_eff(s) and nego(s, c["offers"]) == c["expect"], f"v2 negotiation {c['name']}")
    cp = {"min": min_eff(s), "max": s["max_version"]}
    if s["v1_sunset"] > 0:
        cp["sunset"] = s["v1_sunset"]
    check(c["config_protocol"] == cp, f"v2 config protocol {c['name']}")
    check(c["sunset_warn"] == (s["v1_sunset"] > 0 and s["now"] < s["v1_sunset"] and s["v1_sunset"] - s["now"] <= s["sunset_warn_days"] * DAY), f"v2 sunset warn {c['name']}")
    check(c["rest"] == {str(p): ("proto_unsupported" if "error" in nego(s, [p]) else "ok") for p in (1, 2)}, f"v2 rest proto {c['name']}")
    vschema(dict(next(x for x in sv["cases"] if x["name"] == "server_config")["doc"]["settings"], protocol=cp), "server-docs.json#/$defs/settings", f"config settings.protocol {c['name']}")
for c in nv2["hello"]:
    s, h, want = c["server"], c["hello"], nego(c["server"], c["offers"])
    ok = "error" not in want and 2 in h["versions"] and h["versions"] == sorted(c["offers"]) and h["proto"] == want.get("proto")
    check(("ok" if ok else "proto_unsupported") == c["expect"], f"v2 hello {c['name']}")
for c in nv2["app"]:
    a, sel = c["app"], c["selected"]
    sg = a["signed"]
    if sel == 2 or (sg and sg["max"] == 1):
        got = "ok"
    else:
        got = "E-DG-1" if a["v2_seen"] or (sg and (sg["min"] >= 2 or sg["max"] >= 2)) else "ok"
    check(got == c["expect"], f"v2 app downgrade {c['name']}")

# session (handshake + key schedule)
sv2 = load("v2-session.json")
inp2 = sv2["inputs"]
raw = __import__("cryptography.hazmat.primitives.serialization", fromlist=["x"])


def xpriv(name):
    return X25519PrivateKey.from_private_bytes(hashlib.sha256(("ob-dk-v2-test|" + name).encode()).digest())


def hk_expand(prk, info_, n):
    return HKDFExpand(hashes.SHA256(), n, info_).derive(prk)


def info(env, name, e=None):
    return lab(env, name).encode() + b"\x00" + (b"" if e is None else e.to_bytes(4, "big"))


es_, ec_ = xpriv("eph_s"), xpriv("eph_c")
check(b64u(es_.public_key().public_bytes(raw.Encoding.Raw, raw.PublicFormat.Raw)) == inp2["eph_s"]["public_b64u"] and b64u(ec_.public_key().public_bytes(raw.Encoding.Raw, raw.PublicFormat.Raw)) == inp2["eph_c"]["public_b64u"], "v2 ephemeral keys from labels")
SESS = {}
for env in ("prod", "dev"):
    s = sv2[env]
    ch, he_ = s["challenge"], s["hello"]
    kc = ch["kc"]
    check(kcert_check(kc, {"channel": env, "now": inp2["now"], "role": ["srv"], "revoked": []}) == "ok" and ch["kch"] == kch_of(kc) and ch["kid"] == kc["kid"], f"v2 {env} challenge kcert")
    body = {k: ch[k] for k in ("conn", "eph", "kch", "kid", "n", "proto", "server_time")}
    check(M(lab(env, "ws/challenge"), body).hex() == s["challenge_message_hex"] and ed_ok(b64u_dec(kc["pub"]), M(lab(env, "ws/challenge"), body), b64u_dec(ch["sig"])), f"v2 {env} challenge signature")
    chh = sha_hex(canon(ch).encode())
    check(chh == s["chh"] == he_["chh"] and he_["n"] == ch["n"] and he_["eph"] == inp2["eph_c"]["public_b64u"], f"v2 {env} chh")
    hmsg = M(lab(env, "ws/hello"), nosig(he_))
    check(hmsg.hex() == s["hello_message_hex"] and b64u(dsk_priv2.sign(hmsg, padding.PKCS1v15(), hashes.SHA256())) == he_["sig"], f"v2 {env} hello signature")
    he_hex = sha_hex(canon(he_).encode())
    th = hashlib.sha256(M(lab(env, "ws/transcript"), {"ch": chh, "he": he_hex})).digest()
    shared = es_.exchange(X25519PublicKey.from_public_bytes(b64u_dec(he_["eph"])))
    check(shared == ec_.exchange(X25519PublicKey.from_public_bytes(b64u_dec(ch["eph"]))) and shared != bytes(32), f"v2 {env} x25519")
    salt = b64u_dec(inp2["n_s_b64u"]) + b64u_dec(inp2["n_c_b64u"])
    prk = hmac256(salt, shared)
    S0 = hk_expand(prk, info(env, "session") + th, 32)
    S1 = hk_expand(S0, info(env, "rekey", 1), 32)
    check(s["he"] == he_hex and s["th_hex"] == th.hex() and s["shared_hex"] == shared.hex() and s["salt_hex"] == salt.hex() and s["prk_hex"] == prk.hex(), f"v2 {env} transcript / prk")
    eps = {}
    for e, Se in ((0, S0), (1, S1)):
        ep = {"e": e, "s_hex": Se.hex(), "k_c2s_hex": hk_expand(Se, info(env, "key/c2s", e), 32).hex(), "k_s2c_hex": hk_expand(Se, info(env, "key/s2c", e), 32).hex(),
              "iv_c2s_hex": hk_expand(Se, info(env, "iv/c2s", e), 12).hex(), "iv_s2c_hex": hk_expand(Se, info(env, "iv/s2c", e), 12).hex()}
        check(ep == s["epochs"][e], f"v2 {env} epoch {e} keys")
        eps[e] = ep
    SESS[env] = {"th": th, "epochs": eps, "conn": ch["conn"]}
    vschema(ch, "ws-frames-v2.json", f"v2 {env} challenge frame")
    vschema(he_, "ws-frames-v2.json", f"v2 {env} hello frame")
check(SESS["prod"]["th"] != SESS["dev"]["th"] and SESS["prod"]["epochs"][0] != SESS["dev"]["epochs"][0], "v2 prod / dev keys differ")
for c in sv2["low_order"]:
    try:
        r = es_.exchange(X25519PublicKey.from_public_bytes(b64u_dec(c["eph_b64u"])))
        got = "low_order" if r == bytes(32) else "ok"
    except ValueError:
        got = "low_order"
    check(got == c["expect"], f"v2 low order {c['name']}")
lk = sv2["link_v2"]
check(lk["label"] == lab("prod", "link") and sorted(lk["doc"]) == ["ch", "conn", "device_id", "origin", "ts"] and lk["doc"]["conn"] == inp2["conn"], "v2 link doc")
lmsg = M(lk["label"], lk["doc"])
check(lmsg.hex() == lk["message_hex"] and b64u(dsk_priv2.sign(lmsg, padding.PKCS1v15(), hashes.SHA256())) == lk["sig_b64u"] == lk["link_result"]["sig"], "v2 link signature")
for n in lk["negative"]:
    check(("ok" if rs_ok(dsk_pub, M(lk["label"], n["doc"]), b64u_dec(lk["sig_b64u"])) else "bad_signature") == n["expect"], f"v2 link negative {n['name']}")
vschema(lk["link_result"], "local-port.json", "v2 link_result")
vschema({"challenge": lk["doc"]["ch"], "device_id": lk["doc"]["device_id"], "ts": lk["doc"]["ts"], "sig": lk["sig_b64u"], "v": 2}, "site-and-device.json#/$defs/link_finish_request", "v2 link finish request")

# AEAD frames and the heartbeat hash chain
fv2 = load("v2-frames.json")
P2 = SESS["prod"]
hc = P2["th"].hex()
for h in fv2["hb_chain"]:
    fr = h["frame"]
    base = {k: v for k, v in fr.items() if k not in ("sig", "hc")}
    inner = hashlib.sha256(M(lab("prod", "hb"), base)).digest()
    nxt = hashlib.sha256(bytes.fromhex(hc) + h["seq"].to_bytes(8, "big") + inner).hexdigest()
    check(h["hc_prev"] == hc and h["hb_without_hc_sha256"] == inner.hex() and h["hc"] == nxt == fr["hc"], f"v2 hc {h['seq']}")
    m_ = M(lab("prod", "hb"), nosig(fr))
    check(m_.hex() == h["message_hex"] and b64u(dsk_priv2.sign(m_, padding.PKCS1v15(), hashes.SHA256())) == fr["sig"], f"v2 hb signature {h['seq']}")
    vschema(fr, "ws-frames-v2.json#/$defs/hb", f"v2 hb {h['seq']}")
    hc = nxt


def aad(dir_, e, q, conn=None):
    return M(lab("prod", "frame"), {"conn": conn or P2["conn"], "dir": dir_, "e": e, "q": q})


def nonce(iv, q):
    return bytes(a ^ b for a, b in zip(iv, b"\x00" * 4 + q.to_bytes(8, "big")))


def recv2(st, f):
    if f.get("t") != "x":
        return "bad_schema"
    if f["e"] not in st["epochs"] or f["q"] != st["q_next"][str(f["e"])]:
        return "aead_failed"
    ep = P2["epochs"][f["e"]]
    try:
        AESGCM(bytes.fromhex(ep["k_" + st["dir"] + "_hex"])).decrypt(nonce(bytes.fromhex(ep["iv_" + st["dir"] + "_hex"]), f["q"]), b64u_dec(f["c"]), aad(st["dir"], f["e"], f["q"]))
        return "ok"
    except Exception:
        return "aead_failed"


for f in fv2["frames"]:
    ep = P2["epochs"][f["e"]]
    k, iv = bytes.fromhex(ep["k_" + f["dir"] + "_hex"]), bytes.fromhex(ep["iv_" + f["dir"] + "_hex"])
    nn_ = nonce(iv, f["q"])
    a_ = aad(f["dir"], f["e"], f["q"])
    check(nn_.hex() == f["nonce_hex"] and a_.hex() == f["aad_hex"] and canon(f["inner"]) == f["plaintext"], f"v2 frame nonce/aad {f['dir']} {f['e']}/{f['q']}")
    check(b64u(AESGCM(k).encrypt(nn_, f["plaintext"].encode(), a_)) == f["frame"]["c"], f"v2 frame seal {f['dir']} {f['e']}/{f['q']}")
    vschema(f["frame"], "ws-frames-v2.json", "v2 x frame")
    vschema(f["inner"], "ws-frames-v2.json#/$defs/inner", f"v2 inner {f['inner']['t']}")
for n in fv2["negative"]:
    check(recv2(n["receiver"], n["frame"]) == n["expect"], f"v2 frame negative {n['name']}")

# vote offer v2 and the intent over the session
iv2 = load("v2-intent.json")
eb_in = iv2["eb_input"]
check(eb_in["eb"] == sha_hex(f"ve|{eb_in['session_hash']}|{eb_in['initiative_id']}|{eb_in['entry_opened_at']}".encode()), "v2 eb")
of = iv2["offer"]
check(doc_check(of, "offer", KC2["srv_prod"], ctx_prod(["srv"])) == "ok" and M(lab("prod", "offer"), nosig(of)).hex() == iv2["offer_message_hex"], "v2 offer signature")
check(of["conn"] == P2["conn"] and of["eb"] == eb_in["eb"] and of["exp"] - of["iat"] == 60000, "v2 offer binding")
vschema(iv2["vote_offer_inner"], "ws-frames-v2.json#/$defs/inner", "v2 vote_offer inner")
it = iv2["intent"]
check(it["th"] == P2["th"].hex() and it["hc"] == fv2["hb_chain"][-1]["hc"] and it["eb"] == of["eb"] and it["n"] == of["n"] and it["offer_id"] == of["offer_id"], "v2 intent binding")
imsg = M(lab("prod", "vote"), it)
check(imsg.hex() == iv2["intent_message_hex"] and canon(it) == iv2["intent_canonical"] and b64u(dsk_priv2.sign(imsg, padding.PKCS1v15(), hashes.SHA256())) == iv2["intent_sig_b64u"], "v2 intent signature")
check(hashlib.sha256(imsg).hexdigest() == iv2["quote_extra_hex"], "v2 quote extraData")
qa = parse_attest(b64u_dec(iv2["quote"]["attest_b64u"]))
check(vsig(b64u_dec(iv2["quote"]["attest_b64u"]), b64u_dec(iv2["quote"]["sig_b64u"])) and qa["type"] == 0x8018 and qa["extra"].hex() == iv2["quote_extra_hex"], "v2 vote quote")
check(hashlib.sha256(b"".join(bytes.fromhex(iv2["quote"]["pcrs"][str(p)]) for p in qa["sels"][0][1])).digest() == qa["digest"], "v2 vote quote pcr digest")
ifr = iv2["intent_frame"]
check(ifr["intent"] == it and ifr["sig"] == iv2["intent_sig_b64u"], "v2 intent frame")
vschema(ifr, "ws-frames-v2.json#/$defs/inner", "v2 intent inner")
vschema(iv2["intent_result"], "ws-frames-v2.json#/$defs/inner", "v2 intent_result inner")
ie = iv2["intent_encrypted"]
check(recv2({"dir": "c2s", "epochs": [ie["e"]], "q_next": {str(ie["e"]): ie["q"]}}, ie["frame"]) == "ok" and ie["plaintext"] == canon(ifr), "v2 intent encrypted")


def intent_decide(s):
    o, i = s["offer"], s["intent"]
    rows = [
        (o is None or o["state"] != "offered", "offer_gone", None),
        (o is not None and o["conn"] != s["conn"], "session_unbound", "conn"),
        (o is not None and (o["device_id"] != s["session_device"] or i["device_id"] != o["device_id"]), "offer_mismatch", "device"),
        (o is not None and any(i[k] != o[k] for k in ("offer_id", "initiative_id", "season_id", "n")), "offer_mismatch", "fields"),
        (o is not None and i["eb"] != o["eb"], "offer_mismatch", "entry"),
        (o is not None and s["now"] >= o["exp"], "offer_gone", "expired"),
        (abs(i["ts"] - s["now"]) > s["skew_s"] * 1000, "clock_skew", None),
        (not s["sig_ok"], "bad_signature", None),
        (i["th"] != s["th"], "session_unbound", "th"),
        (i["hc"] != s["hc_last"], "session_unbound", "hc"),
        (not s["quote_ok"], "quote_invalid", None),
        (not s["version_ok"], "app_outdated", None),
        (i["fp_all"] != s["fp_all_last"], "offer_mismatch", "inventory_stale"),
        (s["vote_block"], "tamper_blocked", None),
        (s["state_refusal"], "vote_not_allowed", None),
        (s["rows_updated"] != 1, "offer_used", None),
    ]
    for bad_, code, reason in rows:
        if bad_:
            return {"status": "rejected", "code": code, "reason": reason}
    return {"status": "accepted" if i["approve"] else "declined", "code": None, "reason": None}


for c in iv2["decisions"]:
    check(intent_decide(c["state"]) == c["expect"], f"v2 intent decision {c['name']}")
    if c["expect"]["code"]:
        check(c["expect"]["code"] in codes, f"v2 intent code in catalogue {c['name']}")

# release v2, rollout, update decisions
rv2 = load("v2-release.json")
mf, ro = rv2["manifest"], rv2["rollout"]
check(doc_check(mf, "release", KC2["rel_prod"], ctx_prod(["rel"])) == "ok" and M(lab("prod", "release"), nosig(mf)).hex() == rv2["manifest_message_hex"], "v2 release signature")
check(doc_check(ro, "rollout", KC2["upd_prod"], ctx_prod(["upd", "srv"])) == "ok" and M(lab("prod", "rollout"), nosig(ro)).hex() == rv2["rollout_message_hex"], "v2 rollout signature")
fl = rv2["file"]
check(sha_hex(fl["content_utf8_TEST"].encode()) == fl["sha256"] == mf["sha256"] and len(fl["content_utf8_TEST"].encode()) == fl["size"] == mf["size"], "v2 release file hash")
vschema(mf, "server-docs.json#/$defs/release_doc_v2", "v2 release doc")
vschema(ro, "server-docs.json#/$defs/rollout_doc", "v2 rollout doc")
vschema(rv2["update_check_request"], "site-and-device.json#/$defs/update_check_request", "update_check_request")
vschema(rv2["update_check_response"], "site-and-device.json#/$defs/update_check_response", "update_check_response")
vschema(rv2["update_report_request"], "site-and-device.json#/$defs/update_report_request", "update_report_request")
KR = bytes.fromhex(rv2["k_rollout_hex_TEST_ONLY"])


def bucket(dev, ver):
    return int.from_bytes(hmac256(KR, (dev + "|" + ver).encode())[:2], "big") % 100


for b in rv2["buckets"]:
    check(bucket(b["device_id"], b["version"]) == b["bucket"], f"v2 bucket {b['device_id']}")


def sv_(v):
    return tuple(map(int, v.split(".")))


def update_decide(c):
    m, r = c["manifest"], c["rollout"]
    if doc_check(m, "release", KC2["rel_prod"], ctx_prod(["rel"], now=c["now"])) != "ok" or not (m["nb"] <= c["now"] <= m["na"]) or m["platform"] != c["platform"] or m["arch"] != c["arch"]:
        return {"action": "reject", "code": "E-UP-1"}
    if doc_check(r, "rollout", KC2["upd_prod"], ctx_prod(["upd", "srv"], now=c["now"])) != "ok" or r["device_id"] != c["device_id"] or not (r["iat"] <= c["now"] < r["exp"]) or r["version"] != m["version"]:
        return {"action": "wait", "code": "rollout_invalid"}
    if r["halted"]:
        return {"action": "wait", "code": "halted"}
    if sv_(m["version"]) <= sv_(c["installed"]) and not m["allow_downgrade"]:
        return {"action": "reject", "code": "E-UP-5"}
    if c["file_sha256"] != m["sha256"] or c["file_size"] != m["size"]:
        return {"action": "reject", "code": "E-UP-2"}
    if not c["os_sig_valid"]:
        return {"action": "reject", "code": "E-UP-3"}
    if c["os_signer"] not in m["signers"] or c["os_signer"] not in c["build_pins"]:
        return {"action": "reject", "code": "E-UP-4"}
    return {"action": "install", "code": None}


for c in rv2["update"]:
    check(update_decide(c["input"]) == c["expect"], f"v2 update {c['name']}")
for c in rv2["check"]:
    s = c["state"]
    row_ = s["row"]
    if not row_ or row_["halted"] or sv_(s["current"]) >= sv_(row_["version"]):
        got = {"result": "update_unavailable"}
    else:
        forced = sv_(s["current"]) < sv_(row_["min_version"])
        got = {"result": "update_unavailable"} if not forced and bucket(s["device_id"], row_["version"]) >= row_["rollout_percent"] else {"result": "offer", "force": forced or row_["force"]}
    check(got == c["expect"], f"v2 update check {c['name']}")

# v2 register additions and v1 schema extensions stay valid
vschema({"reg_session": "B" * 22, "nonce": "A" * 43, "expires_in": 120, "credential_blob": "AAAA", "encrypted_secret": "AAAA", "pcrs": [0, 7], "server_time": NOW2, "proto": 2,
         "srv": {"kid": KC2["srv_prod"]["kid"], "kch": kch_of(KC2["srv_prod"]), "kc": KC2["srv_prod"], "sig": "A" * 86}}, "register.json#/$defs/begin_response", "v2 begin_response srv")
vschema({"t": "hb_ack", "seq": 3, "n_next": "A" * 43, "server_time": NOW2, "proto_warn": {"v1_sunset": NOW2 + 10 * DAY}}, "ws-frames.json", "v1 hb_ack proto_warn")
vschema(dict(next(x for x in sv["cases"] if x["name"] == "server_config")["doc"]["settings"], user_presence="click"), "server-docs.json#/$defs/settings", "config settings.user_presence")
check(validate({"t": "hello", "proto": 2, "n": "A" * 43}, {"$ref": "ws-frames.json#/$defs/hello"}, "common.json") != [], "v1 hello schema still proto 1 only")
check(validate(dict(KC2["srv_prod"], kid="dk-srv-test-1"), {"$ref": "server-docs.json#/$defs/kcert"}, "common.json") != [], "kcert refuses a v1 kid")

# ------------------------------------------------------------------ client rules (2026-11-30): PROTOCOL.md 2.7, LOCAL-PORT.md 3.1
cr = load("client-rules.json")
K = cr["constants"]
check(K == {"refusal_min_ms": 300000, "retry_after_cap_ms": 3600000, "jitter_max": 0.2, "paused_min_ms": 900000, "paused_max_ms": 21600000,
            "config_refresh_ahead_ms": 3 * 3600000, "config_refresh_check_ms": 300000, "intent_retry_delays_ms": [300, 1000]}, "client rules constants")


def c_jit(ms, u):
    return ms if ms <= 0 else ms + int(u * 0.2 * ms)


def c_with_ra(backoff_ms, ra_s):
    return max(backoff_ms, min(ra_s * 1000, 3600000)) if ra_s > 0 else backoff_ms


for c in cr["registration_wait"]:
    i = c["input"]
    d = c_with_ra(i["backoff_ms"], i["retry_after_s"])
    got = {"wait_ms": c_jit(max(d, 300000), i["u"]), "hold": True} if 400 <= i["status"] < 500 else {"wait_ms": d, "hold": False}
    check(got == c["expect"], f"client rules registration_wait {c['name']}")
    if got["hold"]:
        check(got["wait_ms"] >= 300000, f"client rules hold floor {c['name']}")
for c in cr["registration_paused"]:
    check(min(6 * 3600000, max(c["retry_after_s"] * 1000, 15 * 60000)) == c["expect_ms"], f"client rules paused {c['retry_after_s']}")
for c in cr["retry_after_wait"]:
    check(c_jit(c_with_ra(c["backoff_ms"], c["retry_after_s"]), c["u"]) == c["expect_ms"], f"client rules retry_after_wait {c}")
for c in cr["config_refresh"]:
    check((c["expires_at"] - c["now"] < 3 * 3600000) == c["refresh"], f"client rules config_refresh {c}")
for c in cr["intent_retry"]:
    i = c["input"]
    again = (i["status"] == 0 or i["status"] >= 500) and i["retries_done"] < 2 and i["now"] < i["offer_expires"] and not i["cancelled"]
    check(c["expect"] == ({"retry": True, "delay_ms": (300, 1000)[i["retries_done"]]} if again else {"retry": False}), f"client rules intent_retry {c['name']}")


def c_ra_header(h):
    h = h.strip()
    return int(h) if re.fullmatch(r"[0-9]{1,18}", h) else 0


DKMAP = {"ws_unavailable": "DK-SRV-2", "ws_blocked": "DK-NET-5", "rate_limited": "DK-SRV-2", "proto_unsupported": "DK-VER-1", "app_outdated": "DK-VER-1",
         "app_version_blocked": "DK-VER-1", "desktop_disabled": "DK-SRV-1", "device_revoked": "DK-DEV-1", "device_blocked": "DK-DEV-1", "device_quarantined": "DK-DEV-2"}
for c in cr["ws_upgrade_reject"]:
    i = c["input"]
    st, xe = i["status"], i["x_dk_error"]
    code = xe if xe is not None and re.fullmatch(r"[a-z0-9_]{1,64}", xe) else None
    if code in ("proto_unsupported", "app_outdated", "app_version_blocked"):
        fail, act = code, "update_required"
    elif 400 <= st <= 499 and (code or st == 429):
        fail = code or "rate_limited"
        act = {"device_revoked": "revoked", "device_blocked": "revoked", "device_quarantined": "quarantined", "desktop_disabled": "wait_5min", "device_unknown": "reregister"}.get(fail, "backoff_retry_after")
    elif 500 <= st <= 599:
        fail, act = "ws_unavailable", "backoff"
    else:
        fail, act = "ws_blocked", "backoff"
    check(c["expect"] == {"fail": fail, "action": act, "dk": DKMAP.get(fail), "retry_after_s": c_ra_header(i["retry_after"] or "")}, f"client rules ws_upgrade_reject {c['name']}")
    if 500 <= st <= 599 and code is None:
        check(c["expect"]["fail"] == "ws_unavailable" and c["expect"]["dk"] == "DK-SRV-2", f"client rules 5xx is ws_unavailable {c['name']}")

CB = {b["image"]: b["signer_orgs"] for b in cr["caller_windows"]["browsers"]}
check(set(CB) == {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe"}, "client rules browser list")
for c in cr["caller_windows"]["cases"]:
    p_ = c["caller"]
    if p_ is None:
        got = (False, "caller_unknown")
    elif p_["pid"] <= 4:
        got = (False, "caller_system")
    elif not p_["image_path"]:
        got = (False, "caller_image")
    else:
        orgs = CB.get(re.split(r"[\\/]", p_["image_path"])[-1].strip().lower())
        if orgs is None:
            got = (False, "caller_not_browser")
        elif p_["session_id"] <= 0:
            got = (False, "caller_session")
        elif not p_["signature_valid"]:
            got = (False, "caller_unsigned")
        elif p_["signer_org"] is None or p_["signer_org"] not in orgs:
            got = (False, "caller_signer")
        else:
            got = (True, "ok")
    check(c["expect"] == {"ok": got[0], "reason": got[1]}, f"client rules caller {c['name']}")
check(sum(1 for c in cr["caller_windows"]["cases"] if c["expect"]["ok"]) == 5, "client rules: exactly five allowed callers")

bad = dict(fpv["cases"][0]["wire"], hostname="PC-1")
check(validate(bad, {"$ref": "inventory.json"}, "common.json") != [], "schema refuses an X-class field")

if FAIL:
    print("FAILED:\n  " + "\n  ".join(FAIL))
    sys.exit(1)
print("all vectors agree (independent Python implementation)")
