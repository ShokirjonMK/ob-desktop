#!/usr/bin/env python3
"""Independent second implementation (Python 3 + cryptography) of the release manifest check, so the server team
(PHP) has two references that must agree: release/verify-manifest.mjs and this file.

    python -I desktop-app/release/tools/check_manifest.py <manifest> --pub <pub.json> [--pub ...] [--env prod|dev]

Checks: strict parse (duplicate key, float, -0) -> OB-CJ1 canonical bytes == file -> JSON Schema
(release-manifest.v1.schema.json) -> kid/env pairing and prod rules -> pinned kid -> Ed25519 over
M("ob.dk.release.manifest.v1", manifest without sig). Exit 0 = valid, 1 = invalid.
"""
import argparse
import base64
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

LABEL = "ob.dk.release.manifest.v1"
SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "release-manifest.v1.schema.json").read_text(encoding="utf-8"))
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
BAD_CHARS = re.compile("[\u0000-\u001f\u007f  ]")
KID_PROD = re.compile(r"^dk-rel-[0-9]{4}[a-z]?$")
KID_DEV = re.compile(r"^dk-rel-dev-[a-z0-9][a-z0-9-]{0,29}$")


class Bad(Exception):
    pass


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise Bad(f"dup_key {k}")
        out[k] = v
    return out


def _no_float(s):
    raise Bad(f"float {s}")


def _int(s):
    if s == "-0":
        raise Bad("neg_zero")
    v = int(s)
    if abs(v) > 2 ** 53 - 1:
        raise Bad("int_range")
    return v


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_float=_no_float, parse_int=_int, parse_constant=_no_float)


def canon(v, depth=0):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        if BAD_CHARS.search(v) or any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise Bad("bad_char")
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if depth + 1 > 16:
        raise Bad("too_deep")
    if isinstance(v, list):
        return "[" + ",".join(canon(x, depth + 1) for x in v) + "]"
    if isinstance(v, dict):
        if not v:
            raise Bad("empty_object")
        for k in v:
            if not KEY_RE.match(k):
                raise Bad(f"bad_key {k}")
        return "{" + ",".join('"' + k + '":' + canon(v[k], depth + 1) for k in sorted(v)) + "}"
    raise Bad(f"type {type(v).__name__}")


TYPES = {"object": dict, "array": list, "string": str, "null": type(None), "boolean": bool}


def type_ok(v, t):
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    return isinstance(v, TYPES[t])


def validate(v, s, path="$"):
    errs = []
    if "$ref" in s:
        node = SCHEMA
        for part in [p for p in s["$ref"].split("#", 1)[1].split("/") if p]:
            node = node[part]
        errs += validate(v, node, path)
    if "type" in s:
        ts = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(type_ok(v, t) for t in ts):
            return errs + [f"{path}: type"]
    if "const" in s and v != s["const"]:
        errs.append(f"{path}: const")
    if "enum" in s and v not in s["enum"]:
        errs.append(f"{path}: enum {v!r}")
    if isinstance(v, str):
        if "pattern" in s and not re.search(s["pattern"], v):
            errs.append(f"{path}: pattern")
        if len(v) > s.get("maxLength", 10 ** 9) or len(v) < s.get("minLength", 0):
            errs.append(f"{path}: length")
    if isinstance(v, int) and not isinstance(v, bool):
        if v < s.get("minimum", -10 ** 30) or v > s.get("maximum", 10 ** 30):
            errs.append(f"{path}: range")
    if isinstance(v, dict):
        for r in s.get("required", []):
            if r not in v:
                errs.append(f"{path}: missing {r}")
        props, pats = s.get("properties", {}), s.get("patternProperties", {})
        for k, x in v.items():
            if k in props:
                errs += validate(x, props[k], f"{path}.{k}")
                continue
            m = [ps for pp, ps in pats.items() if re.search(pp, k)]
            for ps in m:
                errs += validate(x, ps, f"{path}.{k}")
            if not m and s.get("additionalProperties") is False:
                errs.append(f"{path}: unknown {k}")
    if isinstance(v, list):
        if len(v) < s.get("minItems", 0) or len(v) > s.get("maxItems", 10 ** 9):
            errs.append(f"{path}: items count")
        if "items" in s:
            for i, x in enumerate(v):
                errs += validate(x, s["items"], f"{path}[{i}]")
    if "oneOf" in s:
        ok = [1 for sub in s["oneOf"] if not validate(v, sub, path)]
        if len(ok) != 1:
            errs.append(f"{path}: oneOf")
    return errs


def semver(s):
    return tuple(int(x) for x in s.split("."))


def rules(m):
    e = []
    env = "prod" if KID_PROD.match(m["kid"]) else "dev" if KID_DEV.match(m["kid"]) else None
    if env != m["env"]:
        e.append("kid/env mismatch")
    if m["env"] == "prod" and m["git"]["dirty"]:
        e.append("prod: git.dirty")
    keys = set()
    for i, x in enumerate(m["entries"]):
        if m["env"] == "prod" and (x["flavor"] != "prod" or x["signer"]["type"] == "none"):
            e.append(f"entries[{i}]: prod needs flavor prod and a signed installer")
        if x["min_version"] is not None and semver(x["min_version"]) > semver(x["version"]):
            e.append(f"entries[{i}]: min_version > version")
        if semver(x["recommended_version"]) > semver(x["version"]):
            e.append(f"entries[{i}]: recommended_version > version")
        k = (x["platform"], x["arch"], x["channel"], x["flavor"], x["kind"])
        if k in keys:
            e.append(f"entries[{i}]: duplicate {k}")
        keys.add(k)
    return e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("manifest")
    ap.add_argument("--pub", action="append", required=True)
    ap.add_argument("--env", choices=["prod", "dev"])
    a = ap.parse_args()
    raw = Path(a.manifest).read_bytes()
    errs = []
    try:
        m = parse(raw)
        c = canon(m).encode("utf-8")
    except (Bad, ValueError) as ex:
        print(f"FAIL: parse/canonical: {ex}")
        return 1
    if c != raw:
        errs.append("not OB-CJ1 canonical")
    s = validate(m, SCHEMA)
    errs += s or rules(m)
    if a.env and m.get("env") != a.env:
        errs.append(f"env {m.get('env')} != {a.env}")
    pubs = {}
    for p in a.pub:
        j = json.loads(Path(p).read_text(encoding="utf-8"))
        for k in j if isinstance(j, list) else [j]:
            pubs[k["kid"]] = (k["env"], base64.urlsafe_b64decode(k["public_raw_b64u"] + "=="))
    if not s:
        pk = pubs.get(m["kid"])
        if not pk or pk[0] != m["env"]:
            errs.append(f"kid {m['kid']} not pinned for env {m['env']}")
        else:
            body = {k: v for k, v in m.items() if k != "sig"}
            msg = LABEL.encode() + b"\x00" + canon(body).encode("utf-8")
            try:
                Ed25519PublicKey.from_public_bytes(pk[1]).verify(base64.urlsafe_b64decode(m["sig"] + "=="), msg)
            except InvalidSignature:
                errs.append("bad signature")
    if errs:
        print("FAIL:\n  " + "\n  ".join(errs))
        return 1
    print(f"OK (python): {m['release_id']} env={m['env']} seq={m['seq']} entries={len(m['entries'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
