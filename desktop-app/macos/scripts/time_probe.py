#!/usr/bin/env python3
"""`GET /api/desktop/v1/time` javobini tekshirish (field-test.sh). Kirish (stdin): tana, oxirgi qatorda HTTP kodi (`curl -w '\\n%{http_code}'`).

Faqat 200 VA haqiqiy v1 konverti `{"data":{"server_time":<ms>}}` (ObCore.TimeBody, Engine.syncTime, tools/mock-gw bilan bir xil) = OK.
Proksining 200 HTML sahifasi ("Tayyorlanmoqda"), bo'sh/buzuq tana, `server_time` yo'q yoki ms oralig'ida emas = yaroqsiz.
Chiqish: stdout `ok <server_time_ms>` (0) yoki `bad <sabab>` (1). Sir chop etilmaydi (tana chiqarilmaydi).
"""
import json
import sys

VALID_MS = (1_500_000_000_000, 4_102_444_800_000)


def check(raw):
    body, _, code = raw.rpartition("\n")
    code = code.strip()
    if code != "200":
        return False, "http_" + (code if code.isdigit() else "0")
    if not body.strip():
        return False, "empty"
    try:
        doc = json.loads(body)
    except ValueError:
        return False, "not_json"
    data = doc.get("data") if isinstance(doc, dict) else None
    st = data.get("server_time") if isinstance(data, dict) else None
    if isinstance(st, bool) or not isinstance(st, int):
        return False, "no_server_time"
    if not VALID_MS[0] <= st <= VALID_MS[1]:
        return False, "server_time_range"
    return True, str(st)


def main():
    ok, v = check(sys.stdin.read())
    print(("ok " if ok else "bad ") + v)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
