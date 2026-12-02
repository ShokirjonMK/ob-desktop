#!/usr/bin/env bash
# desktop-app/spec -> desktop-app/macos/spec nusxasi (test vektorlari, sxemalar, normativ matnlar). Testlar FAQAT nusxani o'qiydi.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC="${1:-$ROOT/../spec}"
[ -d "$SPEC/test-vectors" ] || { echo "spec topilmadi: $SPEC"; exit 1; }
changed=0
for d in test-vectors schemas; do
  mkdir -p "$ROOT/spec/$d"
  if ! diff -rq "$SPEC/$d" "$ROOT/spec/$d" >/dev/null 2>&1; then echo "== $d farq qiladi:"; diff -rq "$SPEC/$d" "$ROOT/spec/$d" || true; changed=1; fi
  rm -rf "$ROOT/spec/$d"; cp -r "$SPEC/$d" "$ROOT/spec/$d"
done
for f in README.md PROTOCOL.md LOCAL-PORT.md INVENTORY.md CRYPTO.md TAMPER.md PANEL-SETTINGS.md CONFORMANCE.md APPLE.md; do
  [ -f "$SPEC/$f" ] && cp "$SPEC/$f" "$ROOT/spec/$f"
done
grep -E "^- 20" "$SPEC/README.md" | tail -1 > "$ROOT/spec/SPEC-VERSION.txt" || true
[ $changed = 1 ] && echo "spec yangilandi: scripts/test-core-linux.sh ni ishga tushiring" || echo "spec nusxasi dolzarb"
