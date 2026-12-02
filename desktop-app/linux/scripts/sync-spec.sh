#!/usr/bin/env bash
# Refresh spec-vectors/ (test vectors + JSON schemas) from ../spec and show what changed. Build and tests use only the copy.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC="${1:-$ROOT/../spec}"
[ -d "$SPEC/test-vectors" ] || { echo "spec not found at $SPEC"; exit 1; }
changed=0
for d in test-vectors schemas; do
  mkdir -p "$ROOT/spec-vectors/$d"
  if ! diff -rq "$SPEC/$d" "$ROOT/spec-vectors/$d" >/dev/null 2>&1; then
    echo "== $d differs:"; diff -rq "$SPEC/$d" "$ROOT/spec-vectors/$d" || true; changed=1
  fi
  rm -rf "$ROOT/spec-vectors/$d"; cp -r "$SPEC/$d" "$ROOT/spec-vectors/$d"
done
[ -f "$SPEC/README.md" ] && grep -m1 -E "^- 20" "$SPEC/README.md" > /dev/null && grep -E "^- 20" "$SPEC/README.md" | tail -1 > "$ROOT/spec-vectors/SPEC-VERSION.txt" || true
[ $changed = 1 ] && echo "spec-vectors updated: run scripts/test.sh" || echo "spec-vectors up to date"
