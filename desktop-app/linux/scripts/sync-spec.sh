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
# SPEC-VERSION.txt (1.0.11, review L4): the newest spec CHANGELOG heading, the last spec commit and the README summary line
{
  [ -f "$SPEC/CHANGELOG.md" ] && grep -m1 -E "^## 20" "$SPEC/CHANGELOG.md" | sed 's/^## /spec CHANGELOG: /'
  git -C "$SPEC" log -1 --format="spec commit: %h %ad" --date=short -- . 2>/dev/null || true
  [ -f "$SPEC/README.md" ] && grep -E "^- 20" "$SPEC/README.md" | tail -1 || true
} > "$ROOT/spec-vectors/SPEC-VERSION.txt.new"
if [ -s "$ROOT/spec-vectors/SPEC-VERSION.txt.new" ]; then mv "$ROOT/spec-vectors/SPEC-VERSION.txt.new" "$ROOT/spec-vectors/SPEC-VERSION.txt"; else rm -f "$ROOT/spec-vectors/SPEC-VERSION.txt.new"; fi
[ $changed = 1 ] && echo "spec-vectors updated: run scripts/test.sh" || echo "spec-vectors up to date"
