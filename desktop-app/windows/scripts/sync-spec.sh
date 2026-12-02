#!/usr/bin/env bash
# desktop-app/spec dagi test vektorlari va sxemalarni shu papkaga (windows/spec) nusxalaydi.
# Windows papkasi boshqa papkalarga bog'liq emas: build va testlar faqat windows/ dan ishlaydi.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${1:-$HERE/../spec}"
[ -d "$SRC/test-vectors" ] || { echo "spec topilmadi: $SRC" >&2; exit 1; }
diff -rq "$SRC/test-vectors" "$HERE/spec/test-vectors" || true
diff -rq "$SRC/schemas" "$HERE/spec/schemas" || true
rm -rf "$HERE/spec/test-vectors" "$HERE/spec/schemas"
cp -r "$SRC/test-vectors" "$SRC/schemas" "$HERE/spec/"
echo "spec nusxasi yangilandi: $HERE/spec"
