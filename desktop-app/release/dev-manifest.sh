#!/usr/bin/env bash
# DEV: signed manifest + panel row for the CURRENT windows/dist installer of one flavor (OB_FLAVOR=lan (default) | demo; no network). Keys: $OB_KEYS (default ~/ob-keys), outside the repo.
# Run again after EVERY rebuild of dist/ (the MSI hash changes even for the same version). Output: release/out/<ver>-<flavor>/{release-manifest.v1.json,panel-row.json}
# OB_HOST = public host in panel-row url (default <host>; demo: demo.openbudget.uz)
set -euo pipefail
cd "$(dirname "$0")"
FLAVOR="${OB_FLAVOR:-lan}"; HOST="${OB_HOST:-<host>}"
K="${OB_KEYS:-$HOME/ob-keys}"; KW="$(cd "$K" && pwd -W 2>/dev/null || pwd)"
VER="$(sed -n '1s/.*version=\([0-9.]*\).*/\1/p' ../windows/dist/SIZES-$FLAVOR.txt)"
SEQ="${OB_SEQ:-$(date -u +%Y%m%d%H%M)}"
OUT="out/$VER-$FLAVOR"
node make-manifest.mjs build --env dev --platforms windows --flavors "$FLAVOR" --channel stable --seq "$SEQ" --git-dirty true \
  --key "$KW/dk-rel-dev-1.secret.json" --rel2-key "$KW/MKdev-rel-2026.secret.json" --rel2-kcert "$KW/MKdev-rel-2026.kcert.json" --out "$OUT/release-manifest.v1.json" >/dev/null
node verify-manifest.mjs "$OUT/release-manifest.v1.json" --pub "$KW/dk-rel-dev-1.pub.json" --env dev --root-pub "$KW/dev-roots.json" --dist windows=../windows/dist
node -e '
const fs=require("fs"),m=JSON.parse(fs.readFileSync(process.argv[1])),e=m.entries[0],d=e.docs_v2[0];
const row={os:"windows",arch:"x64",channel:"stable",distro:"*",latest_version:e.version,sha256:e.sha256,size:e.size,url:"https://"+process.argv[3]+"/desktop-dist/"+e.file,
  release_v2:{manifest:d,rel_kc:m.kc_v2}};
fs.writeFileSync(process.argv[2],JSON.stringify(row,null,1)+"\n");console.log("panel-row:",process.argv[2]);' "$OUT/release-manifest.v1.json" "$OUT/panel-row.json" "$HOST"
