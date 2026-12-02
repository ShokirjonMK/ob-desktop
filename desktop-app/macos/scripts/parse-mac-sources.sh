#!/usr/bin/env bash
# Mac'ga xos manbalarni (ObMac, ObOvozApp) Linux swift konteynerida FAQAT SINTAKSIS bo'yicha tekshiradi (swiftc -parse:
# tur tekshiruvi yo'q, AppKit/IOKit/DeviceCheck kerak emas). To'liq kompilyatsiya faqat Mac'da (scripts/build-mac.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HROOT="$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))"
export MSYS_NO_PATHCONV=1
docker rm -f obmac-parse >/dev/null 2>&1 || true
docker run --rm --name obmac-parse --cpus 2 --memory 1g -v "$HROOT":/work/macos -w /work/macos "${OBMAC_IMAGE:-swift:6.1-jammy}" \
  bash -c 'set -e; for f in Sources/ObMac/*.swift Sources/ObOvozApp/*.swift; do swiftc -parse -D os_macOS "$f" && echo "OK $f"; done'
