#!/usr/bin/env bash
# git pre-commit: desktop-app/macos/Package.resolved o'chirilmasin (macOS'da SwiftPM uni o'chiradi: bog'liqlik faqat Linux'da, swift-crypto).
# O'rnatish: bash desktop-app/macos/scripts/install-hooks.sh
set -euo pipefail
TOP="$(git rev-parse --show-toplevel)"
F="desktop-app/macos/Package.resolved"
git -C "$TOP" cat-file -e "HEAD:$F" 2>/dev/null || exit 0   # HEAD'da yo'q bo'lsa tekshiruv kerak emas
if git -C "$TOP" diff --cached --name-status -- "$F" | grep -q '^D'; then
  echo "pre-commit: $F commit'da o'chirilgan. Linux testlari uchun kerak — qaytaring: git restore --staged --worktree $F" >&2
  exit 1
fi
if [ ! -f "$TOP/$F" ]; then
  git -C "$TOP" checkout -- "$F"
  echo "pre-commit: OGOHLANTIRISH: $F ishchi nusxada o'chgan edi (SwiftPM, macOS) — qaytarildi" >&2
fi
exit 0
