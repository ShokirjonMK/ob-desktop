#!/usr/bin/env bash
# desktop-app <-> GitHub (ShokirjonMK/ob-desktop) sinxronlash. Gitea monoreposi (ob) asosiy; Mac GitHub'dan ishlaydi
# (Mac lokal tarmoqqa kira olmaydi). Repo ildizida desktop-app/ papkasi bor, ya'ni yo'llar monorepo bilan bir xil.
#
#   bash desktop-app/scripts/sync-github.sh status         holat (kim oldinda)
#   bash desktop-app/scripts/sync-github.sh to-github      monorepo desktop-app -> GitHub (commit + push)
#   bash desktop-app/scripts/sync-github.sh from-github    GitHub -> monorepo desktop-app (faylga yoziladi; commit qilmaydi)
#   bash desktop-app/scripts/sync-github.sh from-github --commit   ... va monorepo commit + Gitea push
#
# Qoidalar: to-github faqat GitHub'da import qilinmagan commit YO'Q bo'lsa ishlaydi (aks holda avval from-github);
# from-github monorepo desktop-app'da commit qilinmagan o'zgarish bo'lsa to'xtaydi. Hech narsa --force bilan yozilmaydi.
# Muhit: OB_GH_URL (standart https://github.com/ShokirjonMK/ob-desktop.git), OB_GH_DIR (standart ~/ob-desktop-sync).
set -euo pipefail

URL="${OB_GH_URL:-https://github.com/ShokirjonMK/ob-desktop.git}"
DIR="${OB_GH_DIR:-$HOME/ob-desktop-sync}"
MONO="$(git rev-parse --show-toplevel)"
cmd="${1:-status}"; shift || true

[ -d "$DIR/.git" ] || git clone -q "$URL" "$DIR"
git -C "$DIR" fetch -q origin
git -C "$DIR" checkout -q main 2>/dev/null || true
REMOTE_HEAD="$(git -C "$DIR" rev-parse --verify -q origin/main 2>/dev/null || echo none)"
STATE="$DIR/.git/ob-last-imported"
LAST="$(cat "$STATE" 2>/dev/null || echo none)"

case "$cmd" in
status)
  echo "GitHub origin/main : $REMOTE_HEAD"
  echo "oxirgi import      : $LAST"
  [ "$REMOTE_HEAD" = "$LAST" ] && echo "GitHub'da import qilinmagan commit yo'q" || echo "GitHub'da yangi commit bor -> from-github"
  git -C "$MONO" status --short -- desktop-app | head -20
  ;;
to-github)
  if [ "$REMOTE_HEAD" != "none" ] && [ "$REMOTE_HEAD" != "$LAST" ]; then
    echo "GitHub'da import qilinmagan commit bor ($REMOTE_HEAD). Avval: from-github"; exit 1
  fi
  [ "$REMOTE_HEAD" != "none" ] && git -C "$DIR" reset -q --hard origin/main
  rm -rf "$DIR/desktop-app"
  (cd "$MONO" && git ls-files -co --exclude-standard desktop-app | tar -cf - -T -) | tar -xf - -C "$DIR"
  [ -f "$MONO/desktop-app/GITHUB-README.md" ] && cp "$MONO/desktop-app/GITHUB-README.md" "$DIR/README.md"
  git -C "$DIR" add -A
  if git -C "$DIR" diff --cached --quiet; then echo "o'zgarish yo'q"; exit 0; fi
  MSG="${OB_SYNC_MSG:-sync: monorepo desktop-app $(git -C "$MONO" log -1 --format=%h)}"
  git -C "$DIR" commit -q -m "$MSG"
  git -C "$DIR" push -q origin HEAD:main
  git -C "$DIR" rev-parse HEAD > "$STATE"
  echo "GitHub'ga yuborildi: $(git -C "$DIR" rev-parse --short HEAD)"
  ;;
from-github)
  if [ -n "$(git -C "$MONO" status --porcelain -- desktop-app)" ]; then
    echo "monorepo desktop-app'da commit qilinmagan o'zgarish bor; avval commit qiling"; exit 1
  fi
  [ "$REMOTE_HEAD" = "none" ] && { echo "GitHub bo'sh"; exit 1; }
  git -C "$DIR" reset -q --hard origin/main
  # GitHub'da o'chirilgan fayllar ham o'chiriladi (faqat kuzatiladigan fayllar bo'yicha)
  (cd "$MONO" && git ls-files desktop-app) | while read -r f; do [ -e "$DIR/$f" ] || rm -f "$MONO/$f"; done
  (cd "$DIR" && tar -cf - desktop-app) | tar -xf - -C "$MONO"
  echo "$REMOTE_HEAD" > "$STATE"
  git -C "$MONO" status --short -- desktop-app | head -30
  if [ "${1:-}" = "--commit" ]; then
    git -C "$MONO" add desktop-app
    git -C "$MONO" diff --cached --quiet && { echo "o'zgarish yo'q"; exit 0; }
    git -C "$MONO" commit -q -m "desktop-app: GitHub (ob-desktop) dan sinxronlandi ${REMOTE_HEAD:0:8}"
    git -C "$MONO" ls-remote origin >/dev/null 2>&1 || true
    git -C "$MONO" push -q origin HEAD
    echo "monorepo (Gitea) ga yuborildi"
  else
    echo "Fayllar yozildi, commit qilinmadi (--commit bilan commit + push)."
  fi
  ;;
*) echo "ishlatish: status | to-github | from-github [--commit]"; exit 2 ;;
esac
