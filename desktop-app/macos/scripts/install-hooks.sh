#!/usr/bin/env bash
# Mahalliy git hook'larini o'rnatadi (.git/hooks; repo sozlamasi o'zgarmaydi). Mavjud boshqa pre-commit bo'lsa ustidan yozmaydi.
set -euo pipefail
TOP="$(git rev-parse --show-toplevel)"
HOOK="$(git -C "$TOP" rev-parse --git-path hooks)/pre-commit"
case "$HOOK" in /*) ;; *) HOOK="$TOP/$HOOK" ;; esac
LINE='bash "$(git rev-parse --show-toplevel)/desktop-app/macos/scripts/pre-commit-hook.sh"'
if [ -f "$HOOK" ] && ! grep -qF "pre-commit-hook.sh" "$HOOK"; then
  echo "$HOOK allaqachon bor: quyidagi qatorni qo'lda qo'shing:"; echo "  $LINE"; exit 1
fi
printf '#!/usr/bin/env bash\nset -e\n%s\n' "$LINE" > "$HOOK"
chmod +x "$HOOK"
echo "o'rnatildi: $HOOK"
