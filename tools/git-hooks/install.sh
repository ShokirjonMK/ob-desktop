#!/usr/bin/env bash
# ob-desktop: post-commit Telegram hookini FAQAT shu repoga lokal o'rnatadi (.git/hooks/post-commit).
# Global git sozlamasiga va core.hooksPath ga tegmaydi. Mavjud post-commit saqlanadi: post-commit.local ga ko'chiriladi va
# yangi hook avval uni chaqiradi. Qayta ishga tushirish xavfsiz (idempotent).
set -euo pipefail
top=$(git rev-parse --show-toplevel)
hooks=$(git rev-parse --absolute-git-dir)/hooks
hook="$hooks/post-commit"
marker="# ob-desktop telegram post-commit"

if [ -f "$hook" ] && ! grep -q "$marker" "$hook"; then
  mv "$hook" "$hook.local"
  echo "mavjud post-commit saqlandi: post-commit.local"
fi

cat > "$hook" <<'EOF'
#!/usr/bin/env bash
# ob-desktop telegram post-commit (tools/git-hooks/install.sh o'rnatgan)
d=$(dirname "$0")
[ -x "$d/post-commit.local" ] && "$d/post-commit.local" "$@"
top=$(git rev-parse --show-toplevel)
# fonda: commit kutmaydi va xato commitni buzmaydi
( nohup python3 "$top/tools/git-hooks/post_commit_telegram.py" "$(git rev-parse HEAD)" >/dev/null 2>&1 & ) || true
exit 0
EOF
chmod +x "$hook"
echo "o'rnatildi: $hook"
