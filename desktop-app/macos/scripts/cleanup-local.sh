#!/usr/bin/env bash
# Mahalliy sinovdan keyin tozalash (FAQAT shu Mac): ishlab turgan ObOvoz to'xtatiladi, `--uninstall` (login item o'chiriladi,
# ro'yxatdan o'tgan bo'lsa serverga revoke, Keychain tozalanadi), mahalliy yig'ma papkalari o'chiriladi. Idempotent.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="${1:-$ROOT/dist/local/ObOvoz.app}"
/usr/bin/pkill -x ObOvoz 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10; do /usr/bin/pgrep -x ObOvoz >/dev/null 2>&1 || break; /bin/sleep 0.5; done
if [ -x "$APP/Contents/MacOS/ObOvoz" ]; then
  "$APP/Contents/MacOS/ObOvoz" --uninstall && echo "login item o'chirildi, ilova ma'lumotlari tozalandi ($APP)"
else
  echo "ilova topilmadi: $APP (login item tozalanmadi)"
fi
/usr/bin/pgrep -x ObOvoz >/dev/null 2>&1 && echo "OGOHLANTIRISH: ObOvoz hali ishlayapti" || echo "ObOvoz ishlamayapti"
