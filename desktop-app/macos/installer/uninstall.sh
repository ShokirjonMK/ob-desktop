#!/bin/bash
# O'chirish: sudo bash uninstall.sh   (IDEMPOTENT: qayta ishga tushirish xavfsiz)
#  1) ishlab turgan nusxa to'xtatiladi (avval: aks holda u ham App Attest assertion yaratib, revoke so'rovi bilan counter navbati to'qnashardi)
#  2) konsol foydalanuvchisi nomidan `ObOvoz --uninstall`: serverga revoke (reason=uninstall), login item o'chiriladi, Keychain tozalanadi
#  3) /Applications/ObOvoz.app o'chiriladi, pkg qaydi unutiladi
#  4) foydalanuvchi sozlamalari (til tanlovi) va keshlar tozalanadi; ilova diskka jurnal YOZMAYDI, shuning uchun jurnal fayli yo'q
# Eslatma: qayta o'rnatishda reg (device_id) O'SHA bo'ladi (seriya/UUID xeshi, APPLE.md §5); revoked/blocked holat saqlanadi.
# Yo'llar qat'iy (absolute), tashqi kirish yo'q; foydalanuvchi nomi faqat /dev/console egasidan va qo'shtirnoq ichida.
set -u
APP="/Applications/ObOvoz.app"
BUNDLE_ID="uz.openbudget.desktop"
[ "$(/usr/bin/id -u)" = "0" ] || { echo "sudo bilan ishga tushiring: sudo bash $0"; exit 1; }
USER_NAME="$(/usr/bin/stat -f%Su /dev/console)"
if [ -n "$USER_NAME" ] && [ "$USER_NAME" != "root" ] && [ "$USER_NAME" != "loginwindow" ] && USER_ID="$(/usr/bin/id -u "$USER_NAME" 2>/dev/null)"; then
  /bin/launchctl asuser "$USER_ID" /usr/bin/pkill -x ObOvoz 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do /usr/bin/pgrep -x ObOvoz >/dev/null 2>&1 || break; /bin/sleep 0.5; done
  if [ -x "$APP/Contents/MacOS/ObOvoz" ]; then
    /bin/launchctl asuser "$USER_ID" /usr/bin/sudo -u "$USER_NAME" "$APP/Contents/MacOS/ObOvoz" --uninstall || true
  fi
  HOME_DIR="$(/usr/bin/dscl . -read "/Users/$USER_NAME" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{print $2}')"
  if [ -n "$HOME_DIR" ] && [ -d "$HOME_DIR/Library" ]; then
    /bin/launchctl asuser "$USER_ID" /usr/bin/sudo -u "$USER_NAME" /usr/bin/defaults delete "$BUNDLE_ID" 2>/dev/null || true
    /bin/rm -f  "$HOME_DIR/Library/Preferences/$BUNDLE_ID.plist"
    /bin/rm -rf "$HOME_DIR/Library/Caches/$BUNDLE_ID" "$HOME_DIR/Library/HTTPStorages/$BUNDLE_ID" \
                "$HOME_DIR/Library/Saved Application State/$BUNDLE_ID.savedState" "$HOME_DIR/Library/Application Support/$BUNDLE_ID"
  fi
else
  echo "OGOHLANTIRISH: konsolda foydalanuvchi yo'q: serverga revoke va Keychain tozalash o'tkazib yuborildi (foydalanuvchi kirgach qayta ishga tushiring)"
  /usr/bin/pkill -x ObOvoz 2>/dev/null || true
fi
/bin/rm -rf "$APP"
/usr/sbin/pkgutil --forget "$BUNDLE_ID" >/dev/null 2>&1 || true
echo "ObOvoz o'chirildi"
