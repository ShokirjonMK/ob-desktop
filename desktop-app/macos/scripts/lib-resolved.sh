# shellcheck shell=bash
# Package.resolved himoyasi (build-local.sh, build-dev-signed.sh, build-mac.sh `source` qiladi).
# macOS'da SwiftPM (xcodebuild / swift test) Package.resolved ni o'chiradi yoki qayta yozadi (bog'liqlik faqat Linux'da: swift-crypto).
# Eski usul `git checkout -- Package.resolved` foydalanuvchining commit qilinmagan o'zgarishini ham yo'q qilardi va yig'ma xato bilan
# to'xtasa umuman ishlamasdi. Endi: yig'ishdan OLDINGI holat nusxalanadi va chiqishda (xato bo'lsa ham, trap EXIT) aynan shu holat tiklanadi.
# Fayl oldin yo'q bo'lsa unga tegilmaydi (faqat eslatma).
ob_resolved_guard() { # $1 = macos papkasi
  OB_RESOLVED_FILE="$1/Package.resolved"
  OB_RESOLVED_SNAP="$(mktemp "${TMPDIR:-/tmp}/ob-resolved.XXXXXX")"
  if [ -f "$OB_RESOLVED_FILE" ]; then cp -p "$OB_RESOLVED_FILE" "$OB_RESOLVED_SNAP"; OB_RESOLVED_HAD=1; else OB_RESOLVED_HAD=0; fi
  trap ob_resolved_restore EXIT
}

ob_resolved_restore() {
  if [ "${OB_RESOLVED_HAD:-0}" = 1 ]; then
    if ! cmp -s "$OB_RESOLVED_SNAP" "$OB_RESOLVED_FILE" 2>/dev/null; then
      cp -p "$OB_RESOLVED_SNAP" "$OB_RESOLVED_FILE"
      echo "Package.resolved yig'ishdan oldingi holatiga qaytarildi" >&2
    fi
  elif [ ! -f "$OB_RESOLVED_FILE" ]; then
    echo "eslatma: Package.resolved yo'q (yig'ishdan oldin ham yo'q edi); Linux testlari uchun: git checkout -- Package.resolved" >&2
  fi
  rm -f "$OB_RESOLVED_SNAP"
}

# Only Xcode should see the temporary profiles. Keep Keychain and notarytool in the real session.
ob_xcodebuild() {
  if [ -n "${OB_XCODE_PROFILE_HOME:-}" ]; then
    CFFIXED_USER_HOME="$OB_XCODE_PROFILE_HOME" xcodebuild "$@"
  else
    xcodebuild "$@"
  fi
}
