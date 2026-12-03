#!/usr/bin/env bash
# 1-bosqich (macOS 27 Mac): Apple Development imzosi, Xcode AVTOMATIK imzolash, entitlement = Resources/ObOvoz-Dev.entitlements
# (App Attest `development` + keychain-access-groups). Dev konfiguratsiya (OB_DEV: --selfcheck bor, bootstrap.dev.json). TARQATILMAYDI.
# Talab: Xcode'da Team V845339WXU hisobi kirgan, portalda App ID `uz.openbudget.desktop` (App Attest yoqilgan) — egasi yaratadi.
# -allowProvisioningUpdates: Xcode development profilini o'zi yaratadi/yangilaydi va shu Mac'ni jamoa qurilmalariga qo'shadi (egasi ruxsati: MAC-JAVOBLAR 4).
#   bash scripts/build-dev-signed.sh            -> dist/dev/ObOvoz.app (+ imzo/entitlement tekshiruvi)
#   OB_CHECK_ONLY=1 bash scripts/build-dev-signed.sh   -> faqat sozlamalar (tarmoqsiz, profil yaratmaydi)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# shellcheck source=lib-resolved.sh
. "$ROOT/scripts/lib-resolved.sh"
ob_resolved_guard "$ROOT"   # Package.resolved: yig'ishdan oldingi holat chiqishda tiklanadi (foydalanuvchi o'zgarishi saqlanadi)
TEAM="V845339WXU"; BUNDLE="uz.openbudget.desktop"
[ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] || { echo "Apple Silicon Mac kerak"; exit 1; }
command -v xcodegen >/dev/null || { echo "xcodegen kerak: brew install xcodegen"; exit 1; }
# Xcode tanlangan va macOS SDK >= 27 (aks holda aniq sabab va yechim bilan to'xtaydi)
/usr/bin/python3 -I scripts/build_diag.py toolchain
DD="${OB_DERIVED:-$ROOT/build/dev-dd}"
ARGS=(-project ObOvoz.xcodeproj -scheme ObOvoz -configuration Dev -destination 'platform=macOS,arch=arm64' -derivedDataPath "$DD"
      CODE_SIGN_STYLE=Automatic DEVELOPMENT_TEAM="$TEAM" CODE_SIGN_IDENTITY="Apple Development" PROVISIONING_PROFILE_SPECIFIER=
      CODE_SIGN_ENTITLEMENTS=Resources/ObOvoz-Dev.entitlements)
OB_TEAM_ID="$TEAM" xcodegen generate --spec project.yml >/dev/null
/usr/bin/python3 -I scripts/check-release.py Dev
/usr/bin/python3 -I scripts/check-bootstrap.py Resources/bootstrap.dev.json dev
if [ "${OB_CHECK_ONLY:-0}" = "1" ]; then
  xcodebuild "${ARGS[@]}" -showBuildSettings 2>/dev/null | grep -E '^ *(PRODUCT_BUNDLE_IDENTIFIER|DEVELOPMENT_TEAM|CODE_SIGN_STYLE|CODE_SIGN_IDENTITY|CODE_SIGN_ENTITLEMENTS|ENABLE_HARDENED_RUNTIME|SWIFT_ACTIVE_COMPILATION_CONDITIONS|OB_BOOTSTRAP_FILE) ='
  exit 0
fi
mkdir -p "$DD"; LOG="$DD/xcodebuild-dev.log"
# xato bo'lsa jurnaldan ma'lum sabab (hisob yo'q, App Attest capability, profil, sertifikat, qurilma, keychain qulfi) va yechim chop etiladi
if ! xcodebuild "${ARGS[@]}" -allowProvisioningUpdates build -quiet 2>&1 | tee "$LOG"; then
  /usr/bin/python3 -I scripts/build_diag.py explain "$LOG"; exit 1
fi
APP="$DD/Build/Products/Dev/ObOvoz.app"
# fail-closed, STRUKTURAVIY (plistlib): identifikator, jamoa, Apple Development, hardened runtime biti, App Attest `development`,
# keychain-access-groups AYNAN [TEAM.BUNDLE], embedded.provisionprofile mosligi (App ID, muddat, sertifikat, shu Mac). Tafsilot: scripts/verify_signed_app.py
/usr/bin/python3 -I scripts/verify_signed_app.py "$APP" --identity apple-development --env development
mkdir -p "$ROOT/dist/dev"; rm -rf "$ROOT/dist/dev/ObOvoz.app"; cp -R "$APP" "$ROOT/dist/dev/"
echo "OK (faqat sinov, tarqatilmaydi): $ROOT/dist/dev/ObOvoz.app"
echo "keyingi qadam: dist/dev/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck=attest"
