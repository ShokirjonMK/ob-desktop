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
xcodebuild "${ARGS[@]}" -allowProvisioningUpdates build -quiet
APP="$DD/Build/Products/Dev/ObOvoz.app"
# fail-closed: identifikator, jamoa, hardened runtime va ikkala entitlement aynan kutilgandek bo'lmasa — xato
codesign --verify --strict "$APP"
INFO="$(codesign -dv "$APP" 2>&1)"
ENT="$(codesign -d --entitlements :- "$APP" 2>/dev/null)"
echo "$INFO" | grep -q "^Identifier=$BUNDLE\$" || { echo "imzo identifikatori $BUNDLE emas"; exit 1; }
echo "$INFO" | grep -q "^TeamIdentifier=$TEAM\$" || { echo "TeamIdentifier $TEAM emas"; exit 1; }
echo "$INFO" | grep -q "flags=.*runtime" || { echo "hardened runtime yo'q"; exit 1; }
echo "$ENT" | grep -A1 "appattest-environment" | grep -q "<string>development</string>" || { echo "App Attest entitlement development emas"; exit 1; }
echo "$ENT" | grep -q "$TEAM.$BUNDLE" || { echo "keychain-access-groups yo'q"; exit 1; }
mkdir -p "$ROOT/dist/dev"; rm -rf "$ROOT/dist/dev/ObOvoz.app"; cp -R "$APP" "$ROOT/dist/dev/"
echo "OK (faqat sinov, tarqatilmaydi): $ROOT/dist/dev/ObOvoz.app"
echo "keyingi qadam: dist/dev/ObOvoz.app/Contents/MacOS/ObOvoz --selfcheck=attest"
