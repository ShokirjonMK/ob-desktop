#!/usr/bin/env bash
# 1.1.10: Mac App Store ARXIVI va imzo tekshiruvi (Developer ID yo'li: scripts/build-mac.sh, Dev lokal: scripts/build-local.sh — o'zgarmagan).
# App Store Connect'ga YUKLASH BU SKRIPTDA YO'Q (export faqat mahalliy papkaga: destination=export). Topshirish egasining qarori bilan
# Xcode Organizer yoki Transporter orqali, alohida. Store yig'masi hozircha fail-closed (ObCore.AppStoreChannel, docs/APP-STORE.md §3).
#
#   OB_PROFILE_MAS="ObOvoz Mac App Store" \     # Mac App Store provisioning profile (App Attest capability bilan), App ID uz.openbudget.desktop
#   OB_APP_CERT_MAS="Apple Distribution" \      # (standart) Apple Distribution sertifikati keychain'da
#   OB_PKG_CERT_MAS="3rd Party Mac Developer Installer" \   # (standart) Mac Installer Distribution sertifikati
#   bash scripts/build-appstore.sh              # -> build/appstore/ObOvoz.xcarchive (+ export/ObOvoz.pkg)
#   bash scripts/build-appstore.sh --check      # faqat statik tekshiruv (Mac'da imzo kerak emas)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# shellcheck source=lib-resolved.sh
. "$ROOT/scripts/lib-resolved.sh"
ob_resolved_guard "$ROOT"
: "${OB_TEAM_ID:=V845339WXU}"
BUNDLE_ID=uz.openbudget.desktop   # qat'iy (ObCore.AppStoreChannel.bundleID)
echo "== 1) Statik tekshiruv (AppStore konfiguratsiyasi, entitlements, scheme, bootstrap)"
# OB_STORE_FINAL=1: Store'ga YUBORISH yig'masi (prod bootstrap, hech bir -dev kalit ID). Standart = TestFlight/demo (bootstrap.prod-demo.json).
FINAL="${OB_STORE_FINAL:-0}"
if [ "$FINAL" = "1" ]; then
  /usr/bin/python3 -I scripts/check-release.py AppStore --final || { echo "check-release.py AppStore --final: yaroqsiz (prod bootstrap/kalit marosimi kerak), to'xtatildi"; exit 1; }
  BOOT=Resources/bootstrap.prod.json
else
  /usr/bin/python3 -I scripts/check-release.py AppStore || { echo "check-release.py AppStore: yaroqsiz, to'xtatildi"; exit 1; }
  BOOT=Resources/bootstrap.prod-demo.json   # project.yml AppStore OB_BOOTSTRAP_FILE (demo domen, -dev kalitlar): Store'ga yuborish uchun EMAS
  echo "OGOHLANTIRISH: DEMO bootstrap (dk-*-dev kalitlari). Store'ga yuborish uchun OB_STORE_FINAL=1"
fi
[ -f "$BOOT" ] || { echo "$BOOT yo'q"; exit 1; }
/usr/bin/python3 -I scripts/check-bootstrap.py "$BOOT" prod || { echo "$BOOT yaroqsiz"; exit 1; }
[ "${1:-}" = "--check" ] && { echo "statik tekshiruv: OK"; exit 0; }

[ "$(uname -s)" = "Darwin" ] || { echo "Arxiv faqat macOS'da"; exit 1; }
command -v xcodegen >/dev/null || { echo "xcodegen kerak: brew install xcodegen"; exit 1; }
: "${OB_PROFILE_MAS:?OB_PROFILE_MAS kerak (Mac App Store provisioning profile, App Attest capability bilan)}"
OB_APP_CERT_MAS="${OB_APP_CERT_MAS:-Apple Distribution}"
OB_PKG_CERT_MAS="${OB_PKG_CERT_MAS:-3rd Party Mac Developer Installer}"
export OB_TEAM_ID OB_PROFILE_MAS
/usr/bin/python3 -I scripts/verify_signed_app.py --preflight-profile --identity app-store --env production --profile "$OB_PROFILE_MAS"
BUILD="$ROOT/build/appstore"; rm -rf "$BUILD"; mkdir -p "$BUILD"
# SwiftPM may not be able to open a nested sandbox on managed build hosts.
case "${OB_STORE_NATIVE:-0}" in
  0) xcodegen generate --spec project.yml ;;
  1) /usr/bin/python3 -I -B scripts/store_native.py > "$BUILD/native.yml"
     xcodegen generate --spec "$BUILD/native.yml" --project "$ROOT" --project-root "$ROOT" ;;
  *) echo "OB_STORE_NATIVE 0 yoki 1 bo‘lishi kerak"; exit 1 ;;
esac

echo "== 2) Archive (scheme ObOvoz-AppStore, konfiguratsiya AppStore)"
if ! ob_xcodebuild -project ObOvoz.xcodeproj -scheme ObOvoz-AppStore -configuration AppStore -destination 'generic/platform=macOS' \
  -derivedDataPath "$BUILD/DerivedData" -archivePath "$BUILD/ObOvoz.xcarchive" DEVELOPMENT_TEAM="$OB_TEAM_ID" CODE_SIGN_IDENTITY="$OB_APP_CERT_MAS" \
  PROVISIONING_PROFILE_SPECIFIER="$OB_PROFILE_MAS" OB_BOOTSTRAP_FILE="$(basename "$BOOT")" archive 2>&1 | tee "$BUILD/xcodebuild-archive.log"; then
  /usr/bin/python3 -I scripts/build_diag.py explain "$BUILD/xcodebuild-archive.log"; exit 1
fi
APP="$BUILD/ObOvoz.xcarchive/Products/Applications/ObOvoz.app"
[ -d "$APP" ] || { echo "arxivda ObOvoz.app yo'q"; exit 1; }
cmp -s "$BOOT" "$APP/Contents/Resources/bootstrap.json" || { echo "Arxivdagi bootstrap tanlangan faylga mos kelmadi"; exit 1; }
if [ "$FINAL" = "1" ] && /usr/bin/grep -q -- '-dev"' "$APP/Contents/Resources/bootstrap.json"; then
  echo "arxivdagi bootstrap.json da -dev kalit ID bor: Store uchun yaroqsiz"; exit 1
fi

echo "== 3) Arxiv tekshiruvi (imzo, sandbox, entitlements, OS/arch, ikonka, privacy manifest)"
# imzo + entitlements + profil: mavjud strukturaviy tekshiruv (verify_signed_app.py). Majburiy va AYNAN: Identifier, TeamIdentifier,
# Apple Distribution, keychain-access-groups = [TEAM.BUNDLE], application-identifier = TEAM.BUNDLE, team-identifier = TEAM,
# app-sandbox/network.client = true, App Attest production; boshqa kalit yo'q; Mac App Store profili.
/usr/bin/python3 -I scripts/verify_signed_app.py "$APP" --identity app-store --env production
PL="$APP/Contents/Info.plist"
[ "$(plutil -extract CFBundleIdentifier raw -o - "$PL")" = "$BUNDLE_ID" ] || { echo "CFBundleIdentifier $BUNDLE_ID emas"; exit 1; }
[ "$(plutil -extract LSMinimumSystemVersion raw -o - "$PL")" = "27.0" ] || { echo "LSMinimumSystemVersion 27.0 emas (App Attest 27+)"; exit 1; }
if plutil -extract NSAppTransportSecurity raw -o - "$PL" >/dev/null 2>&1; then echo "Info.plist da NSAppTransportSecurity bor"; exit 1; fi
[ "$(lipo -archs "$APP/Contents/MacOS/ObOvoz")" = "arm64" ] || { echo "faqat arm64 bo'lishi kerak"; exit 1; }
[ -f "$APP/Contents/Resources/PrivacyInfo.xcprivacy" ] || { echo "PrivacyInfo.xcprivacy bundle'da yo'q"; exit 1; }
[ -f "$APP/Contents/Resources/Assets.car" ] && [ "$(plutil -extract CFBundleIconName raw -o - "$PL" 2>/dev/null)" = "AppIcon" ] \
  || { echo "AppIcon (Assets.car / CFBundleIconName) yo'q"; exit 1; }
[ -f "$APP/Contents/embedded.provisionprofile" ] || { echo "embedded.provisionprofile yo'q"; exit 1; }
DBGLEFT="$(find "$APP" \( -name "*.dSYM" -o -name "*.swiftmodule" \))"
[ -z "$DBGLEFT" ] || { echo "bundle ichida debug artefakt bor"; exit 1; }

echo "== 4) Export (app-store-connect, FAQAT mahalliy: destination=export, yuklash YO'Q)"
cat > "$BUILD/export.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>method</key><string>app-store-connect</string>
  <key>destination</key><string>export</string>
  <key>teamID</key><string>$OB_TEAM_ID</string>
  <key>signingStyle</key><string>manual</string>
  <key>signingCertificate</key><string>$OB_APP_CERT_MAS</string>
  <key>installerSigningCertificate</key><string>$OB_PKG_CERT_MAS</string>
  <key>provisioningProfiles</key><dict><key>$BUNDLE_ID</key><string>$OB_PROFILE_MAS</string></dict>
</dict></plist>
EOF
if ! ob_xcodebuild -exportArchive -archivePath "$BUILD/ObOvoz.xcarchive" -exportPath "$BUILD/export" -exportOptionsPlist "$BUILD/export.plist" \
  2>&1 | tee "$BUILD/xcodebuild-export.log"; then
  /usr/bin/python3 -I scripts/build_diag.py explain "$BUILD/xcodebuild-export.log"; exit 1
fi
PKG="$(find "$BUILD/export" -maxdepth 1 -name '*.pkg' | head -1)"
[ -n "$PKG" ] || { echo "export .pkg topilmadi"; exit 1; }
pkgutil --check-signature "$PKG"
echo "ARXIV: $BUILD/ObOvoz.xcarchive"
echo "PKG (yuklanmagan): $PKG  sha256=$(shasum -a 256 "$PKG" | cut -d' ' -f1)"
if [ "$FINAL" = "1" ]; then
  echo "Store arxivi tayyor. Apple’ga yuklanmadi."
else
  echo "TestFlight uchun demo arxiv. App Review uchun production konfiguratsiyasi bilan qayta yig‘ing."
fi
