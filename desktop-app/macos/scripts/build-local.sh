#!/usr/bin/env bash
# FAQAT shu Mac'da mahalliy sinov: Dev konfiguratsiya (OB_DEV, bootstrap.dev.json), ad-hoc imzo, Resources/ObOvoz-Local.entitlements.
# Provisioning profile va Developer ID KERAK EMAS; natija TARQATILMAYDI (Gatekeeper rad etadi, App Attest/Keychain ishlamaydi).
# Haqiqiy yig'ma: scripts/build-mac.sh (Apple Development profili / Developer ID + notarizatsiya).
#   bash scripts/build-local.sh          -> dist/local/ObOvoz.app + dist/local/ObOvoz-<ver>-macOS-dev-local-UNSIGNED.zip
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[ "$(uname -s)" = "Darwin" ] || { echo "Bu skript faqat macOS'da ishlaydi"; exit 1; }
command -v xcodegen >/dev/null || { echo "xcodegen kerak: brew install xcodegen"; exit 1; }
DD="${OB_DERIVED:-$ROOT/build/local-dd}"
OUT="$ROOT/dist/local"
OB_TEAM_ID="${OB_TEAM_ID:-V845339WXU}" xcodegen generate --spec project.yml >/dev/null
xcodebuild -project ObOvoz.xcodeproj -scheme ObOvoz -configuration Dev -destination 'platform=macOS,arch=arm64' -derivedDataPath "$DD" \
  CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= PROVISIONING_PROFILE_SPECIFIER= \
  CODE_SIGN_ENTITLEMENTS=Resources/ObOvoz-Local.entitlements OTHER_CODE_SIGN_FLAGS="--options runtime" build -quiet
APP="$DD/Build/Products/Dev/ObOvoz.app"
codesign --verify --strict "$APP"
VER=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$APP/Contents/Info.plist")
mkdir -p "$OUT"; rm -rf "$OUT/ObOvoz.app" "$OUT"/*-UNSIGNED.zip
cp -R "$APP" "$OUT/"
ZIP="$OUT/ObOvoz-$VER-macOS-dev-local-UNSIGNED.zip"
ditto -c -k --keepParent "$OUT/ObOvoz.app" "$ZIP"
# Package.resolved: macOS'da SwiftPM uni o'chiradi (Linux bog'liqligi) — qaytariladi
git -C "$ROOT" checkout -- Package.resolved 2>/dev/null || true
echo "MAHALLIY (tarqatilmaydi): $OUT/ObOvoz.app"
echo "zip: $ZIP  sha256=$(shasum -a 256 "$ZIP" | cut -d' ' -f1)  $(du -h "$ZIP" | cut -f1)"
