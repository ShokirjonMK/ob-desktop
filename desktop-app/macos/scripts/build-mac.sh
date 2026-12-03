#!/usr/bin/env bash
# FAQAT Mac'da (Apple Silicon, Xcode 27+, macOS 27 SDK): .app -> imzo (hardened runtime) -> .pkg -> imzo -> notarizatsiya -> staple.
#
#   OB_TEAM_ID=XXXXXXXXXX \
#   OB_PROFILE="ObOvoz Developer ID"            # App Attest capability'li Developer ID provisioning profile nomi
#   OB_APP_CERT="Developer ID Application: <Tashkilot> (XXXXXXXXXX)" \
#   OB_PKG_CERT="Developer ID Installer: <Tashkilot> (XXXXXXXXXX)" \
#   OB_NOTARY_PROFILE=ob-notary \                # `xcrun notarytool store-credentials ob-notary ...` bilan oldindan saqlangan
#   OB_CONFIG=Release \                          # Release (prod: bootstrap.prod.json, https+pin) | Dev (LAN http, development App Attest)
#   bash scripts/build-mac.sh
#
# 1.1.0: hardened runtime + notarizatsiya MAJBURIY (Release ham, Dev ham); faqat lokal sinov: OB_ALLOW_UNNOTARIZED=1 (tarqatish TAQIQ).
#   OB_MAKE_DMG=1  qo'shimcha: imzolangan + notarizatsiya qilingan .dmg (ichida .pkg)
# Natija: dist/ObOvoz-<ver>.pkg, dist/ObOvoz.app (imzolangan), dist/symbols/ObOvoz-dSYM.zip (TARQATILMAYDI: ichki saqlash),
#         dist/SHA256SUMS, dist/SIZES.txt, dist/release-bins.txt
# (panel "Versiyalar" -> "Ruxsat etilgan binar xeshlari": os=macos, versiya, bin_sha256 = Contents/MacOS/ObOvoz SHA-256; aks holda bin_unknown).
# Kalitlar repoga kirmaydi; sertifikatlar Mac keychain'ida (yoki HSM), CI sirlarida emas (09 §6.3).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# shellcheck source=lib-resolved.sh
. "$ROOT/scripts/lib-resolved.sh"
ob_resolved_guard "$ROOT"   # swift test / xcodebuild Package.resolved ni o'chiradi: oldingi holat chiqishda tiklanadi
[ "$(uname -s)" = "Darwin" ] || { echo "Bu skript faqat macOS'da ishlaydi"; exit 1; }
[ "$(uname -m)" = "arm64" ] || echo "OGOHLANTIRISH: Apple Silicon emas (yig'ish mumkin, sinov faqat Apple Silicon'da)"
: "${OB_TEAM_ID:=V845339WXU}"   # Apple Developer Team ID (egasi bergan; ochiq identifikator, maxfiy emas)
: "${OB_PROFILE:?OB_PROFILE kerak (Developer ID provisioning profile, App Attest capability bilan)}"
OB_CONFIG="${OB_CONFIG:-Release}"
OB_APP_CERT="${OB_APP_CERT:-Developer ID Application}"
OB_PKG_CERT="${OB_PKG_CERT:-Developer ID Installer}"
OB_PROFILE_DEV="${OB_PROFILE_DEV:-$OB_PROFILE}"
export OB_TEAM_ID OB_PROFILE OB_PROFILE_DEV

command -v xcodegen >/dev/null || { echo "xcodegen kerak: brew install xcodegen"; exit 1; }
xcodebuild -version | head -1
case "$OB_CONFIG" in Release|Dev) ;; *) echo "OB_CONFIG = Release | Dev (Debug faqat Xcode'da)"; exit 1 ;; esac
# 1.1.7 (M2): sozlamalar statik tekshiruvi (Release: production App Attest, Developer ID, hardened runtime, OB_DEV yo'q, ATS yo'q, http yo'q; Dev: development)
/usr/bin/python3 -I scripts/check-release.py "$OB_CONFIG" || { echo "check-release.py: sozlamalar yaroqsiz: build to'xtatildi (tafsilot yuqorida)"; exit 1; }
if [ "$OB_CONFIG" = "Release" ]; then
  BOOT=Resources/bootstrap.prod.json
  [ -f "$BOOT" ] || { echo "$BOOT yo'q (namuna: bootstrap.prod.json.example; https base, >= 2 SPKI pin, dk-srv/dk-rel kalitlari)"; exit 1; }
  # ilova prod'da http yoki < 2 pin bootstrap bilan ishga tushmaydi (holat unsupported:bootstrap): buzuq reliz chiqmasin. Qiymatlar chop etilmaydi.
  # 1.1.5: asosiy base/pinlar VA alt_bases (PROTOCOL §2.4 band 6) ObCore bilan bir xil qoidalar bo'yicha (scripts/check-bootstrap.py).
  /usr/bin/python3 -I scripts/check-bootstrap.py "$BOOT" prod || { echo "$BOOT yaroqsiz: build to'xtatildi (tafsilot yuqorida)"; exit 1; }
  for k in srv_keys rel_keys; do
    plutil -extract "$k" raw -o - "$BOOT" >/dev/null 2>&1 || { echo "bootstrap.prod.json: $k yo'q"; exit 1; }
  done
  EXPECT_ENV=production
else
  BOOT=Resources/bootstrap.dev.json
  [ -f "$BOOT" ] || { echo "$BOOT yo'q"; exit 1; }
  # Dev: http base (LAN) ruxsat; alt_bases: https >= 1 pin, http faqat Dev'da. Noto'g'ri yozuv = ilova unsupported:bootstrap.
  /usr/bin/python3 -I scripts/check-bootstrap.py "$BOOT" dev || { echo "$BOOT yaroqsiz: build to'xtatildi (tafsilot yuqorida)"; exit 1; }
  EXPECT_ENV=development
fi
# 1.1.7 (M2): Release'da notarizatsiyani o'tkazib yuborish YO'Q (OB_ALLOW_UNNOTARIZED faqat Dev lokal sinov uchun; Release'da build to'xtaydi)
if [ "$OB_CONFIG" = "Release" ] && [ "${OB_ALLOW_UNNOTARIZED:-0}" = "1" ]; then
  echo "Release'da OB_ALLOW_UNNOTARIZED ISHLAMAYDI: notarizatsiya majburiy (OB_NOTARY_PROFILE)"; exit 1
fi
[ -n "${OB_NOTARY_PROFILE:-}" ] || [ "${OB_ALLOW_UNNOTARIZED:-0}" = "1" ] || {
  echo "OB_NOTARY_PROFILE shart: notarizatsiya majburiy (faqat lokal sinov: OB_ALLOW_UNNOTARIZED=1)"; exit 1; }

# yig'ishdan OLDIN (aniq sabab bilan): Xcode/SDK >= 27, Developer ID sertifikatlari keychain'da, OB_PROFILE o'rnatilgan va mos
# (Developer ID turi, App ID uz.openbudget.desktop, Team, muddat, App Attest $EXPECT_ENV). Tafsilot: build_diag.py, verify_signed_app.py
/usr/bin/python3 -I scripts/build_diag.py toolchain
/usr/bin/python3 -I scripts/verify_signed_app.py --preflight-release --profile "$OB_PROFILE" --env "$EXPECT_ENV" --app-cert "$OB_APP_CERT" --pkg-cert "$OB_PKG_CERT"

BUILD="$ROOT/build"; DIST="$ROOT/dist"
rm -rf "$BUILD" "$DIST"; mkdir -p "$BUILD" "$DIST"

echo "== 0) ObCore testlari (macOS'da CryptoKit bilan)"
swift test --package-path "$ROOT" 2>&1 | tail -3

echo "== 1) Xcode loyihasi"
xcodegen generate --spec project.yml

echo "== 2) Archive ($OB_CONFIG, arm64, hardened runtime)"
if ! xcodebuild -project ObOvoz.xcodeproj -scheme ObOvoz -configuration "$OB_CONFIG" -destination 'generic/platform=macOS' \
  -archivePath "$BUILD/ObOvoz.xcarchive" DEVELOPMENT_TEAM="$OB_TEAM_ID" CODE_SIGN_IDENTITY="$OB_APP_CERT" \
  PROVISIONING_PROFILE_SPECIFIER="$OB_PROFILE" archive 2>&1 | tee "$BUILD/xcodebuild-archive.log"; then
  /usr/bin/python3 -I scripts/build_diag.py explain "$BUILD/xcodebuild-archive.log"; exit 1
fi

cat > "$BUILD/export.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>method</key><string>developer-id</string>
  <key>teamID</key><string>$OB_TEAM_ID</string>
  <key>signingStyle</key><string>manual</string>
  <key>signingCertificate</key><string>Developer ID Application</string>
  <key>provisioningProfiles</key><dict><key>uz.openbudget.desktop</key><string>$OB_PROFILE</string></dict>
</dict></plist>
EOF
echo "== 3) Export (Developer ID)"
if ! xcodebuild -exportArchive -archivePath "$BUILD/ObOvoz.xcarchive" -exportPath "$BUILD/export" -exportOptionsPlist "$BUILD/export.plist" \
  2>&1 | tee "$BUILD/xcodebuild-export.log"; then
  /usr/bin/python3 -I scripts/build_diag.py explain "$BUILD/xcodebuild-export.log"; exit 1
fi
APP="$BUILD/export/ObOvoz.app"

echo "== 4) Imzo tekshiruvi"
codesign --verify --strict --deep --verbose=2 "$APP"
# (pipefail + `grep -q` SIGPIPE xatosidan qochish uchun natija avval faylga/o'zgaruvchiga olinadi)
codesign -d --entitlements :- "$APP" > "$BUILD/entitlements.plist" 2>/dev/null
ENVV="$(plutil -extract com.apple.developer.devicecheck.appattest-environment raw -o - "$BUILD/entitlements.plist" 2>/dev/null || true)"
[ "$ENVV" = "$EXPECT_ENV" ] || { echo "appattest-environment = '$ENVV', kutilgan '$EXPECT_ENV' ($OB_CONFIG)"; exit 1; }
# entitlement'lar minimal: faqat ruxsat etilganlari (hardened runtime istisnolari, sandbox, get-task-allow va h.k. YO'Q)
EXTRA="$(plutil -convert json -o - "$BUILD/entitlements.plist" | /usr/bin/python3 -c 'import json,sys; ok={"com.apple.developer.devicecheck.appattest-environment","keychain-access-groups","com.apple.application-identifier","com.apple.developer.team-identifier"}; print(" ".join(sorted(set(json.load(sys.stdin))-ok)))')"
[ -z "$EXTRA" ] || { echo "kutilmagan entitlement(lar): $EXTRA"; exit 1; }
SIGINFO="$(codesign -dvv "$APP" 2>&1)"
# 1.1.7 (M2): Release .app Info.plist'ida ATS istisnosi bo'lmasligi shart (http/ws faqat Dev)
if [ "$OB_CONFIG" = "Release" ]; then
  if plutil -extract NSAppTransportSecurity raw -o - "$APP/Contents/Info.plist" >/dev/null 2>&1; then echo "Release: Info.plist da NSAppTransportSecurity bor (http ruxsat): tarqatib bo'lmaydi"; exit 1; fi
fi
printf '%s\n' "$SIGINFO" | grep -E "flags=.*runtime" >/dev/null || { echo "hardened runtime yo'q"; exit 1; }
printf '%s\n' "$SIGINFO" | grep -E "^Authority=Developer ID Application" >/dev/null || { echo "imzo Developer ID Application emas"; exit 1; }
printf '%s\n' "$SIGINFO" | grep -E "^TeamIdentifier=$OB_TEAM_ID$" >/dev/null || { echo "TeamIdentifier OB_TEAM_ID ga mos emas"; exit 1; }
[ "$(lipo -archs "$APP/Contents/MacOS/ObOvoz")" = "arm64" ] || { echo "faqat arm64 bo'lishi kerak"; exit 1; }
# strukturaviy (plistlib): keychain-access-groups AYNAN [TEAM.BUNDLE], application/team identifier, runtime biti, Developer ID profili mosligi
/usr/bin/python3 -I scripts/verify_signed_app.py "$APP" --identity developer-id --env "$EXPECT_ENV"
# 1.1.0 anti-reverse: .app ichida dSYM/debug artefakt YO'Q; binar strip qilingan (simvollar kam); dSYM alohida artefakt
DBGLEFT="$(find "$APP" \( -name "*.dSYM" -o -name "*.swiftmodule" -o -name "*.swiftdoc" -o -name "*.swiftinterface" \))"
[ -z "$DBGLEFT" ] || { echo "bundle ichida debug artefakt bor (dSYM/swiftmodule): tarqatib bo'lmaydi"; exit 1; }
NSYM="$(nm "$APP/Contents/MacOS/ObOvoz" 2>/dev/null | wc -l | tr -d ' ')"
echo "binar simvollari: $NSYM (strip: STRIP_STYLE=all, -Osize)"
[ "${NSYM:-0}" -le "${OB_MAX_SYMS:-400}" ] || echo "OGOHLANTIRISH: simvollar ko'p ($NSYM): strip ishlamagan bo'lishi mumkin"
mkdir -p "$DIST/symbols"
if [ -d "$BUILD/ObOvoz.xcarchive/dSYMs" ]; then
  ( cd "$BUILD/ObOvoz.xcarchive/dSYMs" && /usr/bin/zip -qr "$DIST/symbols/ObOvoz-dSYM.zip" . )
else echo "OGOHLANTIRISH: dSYMs topilmadi (crash simvollashtirish uchun kerak)"; fi
# Gatekeeper (notarizatsiyadan oldin "rejected" bo'ladi: faqat ma'lumot uchun)
/usr/sbin/spctl -a -vv -t exec "$APP" || true

VER="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$APP/Contents/Info.plist")"
echo "== 5) .pkg (komponent + distribution, postinstall)"
ROOTDIR="$BUILD/pkgroot"; mkdir -p "$ROOTDIR/Applications"
ditto "$APP" "$ROOTDIR/Applications/ObOvoz.app"
cat > "$BUILD/component.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array><dict>
  <key>RootRelativeBundlePath</key><string>Applications/ObOvoz.app</string>
  <key>BundleIsRelocatable</key><false/><key>BundleIsVersionChecked</key><true/><key>BundleHasStrictIdentifier</key><true/>
  <key>BundleOverwriteAction</key><string>upgrade</string>
</dict></array></plist>
EOF
# postinstall bajariladigan bo'lishi SHART (aks holda Installer "postinstall: Permission denied" bilan o'rnatishni to'xtatadi): checkout fayl
# rejimidan qat'i nazar 0755 nusxa ishlatiladi
mkdir -p "$BUILD/pkgscripts"; install -m 0755 installer/scripts/postinstall "$BUILD/pkgscripts/postinstall"
pkgbuild --root "$ROOTDIR" --identifier uz.openbudget.desktop --version "$VER" --install-location /   --scripts "$BUILD/pkgscripts" --component-plist "$BUILD/component.plist" "$BUILD/ObOvoz-component.pkg"
sed "s/version=\"0\"/version=\"$VER\"/" installer/distribution.xml > "$BUILD/distribution.xml"
productbuild --distribution "$BUILD/distribution.xml" --package-path "$BUILD" "$BUILD/ObOvoz-unsigned.pkg"
productsign --sign "$OB_PKG_CERT" --timestamp "$BUILD/ObOvoz-unsigned.pkg" "$DIST/ObOvoz-$VER.pkg"
pkgutil --check-signature "$DIST/ObOvoz-$VER.pkg"

echo "== 6) Notarizatsiya + staple"
notarize() { # $1 = fayl; natija "Accepted" bo'lmasa jurnal chop etiladi va skript to'xtaydi
  local out id st
  out="$(xcrun notarytool submit "$1" --keychain-profile "$OB_NOTARY_PROFILE" --wait --timeout 30m --output-format json)"
  printf '%s
' "$out" > "$BUILD/notary-$(basename "$1").json"
  id="$(printf '%s' "$out" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))')"
  st="$(printf '%s' "$out" | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))')"
  if [ "$st" != "Accepted" ]; then
    echo "notarizatsiya: $st"; [ -n "$id" ] && xcrun notarytool log "$id" --keychain-profile "$OB_NOTARY_PROFILE" || true; exit 1
  fi
  xcrun stapler staple "$1"
  xcrun stapler validate "$1"
}
if [ -n "${OB_NOTARY_PROFILE:-}" ]; then
  notarize "$DIST/ObOvoz-$VER.pkg"
  SPCTL="$(spctl -a -vv -t install "$DIST/ObOvoz-$VER.pkg" 2>&1 || true)"; printf '%s\n' "$SPCTL"
  printf '%s\n' "$SPCTL" | grep -E "source=Notarized Developer ID" >/dev/null || { echo "Gatekeeper: 'Notarized Developer ID' emas: tarqatib bo'lmaydi"; exit 1; }
else
  echo "OB_NOTARY_PROFILE yo'q: notarizatsiya O'TKAZIB YUBORILDI (tarqatish TAQIQ, faqat lokal sinov)"
  mv "$DIST/ObOvoz-$VER.pkg" "$DIST/ObOvoz-$VER-UNNOTARIZED.pkg"
fi
PKG="$(ls "$DIST"/ObOvoz-"$VER"*.pkg)"
# pkg yuklamasida debug artefakt yo'qligi
if pkgutil --payload-files "$PKG" 2>/dev/null | grep -E '\.dSYM|\.swiftmodule' >/dev/null; then echo "pkg ichida debug artefakt bor"; exit 1; fi
if [ "${OB_MAKE_DMG:-0}" = "1" ]; then
  echo "== 6b) .dmg (ichida imzolangan .pkg)"
  DMGDIR="$BUILD/dmg"; rm -rf "$DMGDIR"; mkdir -p "$DMGDIR"; cp "$PKG" "$DMGDIR/"
  hdiutil create -quiet -volname "Open Budget" -srcfolder "$DMGDIR" -fs HFS+ -format UDZO "$DIST/ObOvoz-$VER.dmg"
  codesign --force --timestamp --sign "$OB_APP_CERT" "$DIST/ObOvoz-$VER.dmg"
  if [ -n "${OB_NOTARY_PROFILE:-}" ]; then notarize "$DIST/ObOvoz-$VER.dmg"; fi
fi

echo "== 7) Natija"
ditto "$APP" "$DIST/ObOvoz.app"
BIN_SHA="$(shasum -a 256 "$APP/Contents/MacOS/ObOvoz" | awk '{print $1}')"
echo "os=macos version=$VER bin_sha256=$BIN_SHA config=$OB_CONFIG" | tee "$DIST/release-bins.txt"
( cd "$DIST" && shasum -a 256 "$(basename "$PKG")" > SHA256SUMS )
APP_KB=$(du -sk "$APP" | awk '{print $1}'); PKG_KB=$(( $(stat -f%z "$PKG") / 1024 ))
printf 'app_kb=%s pkg_kb=%s (maqsad < 3072 KB har biri)\n' "$APP_KB" "$PKG_KB" | tee "$DIST/SIZES.txt"
[ "$APP_KB" -lt 3072 ] && [ "$PKG_KB" -lt 3072 ] || echo "OGOHLANTIRISH: hajm maqsaddan katta"
echo "Tayyor: $DIST"
