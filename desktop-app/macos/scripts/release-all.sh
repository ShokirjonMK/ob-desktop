#!/usr/bin/env bash
# 1.1.11: sertifikat kelgach BITTA buyruq: oldindan tekshiruv -> Developer ID build (imzo, notarizatsiya, staple) va/yoki MAS arxiv -> (ixtiyoriy) TestFlight.
# Hech qanday maxfiy qiymat skriptda/faylda YO'Q: sertifikatlar, notarytool profili va ASC paroli Mac keychain'ida; bu yerda faqat NOMLAR.
#
#   bash scripts/release-all.sh preflight        # tarmoqsiz, hech narsa yig'maydi: nima yetishmasligini aniq ro'yxat qiladi (standart)
#   bash scripts/release-all.sh devid            # preflight + build-mac.sh (OB_CONFIG=Release, notarizatsiya MAJBURIY) + spctl/stapler tekshiruvi
#   bash scripts/release-all.sh mas              # preflight + build-appstore.sh (standart TestFlight/demo; OB_STORE_FINAL=1 = Store'ga yuborish)
#   bash scripts/release-all.sh testflight       # mas + ASC'ga YUKLASH (faqat OB_CONFIRM_UPLOAD=yes bilan; egasining aniq buyrug'isiz ishga tushirilmaydi)
#   bash scripts/release-all.sh all              # devid + mas (yuklashsiz)
#
# Sozlamalar (hammasi nomlar; standartlari bor):
#   OB_PROFILE            Developer ID provisioning profil nomi (App Attest)            [devid uchun SHART]
#   OB_PROFILE_MAS        Mac App Store provisioning profil nomi (App Attest)           [mas uchun SHART]
#   OB_NOTARY_PROFILE     `xcrun notarytool store-credentials <nom>` bilan saqlangan    [standart: ob-notary]
#   OB_ASC_USER, OB_ASC_KEYCHAIN_ITEM   altool uchun Apple ID va keychain elementi nomi [testflight uchun; parol keychain'da, "@keychain:<nom>"]
#   OB_CONFIRM_UPLOAD=yes yuklashga egasining ruxsati belgisi
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
MODE="${1:-preflight}"
case "$MODE" in preflight|devid|mas|testflight|all) ;; *) echo "foydalanish: release-all.sh preflight|devid|mas|testflight|all"; exit 2 ;; esac
: "${OB_TEAM_ID:=V845339WXU}"; : "${OB_NOTARY_PROFILE:=ob-notary}"
BUNDLE=uz.openbudget.desktop; ASC_APPLE_ID=6842790469   # ochiq identifikatorlar (docs/APP-STORE.md)
need_devid=0; need_mas=0
case "$MODE" in devid) need_devid=1 ;; mas|testflight) need_mas=1 ;; all) need_devid=1; need_mas=1 ;; preflight) need_devid=1; need_mas=1 ;; esac
FAIL=0; bad() { echo "  YETISHMAYDI: $1"; FAIL=1; }; ok() { echo "  ok: $1"; }

has_cert() { security find-certificate -c "$1" >/dev/null 2>&1; }
profile_ok() { # $1 = profil nomi, $2 = "devid"|"mas"; ~/Library/MobileDevice/Provisioning Profiles va Xcode papkasi
  local d f tmp name exp app plat
  for d in "$HOME/Library/MobileDevice/Provisioning Profiles" "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"; do
    [ -d "$d" ] || continue
    for f in "$d"/*.provisionprofile "$d"/*.mobileprovision; do
      [ -f "$f" ] || continue
      tmp="$(security cms -D -i "$f" 2>/dev/null)" || continue
      name="$(printf '%s' "$tmp" | plutil -extract Name raw - 2>/dev/null)" || continue
      [ "$name" = "$1" ] || continue
      app="$(printf '%s' "$tmp" | plutil -extract Entitlements.com.apple.application-identifier raw - 2>/dev/null || printf '%s' "$tmp" | plutil -extract Entitlements.application-identifier raw - 2>/dev/null || true)"
      [ "$app" = "$OB_TEAM_ID.$BUNDLE" ] || { echo "  profil '$1': App ID mos emas"; return 1; }
      printf '%s' "$tmp" | plutil -extract Platform json - 2>/dev/null | grep -qi "OSX\|macOS" || { echo "  profil '$1': macOS profili emas"; return 1; }
      exp="$(printf '%s' "$tmp" | plutil -extract ExpirationDate raw - 2>/dev/null || true)"
      printf '%s' "$tmp" | plutil -extract Entitlements.com.apple.developer.devicecheck.appattest-environment raw - >/dev/null 2>&1 || { echo "  profil '$1': App Attest entitlement yo'q"; return 1; }
      echo "  profil '$1': App ID, macOS, App Attest mos; muddat: ${exp:-nomalum}"; return 0
    done
  done
  return 1
}

echo "== 0) Oldindan tekshiruv ($MODE)"
[ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && ok "Apple Silicon macOS" || bad "Apple Silicon Mac kerak"
command -v xcodegen >/dev/null && ok xcodegen || bad "xcodegen (brew install xcodegen)"
/usr/bin/python3 -I scripts/build_diag.py toolchain >/dev/null 2>&1 && ok "Xcode/SDK" || bad "Xcode 27+/macOS 27 SDK tanlanmagan (xcode-select, scripts/build_diag.py toolchain)"
/usr/bin/python3 -I scripts/check-release.py all >/dev/null 2>&1 && ok "check-release all" || bad "check-release.py all xato bergan (qo'lda ishga tushiring)"
if [ "$need_devid" = 1 ]; then
  has_cert "Developer ID Application" && ok "Developer ID Application" || bad "Developer ID Application sertifikati (keychain)"
  has_cert "Developer ID Installer" && ok "Developer ID Installer" || bad "Developer ID Installer sertifikati (keychain)"
  [ -n "${OB_PROFILE:-}" ] && { profile_ok "$OB_PROFILE" devid || bad "OB_PROFILE '$OB_PROFILE' profili topilmadi/mos emas"; } || bad "OB_PROFILE o'rnatilmagan"
  security find-generic-password -s "com.apple.gke.notary.tool.saved-creds.$OB_NOTARY_PROFILE" >/dev/null 2>&1 && ok "notarytool profili '$OB_NOTARY_PROFILE'" \
    || bad "notarytool profili '$OB_NOTARY_PROFILE' (xcrun notarytool store-credentials $OB_NOTARY_PROFILE)"
  [ "$MODE" != preflight ] || [ -f Resources/bootstrap.prod.json ] || echo "  eslatma: Release build uchun Resources/bootstrap.prod.json (kalit marosimidan keyin) kerak"
fi
if [ "$need_mas" = 1 ]; then
  has_cert "Apple Distribution" && ok "Apple Distribution" || bad "Apple Distribution sertifikati"
  { has_cert "3rd Party Mac Developer Installer" || has_cert "Mac Installer Distribution"; } && ok "Mac Installer Distribution" || bad "Mac Installer Distribution sertifikati"
  [ -n "${OB_PROFILE_MAS:-}" ] && { profile_ok "$OB_PROFILE_MAS" mas || bad "OB_PROFILE_MAS '$OB_PROFILE_MAS' profili topilmadi/mos emas"; } || bad "OB_PROFILE_MAS o'rnatilmagan"
fi
if [ "$MODE" = testflight ]; then
  [ "${OB_CONFIRM_UPLOAD:-}" = "yes" ] && ok "yuklash ruxsati belgisi" || bad "OB_CONFIRM_UPLOAD=yes (egasining aniq buyrug'i bilan)"
  [ -n "${OB_ASC_USER:-}" ] && [ -n "${OB_ASC_KEYCHAIN_ITEM:-}" ] && ok "altool hisobi (nomlar)" || bad "OB_ASC_USER va OB_ASC_KEYCHAIN_ITEM"
  [ "${OB_STORE_FINAL:-0}" = "1" ] && echo "  OGOHLANTIRISH: OB_STORE_FINAL=1 (Store'ga yuborish yig'masi)"
fi
if [ "$FAIL" != 0 ]; then echo "oldindan tekshiruv: YAROQSIZ (yuqoridagi YETISHMAYDI qatorlari). Hech narsa yig'ilmadi."; exit 1; fi
echo "oldindan tekshiruv: OK"
[ "$MODE" = preflight ] && exit 0

if [ "$need_devid" = 1 ]; then
  echo "== 1) Developer ID: build -> notarizatsiya -> staple"
  OB_CONFIG=Release OB_NOTARY_PROFILE="$OB_NOTARY_PROFILE" OB_TEAM_ID="$OB_TEAM_ID" bash scripts/build-mac.sh
  VER="$(plutil -extract CFBundleShortVersionString raw -o - dist/ObOvoz.app/Contents/Info.plist)"
  PKG="dist/ObOvoz-$VER.pkg"; [ -f "$PKG" ] || { echo "$PKG yo'q"; exit 1; }
  xcrun stapler validate "$PKG"
  spctl -a -vv -t install "$PKG" 2>&1 | grep -q "source=Notarized Developer ID" || { echo "Gatekeeper: Notarized Developer ID emas"; exit 1; }
  pkgutil --check-signature "$PKG" | grep -q "Team V845339WXU\|($OB_TEAM_ID)" || { echo "pkg imzosi Team $OB_TEAM_ID emas"; exit 1; }
  echo "DEVID PKG: $PKG  sha256=$(shasum -a 256 "$PKG" | cut -d' ' -f1)  size=$(stat -f%z "$PKG")"
  echo "keyingi: shu sha256/size server sessiyasiga va TG'ga (docs/DIST-PKG.md); bin_sha256: dist/release-bins.txt"
fi
if [ "$need_mas" = 1 ]; then
  echo "== 2) MAS arxiv (TestFlight/demo; OB_STORE_FINAL=1 = Store)"
  OB_PROFILE_MAS="$OB_PROFILE_MAS" OB_TEAM_ID="$OB_TEAM_ID" bash scripts/build-appstore.sh
fi
if [ "$MODE" = testflight ]; then
  PKG="$(find build/appstore/export -maxdepth 1 -name '*.pkg' | head -1)"; [ -n "$PKG" ] || { echo "export .pkg yo'q"; exit 1; }
  BV="$(plutil -extract CFBundleVersion raw -o - build/appstore/ObOvoz.xcarchive/Products/Applications/ObOvoz.app/Contents/Info.plist)"
  SV="$(plutil -extract CFBundleShortVersionString raw -o - build/appstore/ObOvoz.xcarchive/Products/Applications/ObOvoz.app/Contents/Info.plist)"
  echo "== 3) App Store Connect'ga yuklash: $SV ($BV)"
  xcrun altool --upload-package "$PKG" --type macos --apple-id "$ASC_APPLE_ID" --bundle-id "$BUNDLE" --bundle-version "$BV" --bundle-short-version-string "$SV" \
    --username "$OB_ASC_USER" --password "@keychain:$OB_ASC_KEYCHAIN_ITEM"
fi
echo "TAYYOR ($MODE)"
