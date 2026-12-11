#!/usr/bin/env bash
# Konteyner ichida (obwin-builder): test -> E2E -> exe (net48) -> imzo -> MSI (wixl) -> imzo -> dist/.
# Muhit o'zgaruvchilari:
#   OB_VERSION        (ixtiyoriy; versiya manbasi windows/VERSION. OB_VERSION berilsa VERSION bilan AYNAN bir xil bo'lishi shart, aks holda build yiqiladi)
#   OB_BOOTSTRAP      exe ichiga tikiladigan bootstrap JSON (standart build/bootstrap.dev.json; prod: build/bootstrap.prod.json, repoga KIRITILMAYDI)
#   OB_SIGN_MODE      dev (o'z-imzo, standart) | ev (vazirlik nomidagi EV sertifikat, HSM/token, PKCS#11) | none
#   OB_EV_PKCS11_MODULE, OB_EV_KEY_ID, OB_EV_CERT, OB_TIMESTAMP_URL   (faqat ev)
#   OB_SKIP_TESTS=1   testlarsiz (faqat tezkor qayta yig'ish)
set -euo pipefail
W=/work/windows
SRCVER="$(tr -d '[:space:]' < "$W/VERSION" 2>/dev/null || true)"
echo "$SRCVER" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "XATO: windows/VERSION noto'g'ri yoki yo'q ($SRCVER)"; exit 1; }
VER="${OB_VERSION:-$SRCVER}"
[ "$VER" = "$SRCVER" ] || { echo "XATO: OB_VERSION=$VER windows/VERSION=$SRCVER bilan mos emas (versiyani manbada o'zgartiring)"; exit 1; }
MODE="${OB_SIGN_MODE:-dev}"
BOOT="${OB_BOOTSTRAP:-$W/build/bootstrap.dev.json}"
OUT="${OB_OUT:-$W/dist}"   # OB_OUT: boshqa chiqish papkasi (dist/ dagi exe ishlab turganda)
STAGE=$(mktemp -d)
# Flavor: bootstrap.<flavor>.json nomidan (local | lan) yoki OB_FLAVOR. Prod (flavor yo'q) nomlariga tegilmaydi.
FLAVOR="${OB_FLAVOR:-}"
case "$BOOT" in *bootstrap.local.json) FLAVOR="${FLAVOR:-local}" ;; *bootstrap.lan.json) FLAVOR="${FLAVOR:-lan}" ;; *bootstrap.demo.json) FLAVOR="${FLAVOR:-demo}" ;; esac
# OB_DEBUG (fayl jurnal, --diag, --console): faqat local/e2e flavor yoki OB_DEBUG=1; prod va LAN release da YO'Q (xotira halqasi)
OBDEBUG=false
if [ "${OB_DEBUG:-0}" = "1" ] || [ "$FLAVOR" = "local" ] || [ "$FLAVOR" = "e2e" ]; then OBDEBUG=true; fi
# OB_ALLOW_HTTP (http:// base): faqat LAN flavor. Prod exe http bootstrap'ni rad etadi.
OBHTTP=false
if [ "$FLAVOR" = "lan" ]; then OBHTTP=true; fi
mkdir -p "$OUT"
# W6: PROD (flavor yo'q) va DEMO bootstrap'da dev bayroqlari va http:// bo'lmasligi shart (kompilyatsiya vaqtida tekshiriladi; aks holda build to'xtaydi).
# DEMO farqi: "key_channel":"dev" ruxsat (demo server dev kalitlari); haqiqiy prod'da bu bayroq ham taqiqlangan.
if [ -z "$FLAVOR" ] || [ "$FLAVOR" = "demo" ]; then
  node -e 'const b=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));const bad=[];const demo=process.argv[2]==="demo";
if(b.dev_allow_self_signed)bad.push("dev_allow_self_signed");if(b.dev_allow_http)bad.push("dev_allow_http");
if(!demo&&b.key_channel==="dev")bad.push("key_channel=dev");
const urls=[b.base_url,...(b.alt_bases||[]).map(a=>a.base_url)];
for(const u of urls){if(!/^https:\/\//.test(u||""))bad.push("non-https:"+u)}
const pinned=[b,...(b.alt_bases||[])].every(x=>Array.isArray(x.tls_pins)&&x.tls_pins.length>0);if(!pinned)bad.push("pin yetishmaydi");
if(!demo){ // W2: HAQIQIY prod profili: dev kalit/ildiz/imzolovchi qabul qilinmaydi, EV imzolovchi pini majburiy, shablon qiymatlari qoldirilmagan
  const kids=[...(b.srv_keys||[]),...(b.rel_keys||[]),...((b.update&&b.update.roots)||[])].map(k=>String(k.kid||""));
  for(const k of kids){if(/dev|test|local/i.test(k))bad.push("dev-kid:"+k)}
  // spec/test-vectors dagi kalitlarning seed i ochiq: kid nomidan qat\u02bciy nazar prod build ga kirmaydi
  const fs=require("fs"),pubs=new Set(),walk=v=>{if(typeof v==="string"){pubs.add(v)}else if(v&&typeof v==="object"){Object.values(v).forEach(walk)}};
  const vd=process.argv[3];for(const f of fs.readdirSync(vd)){if(f.endsWith(".json"))walk(JSON.parse(fs.readFileSync(vd+"/"+f,"utf8")))}
  if(!pubs.size)bad.push("test-vektorlar topilmadi");
  for(const k of [...(b.srv_keys||[]),...(b.rel_keys||[]),...((b.update&&b.update.roots)||[])]){const p=String(k.public_raw||k.pub||"");
    if(!p){bad.push("kalit ochiq qiymati yoq:"+k.kid);continue}
    if(pubs.has(p)||pubs.has(Buffer.from(p,"base64url").toString("hex")))bad.push("test-vektor kaliti:"+k.kid)}
  if(!(b.srv_keys||[]).length)bad.push("srv_keys yoq");if(!(b.rel_keys||[]).length)bad.push("rel_keys yoq");
  if(b.update&&b.update.enabled){const sg=b.update.signers||[];if(!(b.update.roots||[]).length)bad.push("update.roots yoq");if(!sg.length||sg.some(x=>!/^[0-9a-f]{64}$/.test(x)))bad.push("update.signers (EV sertifikat SHA-256 pini) yoq yoki notogri")}
  if(JSON.stringify(b).includes("REPLACE_"))bad.push("shablon qiymati (REPLACE_) qoldirilgan");
  if(process.env.OB_SIGN_MODE==="dev"||!process.env.OB_SIGN_MODE)bad.push("prod build OB_SIGN_MODE=ev talab qiladi (dev oz-imzo bilan prod yigilmaydi)");
}
if(bad.length){console.error("XATO: prod/demo bootstrap dev/http: "+bad.join(", "));process.exit(1)}' "$BOOT" "$FLAVOR" "$W/spec/test-vectors"
fi
# Imzolayotgan sertifikat xeshi update.signers ichida bo'lishi SHART (aks holda o'rnatilgan ilovalar keyingi yangilanishni rad etadi; rotatsiya: docs/AVTO-YANGILASH.md)
if [ -z "$FLAVOR" ]; then
  CERTSHA=$(openssl x509 -in "${OB_EV_CERT:?OB_EV_CERT kerak}" -outform DER | sha256sum | cut -d' ' -f1)
  node -e 'const b=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));if(b.update&&b.update.enabled&&!(b.update.signers||[]).includes(process.argv[2])){console.error("XATO: imzolovchi sertifikat xeshi update.signers da yoq: "+process.argv[2]);process.exit(1)}' "$BOOT" "$CERTSHA"
fi
# MSI "Ilovalar" havolasi va imzodagi "batafsil" URL: bootstrap base_url (sayt)
HELPURL=$(node -e 'const b=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write((b.base_url||b.gateway||"").replace(/\/+$/,""))' "$BOOT")

if [ "${OB_SKIP_TESTS:-0}" != "1" ]; then
  echo "== 1. Unit testlar (Core, net8, xUnit, spec test vektorlari)"
  # xatolar (kompilyatsiya / yiqilgan test) ko'rinsin, muvaffaqiyatda faqat yakun qatori
  dotnet test "$W/tests/ObCompanion.Core.Tests" -c Release --nologo 2>&1 | grep -E "error |\[FAIL\]|Assert|Passed!|Failed!" | sort -u | tail -40
  echo "== 2. E2E (mock gateway, soxta TPM)"
  bash "$W/scripts/e2e-inner.sh" | grep -E "FAIL|error|E2E:|^\[|CHECK"
fi

echo "== 3. Platforma qatlami (net48) analizator bilan"
dotnet build "$W/src/ObCompanion.Windows" -c Release --nologo -v q 2>&1 | grep -E "Warn|warn|error|Error" | grep -v " 0 " || true

echo "== 4. ObOvoz.exe (net48 WinForms, bitta fayl)"
dotnet build "$W/src/ObCompanion.App" -c Release --nologo -v q -o "$STAGE/app" \
  -p:Version="$VER" -p:InformationalVersion="$VER+b$(date -u +%Y%m%d)" -p:ObBootstrap="$BOOT" -p:ObDebug="$OBDEBUG" -p:ObAllowHttp="$OBHTTP" 2>&1 | grep -E "warn|error" || true
cp "$STAGE/app/ObOvoz.exe" "$STAGE/app/ObOvoz.exe.config" "$STAGE/"
cp "$W/assets/ObOvoz.ico" "$STAGE/"

sign() { # $1 = fayl
  local f="$1"
  case "$MODE" in
    none) return 0 ;;
    dev)
      # DOIMIY dev sertifikat (build/dev-signing/): signer xeshi (desktop.tamper.signers) har build'da o'zgarmaydi. Kalit .gitignore da.
      DEVSIGN="$W/build/dev-signing"; mkdir -p "$DEVSIGN"
      if [ ! -f "$DEVSIGN/dev.key" ]; then
        openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=Open Budget Ovoz DEV (ishonilmasin)/O=DEV"           -addext "extendedKeyUsage=codeSigning" -keyout "$DEVSIGN/dev.key" -out "$DEVSIGN/dev.crt" 2>/dev/null
      fi
      cp "$DEVSIGN/dev.key" "$DEVSIGN/dev.crt" "$STAGE/"
      osslsigncode sign -certs "$STAGE/dev.crt" -key "$STAGE/dev.key" -h sha256 -n "Open Budget Ovoz" -i "$HELPURL" -in "$f" -out "$f.signed" >/dev/null
      ;;
    ev)
      # EV: kalit HSM/USB tokenda (eksport qilinmaydi). Sertifikat egasi: vazirlik (yuridik shaxs). Timestamp majburiy.
      : "${OB_EV_PKCS11_MODULE:?}" "${OB_EV_KEY_ID:?}" "${OB_EV_CERT:?}" "${OB_TIMESTAMP_URL:?}"
      osslsigncode sign -pkcs11module "$OB_EV_PKCS11_MODULE" -key "$OB_EV_KEY_ID" -certs "$OB_EV_CERT" \
        -h sha256 -n "Open Budget Ovoz" -i "$HELPURL" -ts "$OB_TIMESTAMP_URL" -in "$f" -out "$f.signed" >/dev/null
      ;;
  esac
  mv "$f.signed" "$f"
  osslsigncode verify -in "$f" 2>/dev/null | grep -E "Signature verification|Message digest" | head -2 || true
}

echo "== 5. exe imzosi ($MODE)"
sign "$STAGE/ObOvoz.exe"

echo "== 6. MSI (wixl, per-machine x64, ObOvozSvc xizmati)"
BUILD_ID="$(date -u +%s)"
cguid() { printf '%s' "ob-msi-comp|$1|$VER|$BUILD_ID" | md5sum | cut -c1-32 | sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12})$/\1-\2-\3-\4-\5/' | tr a-f A-F; }
( cd "$STAGE" && wixl -a x64 -D GuidApp="$(cguid app)" -D GuidTray="$(cguid tray)" -D GuidUrl="$(cguid url)" -D GuidWer="$(cguid wer)" -D Version="$VER" -D Manufacturer="Open Budget" -D HelpUrl="$HELPURL" -o "$STAGE/ObOvoz-$VER.msi" "$W/installer/ObOvoz.wxs" 2>&1 | grep -v "GLib-GObject-WARNING" | grep -v '^$' || true )
[ -f "$STAGE/ObOvoz-$VER.msi" ] || { echo "XATO: MSI yaratilmadi (wixl)"; exit 1; }
# wixl IncludeMaximum="yes" ni yozmaydi: Upgrade qatoriga msidbUpgradeAttributesVersionMaxInclusive (512) qo'shiladi, aks holda
# shu versiyaning boshqa build'i almashtirilmay "Ilovalar"da ikki nusxa qoladi (2026-11-27 real holat)
( cd "$STAGE" && msiinfo export "ObOvoz-$VER.msi" Upgrade > Upgrade.idt \
  && sed -i "s/\t256\t\tOB_UPGRADE_FOUND/\t768\t\tOB_UPGRADE_FOUND/" Upgrade.idt \
  && grep -q "	768		OB_UPGRADE_FOUND" Upgrade.idt && msibuild "ObOvoz-$VER.msi" -i Upgrade.idt ) || { echo "XATO: Upgrade jadvali"; exit 1; }
# File.Version BO'SH bo'lsa (wixl PE'dan o'qimaydi) exe "versiyasiz" deb baholanadi: diskdagi versiyali eski exe ustiga yozilmaydi, keyin
# RemoveExistingProducts (1401) uni o'chiradi -> fayl ham, xizmat ham yo'q (1.0.22 -> 1.0.23, 2026-12-01). Versiya ustuni = $VER.1 (diskdagi haqiqiy
# exe versiyasi $VER.0 dan har doim yuqori: bir xil versiyali qayta build ham, yangi versiya ham ustidan yoziladi).
( cd "$STAGE" && msiinfo export "ObOvoz-$VER.msi" File > File.idt \
  && awk -F'\t' -v v="$VER.1" 'BEGIN{OFS="\t"} $1=="ObOvozExe"{$5=v} {print}' File.idt > File2.idt && mv File2.idt File.idt \
  && grep -qP "^ObOvozExe\t[^\t]+\tObOvoz.exe\t[0-9]+\t$VER\.1\t" File.idt && msibuild "ObOvoz-$VER.msi" -i File.idt ) || { echo "XATO: File.Version ustuni"; exit 1; }
# wixl RemoveExistingProducts ni InstallFinalize dan KEYIN (6601) qo'yadi va wxs dagi After="InstallValidate" ni e'tiborsiz qoldiradi:
# shunda bir xil komponentli yangilashda yangi exe yozilmay qoladi (2026-11-27 real holat). Eski versiya AVVAL to'liq o'chirilsin (1401).
( cd "$STAGE" && msiinfo export "ObOvoz-$VER.msi" InstallExecuteSequence > IES.idt \
  && awk -F'\t' 'BEGIN{OFS="\t"} $1=="RemoveExistingProducts"{$3="1401"} {print}' IES.idt > IES2.idt && mv IES2.idt IES.idt \
  && grep -qP "^RemoveExistingProducts\t\t1401" IES.idt && msibuild "ObOvoz-$VER.msi" -i IES.idt ) || { echo "XATO: InstallExecuteSequence"; exit 1; }
# Komponent GUID'lari har build'da yangi bo'lishi shart (bir xil GUID bilan yangilash eski fayllarni o'chirib yangisini yozmay qoldirgan)
( cd "$STAGE" && msiinfo export "ObOvoz-$VER.msi" Component | tail -n +4 | cut -f2 | sort > Comp.new   && [ "$(wc -l < Comp.new)" = 4 ] && ! grep -qiE "9F2B6C14|2D7A4E91|7C1E5B28|5A3F8C72" Comp.new ) || { echo "XATO: komponent GUID'lari eski/qat'iy"; exit 1; }
# wixl bilinmagan CustomAction atributini (masalan Directory=) JIM tashlab yuboradi: jadval bo'sh qoladi, ketma-ketlik esa shu amallarga murojaat qiladi.
# Uchala amal ham property-asosli exe (type 50/2162/3122/3186) va "2753" ga tushmaydigan shaklda bo'lishi SHART.
# MSI ichida ilovaning o'z exe'sini ishga tushiradigan o'rnatish amallari YO'Q (PrepareData/QuitTrays olib tashlangan): yangi, hali skanerlanmagan exe
# birinchi urinishda ishga tushmay "1721 (A program required for this install could not be run)" berardi (2026-11-30). Papka himoyasini xizmatning o'zi qiladi.
( cd "$STAGE" && msiinfo export "ObOvoz-$VER.msi" CustomAction > CA.idt \
  && grep -qP "^UninstallCleanup\t3186\tOBEXE\t--uninstall" CA.idt \
  && grep -qP "^KillTrays\t2162\tOBTASKKILL\t" CA.idt \
  && grep -qP "^SetTaskkill\t2099\tOBTASKKILL\t" CA.idt \
  && grep -qP "^SetObExe\t2099\tOBEXE\t" CA.idt \
  && ! grep -qP "^(PrepareData|QuitTrays)\t" CA.idt ) || { echo "XATO: CustomAction jadvali kutilgandek emas (wixl atributni tashlagan yoki o'chirilgan amal qaytgan?)"; head -20 "$STAGE/CA.idt" 2>/dev/null; exit 1; }
# Summary codepage 1252 bo'lishi shart: 65001 (UTF-8) rus/kirill Windows'da 1620 ("paketni ochib bo'lmaydi") beradi
grep -q 'Codepage="1252"' "$W/installer/ObOvoz.wxs" && grep -q 'SummaryCodepage="1252"' "$W/installer/ObOvoz.wxs" || { echo "XATO: wxs codepage 1252 emas"; exit 1; }
# W1: allowlist uchun RO'YXATGA OLINADIGAN xesh = MSI ichidagi (o'rnatiladigan) ObOvoz.exe. MSI haqiqatan ochiladi (msiextract), xesh o'sha fayldan.
installed_exe_sha() {
  local d; d="$(mktemp -d)"; msiextract -C "$d" "$1" >/dev/null 2>&1 || { echo "XATO: msiextract $1" >&2; rm -rf "$d"; return 1; }
  local f; f="$(find "$d" -type f -name ObOvoz.exe | head -1)"; [ -n "$f" ] || { echo "XATO: MSI ichida ObOvoz.exe yo'q" >&2; rm -rf "$d"; return 1; }
  sha256sum "$f" | cut -d' ' -f1; rm -rf "$d"
}
write_release_json() { # $1=msi $2=exe(dist) $3=out json
  local ish msh; ish="$(installed_exe_sha "$1")" || exit 1; msh="$(sha256sum "$1" | cut -d' ' -f1)"
  [ "$ish" = "$(sha256sum "$2" | cut -d' ' -f1)" ] || { echo "XATO: MSI ichidagi exe xeshi dist exe'ga teng emas"; exit 1; }
  printf '{"version":"%s","msi":"%s","msi_sha256":"%s","installed_exe_sha256":"%s","note":"allowlist = installed_exe_sha256 (MSI ichidagi ObOvoz.exe)"}
' "$VER" "$(basename "$1")" "$msh" "$ish" > "$3"
  echo "installed_exe_sha256=$ish"
}
echo "== 7. MSI imzosi ($MODE)"
sign "$STAGE/ObOvoz-$VER.msi"

# local / lan flavor: dist/ ga ObOvoz-<flavor>.exe / ObOvoz-<ver>-<flavor>.msi sifatida, prod nomlariga TEGILMAYDI
if [ -n "$FLAVOR" ] && [ "$FLAVOR" != "e2e" ]; then
  cp "$STAGE/ObOvoz.exe" "$OUT/ObOvoz-$FLAVOR.exe"
  cp "$STAGE/ObOvoz.exe.config" "$OUT/ObOvoz-$FLAVOR.exe.config"
  cp "$STAGE/ObOvoz-$VER.msi" "$OUT/ObOvoz-$VER-$FLAVOR.msi"
  ( cd "$OUT" && sha256sum "ObOvoz-$FLAVOR.exe" "ObOvoz-$FLAVOR.exe.config" "ObOvoz-$VER-$FLAVOR.msi" > "SHA256SUMS-$FLAVOR" )
  write_release_json "$OUT/ObOvoz-$VER-$FLAVOR.msi" "$OUT/ObOvoz-$FLAVOR.exe" "$OUT/RELEASE-$FLAVOR.json"
  { echo "$FLAVOR version=$VER sign=$MODE debug=$OBDEBUG http=$OBHTTP built=$(date -u +%Y-%m-%dT%H:%M:%SZ) bootstrap=$(basename "$BOOT")"
    stat -c "%n %s" "$OUT/ObOvoz-$FLAVOR.exe" "$OUT/ObOvoz-$VER-$FLAVOR.msi" | sed "s|$OUT/||"; } > "$OUT/SIZES-$FLAVOR.txt"
  cat "$OUT/SIZES-$FLAVOR.txt"
  msiinfo suminfo "$OUT/ObOvoz-$VER-$FLAVOR.msi" | grep -E "Template|Security|Author|Subject"
  msiinfo export "$OUT/ObOvoz-$VER-$FLAVOR.msi" ServiceInstall | tail -n +4
  msiinfo export "$OUT/ObOvoz-$VER-$FLAVOR.msi" LaunchCondition | tail -n +3
  msiinfo export "$OUT/ObOvoz-$VER-$FLAVOR.msi" Upgrade | tail -n +3
  msiinfo export "$OUT/ObOvoz-$VER-$FLAVOR.msi" InstallExecuteSequence | grep -E "AppSearch|LaunchConditions|FindRelated|RemoveExisting|StartServices|InstallFinalize"
  rm -rf "$STAGE"
  exit 0
fi
cp "$STAGE/ObOvoz.exe" "$STAGE/ObOvoz.exe.config" "$STAGE/ObOvoz-$VER.msi" "$OUT/"
( cd "$OUT" && sha256sum ObOvoz.exe ObOvoz.exe.config "ObOvoz-$VER.msi" > SHA256SUMS )
write_release_json "$OUT/ObOvoz-$VER.msi" "$OUT/ObOvoz.exe" "$OUT/RELEASE.json"
{
  echo "version=$VER sign=$MODE built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  stat -c "%n %s" "$OUT/ObOvoz.exe" "$OUT/ObOvoz.exe.config" "$OUT/ObOvoz-$VER.msi" | sed "s|$OUT/||"
} > "$OUT/SIZES.txt"
cat "$OUT/SIZES.txt"
msiinfo suminfo "$OUT/ObOvoz-$VER.msi" | grep -E "Template|Security|Author|Subject"
rm -rf "$STAGE"
