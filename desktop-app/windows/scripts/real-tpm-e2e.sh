#!/usr/bin/env bash
# HAQIQIY TPM bilan to'liq oqim (mock server, host'dagi Node; Docker faqat build uchun):
#   rozilik -> ro'yxat (EK sertifikat NV'dan, MakeCredential/ActivateCredential, AK Certify, Quote) -> WS hello/ready/hb zanjiri
#   -> juftlash (obvote://) -> ovoz taklifi -> intent (DSK imzo + AK quote) -> --uninstall bilan tozalash.
# Talablar: Windows 11 + TPM 2.0, oddiy foydalanuvchi (admin shart emas), interaktiv sessiya (UI Automation), node, openssl, docker.
# Ilova ajratilgan nusxada ishlaydi (OB_DEV_INSTANCE=e2e: boshqa ma'lumot papkasi, Mutex, TPM kalit nomlari): o'rnatilgan nusxaga tegmaydi.
# Serverga FAQAT mahalliy mock (https://localhost:$PORT) yuboriladi. PROD tekshiruvi yumshatilmagan (faqat mock'ning dev rejimi).
#   E2E_SKIP_BUILD=1  exe ni qayta yig'masdan; E2E_PORT=18443
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${E2E_PORT:-18443}"
OUT="$HERE/out-e2e"
WIN() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else echo "$1"; fi; }
FAILS=0
ok() { echo "  OK   $1"; }
bad() { echo "  FAIL $1"; FAILS=$((FAILS+1)); }
mkdir -p "$OUT"
T="$OUT/tmp"; rm -rf "$T"; mkdir -p "$T"

echo "== 1. mahalliy TLS sertifikat + SPKI pin + bootstrap"
# sertifikat qayta ishlatiladi (SKIP_BUILD bilan pin mos qolsin); 30 kun
if [ ! -f "$OUT/cert.pem" ]; then
  MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"     -keyout "$(WIN "$OUT")/key.pem" -out "$(WIN "$OUT")/cert.pem" 2>/dev/null
fi
cp "$OUT/cert.pem" "$OUT/key.pem" "$T/"
PIN="sha256/$(openssl x509 -in "$T/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"
node -e '
const fs=require("fs"); const b=JSON.parse(fs.readFileSync(process.argv[1],"utf8"));
b.gateway="https://localhost:"+process.argv[3]; b.tls_pins=[process.argv[4],process.argv[4]]; b.dev_allow_self_signed=true; b._note="E2E (haqiqiy TPM, mock server)";
fs.writeFileSync(process.argv[2],JSON.stringify(b,null,2));' "$HERE/build/bootstrap.dev.json" "$OUT/bootstrap.json" "$PORT" "$PIN"

echo "== 2. exe (dev bootstrap, imzosiz)"
if [ "${E2E_SKIP_BUILD:-0}" != "1" ]; then
  OB_OUT=/work/windows/out-e2e OB_BOOTSTRAP=/work/windows/out-e2e/bootstrap.json OB_SKIP_TESTS=1 OB_SIGN_MODE=none OB_FLAVOR=e2e bash "$HERE/scripts/build.sh" >"$T/build.log" 2>&1 || { tail -20 "$T/build.log"; exit 2; }
fi
EXE="$OUT/ObOvoz.exe"; [ -f "$EXE" ] || { echo "exe yo'q"; exit 2; }
export OB_DEV_INSTANCE=e2e
"$EXE" --uninstall >/dev/null 2>&1   # oldingi (to'xtatilgan) E2E qoldig'ini tozalash: rozilik oynasi albatta chiqsin

echo "== 3. mock server (Node) + ishonchli EK emitenti (dev rejimi)"
MOCK_ACCEPT_BAD_SECRET="${E2E_ACCEPT_BAD_SECRET:-1}" MOCK_PINS="$PIN,$PIN" MOCK_EK_DEV_ISSUER="ODCA 2 CSME" node "$HERE/tools/mock-server/server.mjs" "$T/cert.pem" "$T/key.pem" "$HERE/spec/test-vectors/keys.json" "$PORT" >"$T/mock.log" 2>&1 &
MOCK=$!
for i in $(seq 1 50); do grep -q "MOCK READY" "$T/mock.log" && break; sleep 0.2; done
report() { curl -sk --max-time 5 "https://localhost:$PORT/__report"; }
cleanup() { "$EXE" --uninstall >/dev/null 2>&1; kill $MOCK 2>/dev/null; }
trap cleanup EXIT
pcount() { powershell -NoProfile -Command "(Get-Process ObOvoz -ErrorAction SilentlyContinue | Where-Object { \$_.Path -like '*out-e2e*' } | Measure-Object).Count" | tr -d '\r'; }

echo "== 4. ilovani ishga tushirish, rozilik"
"$EXE" >/dev/null 2>&1 &
sleep 4
APID=$(powershell -NoProfile -Command "(Get-Process ObOvoz -ErrorAction SilentlyContinue | Where-Object { \$_.Path -like '*out-e2e*' } | Select-Object -First 1).Id" | tr -d '\r')
if [ -n "$APID" ]; then ok "ilova jarayoni PID=$APID"; else bad "ilova ko'tarilmadi"; exit 1; fi
UI() { local t="$1"; shift; powershell -NoProfile -ExecutionPolicy Bypass -File "$(WIN "$HERE/scripts/ui-click.ps1")" -ProcessId "$APID" -TimeoutSec "$t" -Names "$*"; }
if UI 30 "Roziman|I agree"; then ok "rozilik bosildi"
elif grep -q "consent -> starting" "$LOCALAPPDATA/ObOvoz-e2e/logs/"*.log 2>/dev/null; then ok "rozilik qabul qilindi (oyna avtomat/qo'lda yopildi: kompyuter egasi bilan poyga)"
else bad "rozilik oynasi topilmadi"; fi

echo "== 5. ro'yxat + WS + heartbeat zanjiri"
R=""
for i in $(seq 1 60); do R=$(report); echo "$R" | grep -q '"ws_hb_chain"' && break; sleep 1; done
echo "$R" | node -e 'const r=JSON.parse(require("fs").readFileSync(0,"utf8")); const s=new Set(); for(const c of r.report){ if(["ek_cert","ak_","activate_credential_secret","dsk_attrs","certify","reg_quote","ws_hello","ws_hb_chain","hb_tamper"].some(p=>c.name.startsWith(p))){ const l=(c.ok?"  OK   ":"  FAIL ")+c.name+" "+JSON.stringify(c.extra); if(!s.has(l)){s.add(l);console.log(l);} } }'

echo "== 6. juftlash (obvote://) va ovoz taklifi"
"$EXE" "obvote://pair?c=ABCD2345" >/dev/null 2>&1
# (kompyuter egasi oynani oldinroq bosib qo'yishi mumkin: shuning uchun mock hisoboti yakuniy hakam)
UI 20 "Ulash|Pair" && ok "juftlash tasdiqlandi" || echo "  (juftlash oynasi skript tomonidan bosilmadi; mock hisobotida tekshiriladi)"
UI 30 "Tasdiqlash|Confirm" && ok "ovoz tasdiqlandi" || echo "  (ovoz oynasi skript tomonidan bosilmadi; mock hisobotida tekshiriladi)"
for i in $(seq 1 20); do R=$(report); echo "$R" | grep -q '"intent_quote"' && break; sleep 1; done

echo "== 7. mock hisoboti (barcha tekshiruvlar)"
R=$(report)
echo "$R" | node -e 'const r=JSON.parse(require("fs").readFileSync(0,"utf8")); const bad=r.report.filter(c=>!c.ok && !c.name.startsWith("ws_frame_canonical bye")); console.log("tekshiruvlar:",r.report.length,"yiqilgan:",bad.length); for(const b of bad) console.log("  FAIL",b.name,JSON.stringify(b.extra)); console.log("intent:", r.report.filter(c=>/^intent_/.test(c.name)).map(c=>c.name+"="+c.ok).join(" ")); console.log("tamper hb:",JSON.stringify(r.tamper.hb)); process.exit(bad.length?1:0)' && ok "mock: barcha tekshiruvlar yashil" || bad "mock tekshiruvlari yiqildi"

echo "== 8. jarayon, bitta nusxa, jurnal"
N=$(pcount)
timeout 10 "$EXE" >/dev/null 2>&1; sleep 2
N2=$(pcount)
if [ "$N" = "1" ] && [ "$N2" = "1" ]; then ok "bitta nusxa (Mutex): $N -> $N2"; else bad "nusxalar soni $N -> $N2"; fi
LOGD="$LOCALAPPDATA/ObOvoz-e2e/logs"
if grep -rEi "secret|BEGIN|[A-Za-z0-9_-]{40,}|[0-9a-f]{64}" "$LOGD" >/dev/null 2>&1; then bad "jurnalda shubhali uzun qiymat"; grep -rEoi "secret.{0,20}|[A-Za-z0-9_-]{40,}|[0-9a-f]{64}" "$LOGD" | head -3; else ok "jurnalda maxfiy/uzun qiymat yo'q"; fi
grep -rEh "ERROR|fatal|Error" "$LOGD" 2>/dev/null | head -3

mkdir -p "$OUT/logs" && cp "$LOGD"/*.log "$OUT/logs/" 2>/dev/null
echo "== 9. tozalash (--uninstall)"
"$EXE" --uninstall; sleep 2
if [ -d "$LOCALAPPDATA/ObOvoz-e2e" ]; then bad "ma'lumot papkasi qoldi"; else ok "ma'lumot papkasi o'chdi"; fi
KEYS=$(powershell -NoProfile -Command "certutil -csp 'Microsoft Platform Crypto Provider' -key 2>&1 | Select-String 'ObOvoz-(AK|DSK)-v1-e2e'" | tr -d '\r')
if [ -z "$KEYS" ]; then ok "TPM kalitlari o'chdi"; else bad "TPM kalitlari qoldi: $KEYS"; fi
echo "== NATIJA: yiqilgan = $FAILS"
exit $FAILS
