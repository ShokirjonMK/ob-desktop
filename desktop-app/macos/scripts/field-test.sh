#!/usr/bin/env bash
# Mac'da (Apple Silicon) ishga tushiriladigan maydon tekshiruvi. Hech narsa o'zgartirmaydi (faqat o'qiydi; `--selfcheck` Keychain'ga
# vaqtinchalik yozuv yozib o'chiradi). Maxfiy qiymatsiz: serial/UUID/MAC/IP/token chop etilmaydi; faqat holatlar va qisqa xeshlar.
#   bash field-test.sh [--app /Applications/ObOvoz.app] [--base <url>] [--json]
# --base berilmasa: ilova ichidagi bootstrap.json dagi bazalar (base_url, keyin alt_bases) ketma-ket, birinchi javob bergani (manzil faqat bootstrap faylida).
# Natija: matn + oxirida bitta JSON qatori. Reg raqami (reg_number) menyu satri belgisi/panelda ko'rinadi: ilovada CLI yo'q (oyna yo'q qoidasi).
set -u
APP="/Applications/ObOvoz.app"; BASE=""; JSON_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --app) APP="$2"; shift 2;;
    --base) BASE="$2"; shift 2;;
    --json) JSON_ONLY=1; shift;;
    *) echo "noma'lum bayroq: $1"; exit 64;;
  esac
done
[ "$(uname -s)" = "Darwin" ] || { echo "Bu skript faqat macOS uchun"; exit 64; }
say() { [ "$JSON_ONLY" = 1 ] || printf '%-36s %s\n' "$1" "$2"; }
je() { local v="$1" b='\'; v="${v//$b/$b$b}"; v="${v//\"/$b\"}"; printf '%s' "$v"; }
BIN="$APP/Contents/MacOS/ObOvoz"
# 1.1.10: /time = status 200 VA v1 konverti data.server_time (scripts/time_probe.py); proksining 200 HTML sahifasi OK emas
SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
time_probe() { curl -s -m "$2" -H 'Accept: application/json' -H 'X-DK-Proto: 1' -w '\n%{http_code}' "${1%/}/api/desktop/v1/time" 2>/dev/null | /usr/bin/python3 -I "$SCRIPTS/time_probe.py"; }
if [ -z "$BASE" ]; then
  for b in $(/usr/bin/python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
print(" ".join([d.get("base_url","")]+[a.get("base_url","") for a in d.get("alt_bases") or []]))' "$APP/Contents/Resources/bootstrap.json" 2>/dev/null); do
    time_probe "$b" 6 >/dev/null && { BASE="$b"; break; }
    [ -z "$BASE" ] && BASE="$b"
  done
fi

# 1) tizim
os_ver="$(sw_vers -productVersion 2>/dev/null || echo ?)"; arch="$(uname -m)"
as="$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)"; rosetta="$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)"
model="$(sysctl -n hw.model 2>/dev/null || echo ?)"; vmm="$(sysctl -n kern.hv_vmm_present 2>/dev/null || echo 0)"
sip="$(csrutil status 2>/dev/null | grep -qi 'enabled' && echo enabled || { csrutil status 2>/dev/null | grep -qi 'disabled' && echo disabled || echo unknown; })"
say "macOS / arxitektura" "$os_ver / $arch (arm64 native: $as, rosetta: $rosetta)"
say "Model / VM" "$model / vmm=$vmm   (VM = App Attest yo'q: faqat rad testi)"
say "SIP" "$sip"
major="${os_ver%%.*}"; [[ "$major" =~ ^[0-9]+$ ]] || major=0
say "macOS >= 27 (App Attest uchun)" "$([ "$major" -ge 27 ] && echo yes || echo NO)"

# 2) o'rnatilgan ilova
installed=no; [ -x "$BIN" ] && installed=yes
say "Ilova o'rnatilgan ($APP)" "$installed"
bundle_id="-"; ver="-"; lsui="-"; obvote_plist=no; archs="-"; team="-"; signed="no"; hardened="no"; size=0
if [ "$installed" = yes ]; then
  P="$APP/Contents/Info.plist"
  bundle_id="$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$P" 2>/dev/null || echo ?)"
  ver="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$P" 2>/dev/null || echo ?)"
  lsui="$(/usr/libexec/PlistBuddy -c 'Print LSUIElement' "$P" 2>/dev/null || echo ?)"
  /usr/libexec/PlistBuddy -c 'Print CFBundleURLTypes:0:CFBundleURLSchemes:0' "$P" 2>/dev/null | grep -qx obvote && obvote_plist=yes
  archs="$(lipo -archs "$BIN" 2>/dev/null || echo ?)"
  size="$(stat -f %z "$BIN" 2>/dev/null || echo 0)"
  cs="$(codesign -dvv "$APP" 2>&1 || true)"
  if codesign --verify --strict "$APP" >/dev/null 2>&1; then signed=yes; fi
  echo "$cs" | grep -Eq 'flags=.*runtime' && hardened=yes
  team="$(echo "$cs" | sed -n 's/^TeamIdentifier=//p' | head -1)"; [ -n "$team" ] || team="-"
fi
say "Bundle ID (uz.openbudget.desktop)" "$bundle_id"
say "Versiya / arxitektura / hajm (bayt)" "$ver / $archs / $size"
say "LSUIElement (menyu satri) / obvote plist" "$lsui / $obvote_plist"
say "Imzo / hardened runtime / Team ID" "$signed / $hardened / $team"
if [ "$installed" = yes ] && command -v spctl >/dev/null 2>&1; then
  gk="$(spctl --assess --type execute "$APP" 2>&1 | head -1 | sed 's#^.*: ##')"; say "Gatekeeper (spctl)" "${gk:-?}"
fi

# 3) jarayon va login item
running=no; pgrep -x ObOvoz >/dev/null 2>&1 && running=yes
say "Jarayon ishlayapti (menyu satri belgisi)" "$running"
login="unknown"
if [ "$installed" = yes ]; then
  if launchctl print "gui/$(id -u)" 2>/dev/null | grep -q 'uz.openbudget.desktop'; then login=registered
  elif /usr/bin/perl -e 'alarm 10; exec @ARGV' /usr/bin/sfltool dumpbtm </dev/null 2>/dev/null | grep -q 'uz.openbudget.desktop'; then login=registered; fi
fi
say "Login item (SMAppService)" "$login   (Tizim sozlamalari > Umumiy > Kirish elementlari ham tekshiring)"

# 4) obvote:// ishlovchisi (Launch Services)
LSR="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
obvote_ls="unknown"
if [ -x "$LSR" ]; then
  if "$LSR" -dump 2>/dev/null | grep -i 'obvote' >/dev/null; then obvote_ls=registered; else obvote_ls=not_registered; fi
fi
say "obvote:// Launch Services'da" "$obvote_ls   (not_registered: ilovani bir marta oching yoki lsregister -f $APP)"

# 5) --selfcheck (faqat DEV yig'mada bor: ikkilikda "ob-selfcheck-marker" qatori bo'ladi; release'da buyruq YO'Q, ishga tushirilmaydi)
sc_json=""; sc_verdict="n/a"
if [ "$installed" = yes ]; then
  if grep -aq 'ob-selfcheck-marker' "$BIN" 2>/dev/null; then
    sc_json="$("$BIN" --selfcheck=attest 2>/dev/null | head -1)"
    sc_verdict="$(printf '%s' "$sc_json" | sed -n 's/.*"verdict":"\([^"]*\)".*/\1/p')"; [ -n "$sc_verdict" ] || sc_verdict=error
    say "--selfcheck natijasi" "$sc_verdict"
    [ "$JSON_ONLY" = 1 ] || printf '%s\n' "$sc_json"
  else
    say "--selfcheck" "yo'q (release yig'ma: DEV/Debug kerak)"
  fi
fi

# 6) server aloqasi (/api/desktop/v1/time: HTTP kodi va soat farqi)
tp="$(time_probe "$BASE" 8)"; tp="${tp:-bad http_0}"
skew="na"; code="${tp#* }"
if [ "${tp%% *}" = ok ]; then ts=$((${tp#ok }/1000)); skew=$((ts-$(date +%s))); code=200; fi
say "Server /api/desktop/v1/time" "$tp  (ok = 200 + data.server_time)"
say "Soat farqi (s)" "$skew  (|farq| <= 60)"

# xulosa
verdict=OK; notes=""
bad() { verdict=FAIL; notes="$notes $1;"; }
warn() { [ "$verdict" = OK ] && verdict=WARN; notes="$notes $1;"; }
[ "$as" = 1 ] || bad not_apple_silicon
[ "$rosetta" = 0 ] || bad rosetta
[ "$vmm" = 0 ] || bad vm
[ "$installed" = yes ] || bad not_installed
[ "$code" = 200 ] || bad server_unreachable
[ "$sc_verdict" != fail ] || bad selfcheck_fail
[ "$major" -ge 27 ] || warn macos_lt_27
[ "$sip" = enabled ] || warn "sip_$sip"
[ "$running" = yes ] || warn not_running
[ "$obvote_plist" = yes ] || warn obvote_plist_missing
[ "$obvote_ls" = registered ] || warn "obvote_ls_$obvote_ls"
[ "$signed" = yes ] || warn not_signed
say "NATIJA" "$verdict $notes"

printf '{"field_test":"mac","macos":"%s","arch":"%s","apple_silicon":"%s","rosetta":"%s","vm":"%s","sip":"%s","installed":"%s","version":"%s","bundle_id":"%s","lsuielement":"%s","obvote_plist":"%s","obvote_ls":"%s","signed":"%s","hardened":"%s","running":"%s","login_item":"%s","selfcheck":"%s","server_http":"%s","clock_skew_s":"%s","verdict":"%s","notes":"%s"}\n' \
  "$(je "$os_ver")" "$arch" "$as" "$rosetta" "$vmm" "$sip" "$installed" "$(je "$ver")" "$(je "$bundle_id")" "$lsui" "$obvote_plist" "$obvote_ls" "$signed" "$hardened" "$running" "$login" "$sc_verdict" "$code" "$skew" "$verdict" "$(je "$notes")"
