#!/usr/bin/env bash
# Linux mashinada (haqiqiy yoki VM) ishga tushiriladigan maydon tekshiruvi. Hech narsa o'zgartirmaydi (faqat o'qiydi).
# Maxfiy qiymatsiz chiqish: serial/MAC/IP/token YO'Q; faqat holat kodlari, reg_number va versiyalar. Natija: matn + oxirida bitta JSON qatori.
#   bash field-test.sh [--json]      (ilova foydalanuvchi sessiyasida ishlab turgan bo'lsa to'liqroq natija beradi)
set -u
JSON_ONLY=0; [ "${1:-}" = "--json" ] && JSON_ONLY=1
CFG=/etc/ob-companion/config.json
declare -A R
say() { [ "$JSON_ONLY" = 1 ] || printf '%-34s %s\n' "$1" "$2"; }
je() { local v="$1" b='\'; v="${v//$b/$b$b}"; v="${v//\"/$b\"}"; printf '%s' "$v"; }

# 1) tizim (ma'lumot uchun)
R[os]="$(. /etc/os-release 2>/dev/null; echo "${ID:-?}-${VERSION_ID:-?}")"; R[arch]="$(uname -m)"
R[session]="${XDG_SESSION_TYPE:-?}"
say "OS / arxitektura / sessiya" "${R[os]} / ${R[arch]} / ${R[session]}"
virt="$(systemd-detect-virt 2>/dev/null || echo none)"; R[virt]="$virt"
say "Virtualizatsiya (server rad etishi mumkin)" "$virt"

# 2) TPM
if [ -e /dev/tpmrm0 ]; then R[tpmrm]=yes; else R[tpmrm]=no; fi
[ -e /dev/tpm0 ] && R[tpm0]=yes || R[tpm0]=no
say "/dev/tpmrm0 (resource manager)" "${R[tpmrm]}"
if [ "${R[tpmrm]}" = yes ]; then
  if [ -r /dev/tpmrm0 ] && [ -w /dev/tpmrm0 ]; then R[tpm_access]=yes; else R[tpm_access]=no; fi
else R[tpm_access]=na; fi
say "TPM ruxsati (joriy foydalanuvchi)" "${R[tpm_access]}  (uaccess ACL: logind lokal faol sessiya kerak; SSH'da 'no' normal)"
R[tpm_ver]="$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null || echo ?)"
say "TPM versiyasi (major)" "${R[tpm_ver]} (2 kerak)"
R[tss_group]="$(getent group tss >/dev/null 2>&1 && echo present || echo absent)"
say "tss guruhi (ixtiyoriy, uaccess bor)" "${R[tss_group]}"
[ -f /etc/udev/rules.d/70-ob-companion-tpm.rules ] || [ -f /usr/lib/udev/rules.d/70-ob-companion-tpm.rules ] || [ -f /lib/udev/rules.d/70-ob-companion-tpm.rules ] && R[udev_rule]=yes || R[udev_rule]=no
say "udev qoidasi o'rnatilgan" "${R[udev_rule]}"
# TPM ishlab chiqaruvchi (sysfs, xom ma'lumot emas); EK sertifikati bo'lmasa server rad etadi
R[tpm_manuf]="$(cat /sys/class/tpm/tpm0/device/description 2>/dev/null | head -c 40 || true)"; [ -n "${R[tpm_manuf]}" ] || R[tpm_manuf]=unknown
say "TPM tavsifi (sysfs)" "${R[tpm_manuf]}"

# 3) paket
# the production package is ob-companion, the LAN / dev one ob-companion-lan (1.0.11)
PKGN=ob-companion; { dpkg-query -W ob-companion-lan >/dev/null 2>&1 || rpm -q ob-companion-lan >/dev/null 2>&1; } && PKGN=ob-companion-lan
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Version}' $PKGN >/dev/null 2>&1; then R[pkg]="deb $PKGN $(dpkg-query -W -f='${Version}' $PKGN)"
elif command -v rpm >/dev/null 2>&1 && rpm -q $PKGN >/dev/null 2>&1; then R[pkg]="rpm $PKGN $(rpm -q --qf '%{VERSION}-%{RELEASE}' $PKGN)"
else R[pkg]=none; fi
say "Paket o'rnatilgan" "${R[pkg]}"
[ -x /usr/bin/ob-companion ] && R[bin]="$(stat -c %s /usr/bin/ob-companion 2>/dev/null)" || R[bin]=0
say "Binar hajmi (bayt)" "${R[bin]}"

# 4) config (faqat host va rejim; pinlar/kalitlar chop etilmaydi)
base=""; if [ -f "$CFG" ]; then base="$(sed -n 's/.*"base_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CFG" | head -1)"; fi
R[base_url]="${base:-none}"
case "$base" in https://*) R[net_mode]=prod;; http://*) R[net_mode]=lan;; *) R[net_mode]=none;; esac
say "base_url / rejim" "${R[base_url]} / ${R[net_mode]}"

# 5) ilova holati (foydalanuvchi sessiyasi)
R[app]=not_running; R[state]=-; R[reg]=-; R[last_error]=-
if command -v ob-companion >/dev/null 2>&1; then
  st="$(ob-companion status --json 2>/dev/null || true)"
  if [ -n "$st" ] && printf '%s' "$st" | grep -q '"state"'; then
    R[app]=running
    R[state]="$(printf '%s' "$st" | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
    R[reg]="$(printf '%s' "$st" | sed -n 's/.*"reg_number"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"; [ -n "${R[reg]}" ] || R[reg]=-
    R[last_error]="$(printf '%s' "$st" | sed -n 's/.*"last_error"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"; [ -n "${R[last_error]}" ] || R[last_error]=-
  fi
fi
say "Ilova" "${R[app]}"
say "Holat (state)" "${R[state]}   (online = presence ishlayapti)"
say "reg_number" "${R[reg]}"
say "Oxirgi xato kodi" "${R[last_error]}"
R[systemd_user]="$(systemctl --user is-active ob-companion.service 2>/dev/null || echo unknown)"
say "systemd user unit" "${R[systemd_user]}"
R[obvote_handler]="$(xdg-mime query default x-scheme-handler/obvote 2>/dev/null || true)"; [ -n "${R[obvote_handler]}" ] || R[obvote_handler]=none
say "obvote:// ishlovchisi" "${R[obvote_handler]}"

# 6) server aloqasi (/api/desktop/v1/time: faqat HTTP kodi va soat farqi)
R[server_http]=0; R[clock_skew_s]=na
if [ -n "$base" ] && command -v curl >/dev/null 2>&1; then
  t0=$(date +%s)
  code="$(curl -s -o /dev/null -m 8 -w '%{http_code}' "${base%/}/api/desktop/v1/time" 2>/dev/null || echo 0)"
  R[server_http]="$code"
  body="$(curl -s -m 8 "${base%/}/api/desktop/v1/time" 2>/dev/null || true)"
  ts="$(printf '%s' "$body" | sed -n 's/.*"\(server_time\|now\|time\)"[[:space:]]*:[[:space:]]*\([0-9]\{10,13\}\).*/\2/p' | head -1)"
  if [ -n "$ts" ]; then [ ${#ts} -ge 13 ] && ts=$((ts/1000)); R[clock_skew_s]=$((ts-t0)); fi
fi
say "Server /api/desktop/v1/time (HTTP)" "${R[server_http]}  (200 = yetib boradi)"
say "Soat farqi (s)" "${R[clock_skew_s]}  (|farq| <= 60 bo'lishi kerak)"

# xulosa
verdict=OK; notes=""
[ "${R[tpmrm]}" = yes ] || { verdict=FAIL; notes="$notes no_tpm;"; }
[ "${R[pkg]}" != none ] || { verdict=FAIL; notes="$notes no_package;"; }
[ "${R[server_http]}" = 200 ] || { verdict=FAIL; notes="$notes server_unreachable;"; }
[ "${R[app]}" = running ] || { [ "$verdict" = OK ] && verdict=WARN; notes="$notes app_not_running;"; }
[ "${R[virt]}" = none ] || { [ "$verdict" = OK ] && verdict=WARN; notes="$notes virtual:${R[virt]};"; }
[ "${R[state]}" = online ] || { [ "$verdict" = OK ] && verdict=WARN; notes="$notes state:${R[state]};"; }
say "NATIJA" "$verdict $notes"

printf '{"field_test":"linux","os":"%s","arch":"%s","virt":"%s","tpmrm0":"%s","tpm_access":"%s","tpm_major":"%s","pkg":"%s","net_mode":"%s","app":"%s","state":"%s","reg_number":"%s","last_error":"%s","obvote_handler":"%s","server_http":"%s","clock_skew_s":"%s","verdict":"%s","notes":"%s"}\n' \
 "$(je "${R[os]}")" "${R[arch]}" "${R[virt]}" "${R[tpmrm]}" "${R[tpm_access]}" "${R[tpm_ver]}" "$(je "${R[pkg]}")" "${R[net_mode]}" "${R[app]}" "$(je "${R[state]}")" "$(je "${R[reg]}")" "$(je "${R[last_error]}")" "$(je "${R[obvote_handler]}")" "${R[server_http]}" "${R[clock_skew_s]}" "$verdict" "$(je "$notes")"
