#!/usr/bin/env bash
# Open Budget kompyuter ilovasi: qurilma matritsasi uchun ma'lumot yig'ish (Ubuntu, Debian, Kali, RHEL/Rocky/Alma).
#
# FAQAT O'QIYDI: hech narsa o'rnatmaydi, o'zgartirmaydi, tarmoqqa yubormaydi; root KERAK EMAS (oddiy foydalanuvchi,
# ilova ham shunday ishlaydi: spec INVENTORY 8.1). tpm2-tools bo'lsa TPM ishlab chiqaruvchisi va EK sertifikati ham
# o'qiladi (o'rnatish shart emas; yo'q bo'lsa natijada "tpm2_tools": false).
# Seriyalar / UUID / EK sertifikati faqat XESH: "qa-h1:" + SHA-256("ob-qa-h1|<salt>|<maydon>|<qiymat>")[0..16].
# Kompyuter nomi, foydalanuvchi nomi, IP/MAC, fayl yo'llari YIG'ILMAYDI.
#
#   bash collect-linux.sh [--matrix-id L-UBU2404-NTC] [--tester t07] [--result ok|fail|partial|not_run]
#                         [--reason <kod>] [--note "..."] [--salt ob-qa-2026] [--out fayl.json]
set -u
MATRIX_ID=""; TESTER=""; RESULT=""; REASON=""; NOTE=""; SALT="ob-qa-2026"; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --matrix-id) MATRIX_ID="$2"; shift 2 ;;
    --tester) TESTER="$2"; shift 2 ;;
    --result) RESULT="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --note) NOTE="$2"; shift 2 ;;
    --salt) SALT="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "noma'lum parametr: $1" >&2; exit 2 ;;
  esac
done
case "$RESULT" in ""|ok|fail|partial|not_run) ;; *) echo "--result ok|fail|partial|not_run" >&2; exit 2 ;; esac

# ---------------------------------------------------------------- helpers
js() { # JSON string or null (control characters dropped)
  local s; s=$(printf '%s' "${1-}" | tr -d '\000-\037' | sed -e 's/^ *//' -e 's/ *$//')
  if [ -z "$s" ]; then printf 'null'; return; fi
  s=${s//\\/\\\\}; s=${s//\"/\\\"}
  printf '"%s"' "$s"
}
jb() { case "${1-}" in true|1|yes) printf 'true' ;; false|0|no) printf 'false' ;; *) printf 'null' ;; esac; }
jn() { case "${1-}" in ''|*[!0-9]*) printf 'null' ;; *) printf '%s' "$1" ;; esac; }
rd() { [ -r "$1" ] && head -c 4096 "$1" 2>/dev/null | tr -d '\000' | head -1; }
INVALID='|TO BE FILLED BY O.E.M.|DEFAULT STRING|SYSTEM SERIAL NUMBER|NOT APPLICABLE|N/A|NONE|0|00000000-0000-0000-0000-000000000000|FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF|03000200-0400-0500-0006-000700080009|123456789|CHASSIS SERIAL NUMBER|'
qh() { # qh <field> <value>
  local v; v=$(printf '%s' "${2-}" | tr -s '[:space:]' ' ' | sed -e 's/^ *//' -e 's/ *$//')
  local up; up=$(printf '%s' "$v" | tr '[:lower:]' '[:upper:]')
  if [ -z "$v" ] || [[ "$INVALID" == *"|$up|"* ]]; then printf 'null'; return; fi
  printf '"qa-h1:%s"' "$(printf 'ob-qa-h1|%s|%s|%s' "$SALT" "$1" "$v" | sha256sum | cut -c1-16)"
}
qhf() { # qhf <field> <file with bytes>
  [ -s "$2" ] || { printf 'null'; return; }
  printf '"qa-h1:%s"' "$( { printf 'ob-qa-h1|%s|%s|' "$SALT" "$1"; cat "$2"; } | sha256sum | cut -c1-16)"
}
have() { command -v "$1" >/dev/null 2>&1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# ---------------------------------------------------------------- OS
OS_ID=""; OS_VER=""; OS_LIKE=""; OS_PRETTY=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  OS_ID=$(. /etc/os-release; echo "${ID-}"); OS_VER=$(. /etc/os-release; echo "${VERSION_ID-}")
  OS_LIKE=$(. /etc/os-release; echo "${ID_LIKE-}"); OS_PRETTY=$(. /etc/os-release; echo "${PRETTY_NAME-}")
fi
[ "$OS_ID" = "kali" ] || [ "$OS_ID" = "kali-rolling" ] && OS_ID=kali
ARCH_RAW=$(uname -m); case "$ARCH_RAW" in x86_64) ARCH=x64 ;; aarch64|arm64) ARCH=arm64 ;; *) ARCH=$ARCH_RAW ;; esac
KERNEL=$(uname -r)
GLIBC=$(ldd --version 2>/dev/null | head -1 | grep -o '[0-9]\+\.[0-9]\+$')
# default panel list (spec PANEL-SETTINGS desktop.os.allowed): ubuntu 22.04/24.04, debian 12, kali, rhel 9 (+ ID_LIKE)
ALLOWED=false; MATCHED="$OS_ID"
case "$OS_ID:$OS_VER" in ubuntu:22.04*|ubuntu:24.04*|debian:12*|kali:*|rhel:9*) ALLOWED=true ;; esac
if [ "$ALLOWED" = false ]; then for w in $OS_LIKE; do [ "$w" = rhel ] && case "$OS_VER" in 9*) ALLOWED=true; MATCHED=rhel ;; esac; done; fi
LIBTSS=$(ldconfig -p 2>/dev/null | grep -o 'libtss2-esys\.so\.[0-9.]*' | head -1)

# ---------------------------------------------------------------- CPU, DMI (no root: serials usually unreadable -> null)
CPU_VENDOR=$(grep -m1 -E '^(vendor_id|CPU implementer)' /proc/cpuinfo | cut -d: -f2)
CPU_MODEL=$(grep -m1 -E '^(model name|Model)' /proc/cpuinfo | cut -d: -f2)
[ -z "$CPU_MODEL" ] && have lscpu && CPU_MODEL=$(lscpu 2>/dev/null | grep -m1 'Model name' | cut -d: -f2)
THREADS=$(nproc 2>/dev/null)
D=/sys/class/dmi/id
SERIAL_READABLE=false; [ -r $D/product_serial ] && SERIAL_READABLE=true

# ---------------------------------------------------------------- firmware
FW_TYPE=bios; [ -d /sys/firmware/efi ] && FW_TYPE=uefi
SB=""
SBF=$(ls /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | head -1)
if [ -n "$SBF" ] && [ -r "$SBF" ]; then b=$(od -An -t u1 -j4 -N1 "$SBF" 2>/dev/null | tr -d ' '); [ "$b" = 1 ] && SB=true || SB=false
elif have mokutil; then mokutil --sb-state 2>/dev/null | grep -q 'enabled' && SB=true || SB=false; fi

# ---------------------------------------------------------------- TPM
T=/sys/class/tpm/tpm0
TPM_PRESENT=false; TPM_MAJOR=""; TPM_HID=""; TPM_DESC=""
if [ -d $T ]; then
  TPM_PRESENT=true
  TPM_MAJOR=$(rd $T/tpm_version_major)
  TPM_HID=$(rd $T/device/firmware_node/hid); [ -z "$TPM_HID" ] && TPM_HID=$(rd $T/device/modalias)
  TPM_DESC=$(rd $T/device/description)
fi
RM_ACCESS=no; [ -r /dev/tpmrm0 ] && [ -w /dev/tpmrm0 ] && RM_ACCESS=rw
[ -e /dev/tpmrm0 ] || RM_ACCESS=missing
TPM_GROUP=$(stat -c %G /dev/tpmrm0 2>/dev/null)
IN_GROUP=false; [ -n "$TPM_GROUP" ] && id -nG 2>/dev/null | tr ' ' '\n' | grep -qx "$TPM_GROUP" && IN_GROUP=true
TOOLS=false; MFR=""; VSTR=""; FW1=""; FW2=""; EK_RSA="null"; EK_ECC="null"
if have tpm2_getcap && { [ "$RM_ACCESS" = rw ] || [ -n "${TPM2TOOLS_TCTI-}" ]; }; then   # TPM2TOOLS_TCTI preset = lab/swtpm only
  TOOLS=true
  export TPM2TOOLS_TCTI="${TPM2TOOLS_TCTI:-device:/dev/tpmrm0}"
  P=$(tpm2_getcap properties-fixed 2>/dev/null)
  val() { printf '%s\n' "$P" | awk -v k="$1:" '$1==k{f=1;next} f&&/value:/{gsub(/"/,"",$2);print $2;exit} f&&/raw:/{r=$2} f&&/^[A-Z]/{exit} END{}'; }
  raw() { printf '%s\n' "$P" | awk -v k="$1:" '$1==k{f=1;next} f&&/raw:/{print $2;exit}'; }
  MFR=$(val TPM2_PT_MANUFACTURER)
  VSTR="$(val TPM2_PT_VENDOR_STRING_1)$(val TPM2_PT_VENDOR_STRING_2)"
  FW1=$(raw TPM2_PT_FIRMWARE_VERSION_1); FW2=$(raw TPM2_PT_FIRMWARE_VERSION_2)
  ek() { # ek <index> -> JSON object
    if tpm2_nvread "$1" -o "$TMP/ek.der" >/dev/null 2>&1 && [ -s "$TMP/ek.der" ]; then
      local iss="" alg=""
      if have openssl; then
        iss=$(openssl x509 -inform DER -in "$TMP/ek.der" -noout -issuer 2>/dev/null | sed 's/^issuer=//')
        alg=$(openssl x509 -inform DER -in "$TMP/ek.der" -noout -text 2>/dev/null | grep -m1 'Public Key Algorithm' | cut -d: -f2)
      fi
      printf '{"present":true,"issuer":%s,"key_alg":%s,"cert_h":%s}' "$(js "$iss")" "$(js "$alg")" "$(qhf ek_cert "$TMP/ek.der")"
      rm -f "$TMP/ek.der"
    else printf '{"present":false}'; fi
  }
  EK_RSA=$(ek 0x1c00002); EK_ECC=$(ek 0x1c0000a)
fi
FWV=""
if [ -n "$FW1" ]; then f1=$((FW1)); f2=$((${FW2:-0})); FWV="$((f1 >> 16)).$((f1 & 65535)).$((f2 >> 16)).$((f2 & 65535))"; fi
case "$MFR" in
  INTC) KIND=firmware_intel_ptt ;; AMD*) KIND=firmware_amd_ftpm ;; IFX|NTC|STM|NTZ|ATML|NSM|SMSC|BRCM) KIND=discrete ;;
  MSFT) KIND=msft_pluton_or_vtpm ;; IBM) KIND=virtual_swtpm ;; "") if [ "$TPM_PRESENT" = true ]; then KIND=unknown_need_tpm2_tools; else KIND=none; fi ;; *) KIND=unknown ;;
esac

# ---------------------------------------------------------------- virtualisation, session
HV=false; grep -qw hypervisor /proc/cpuinfo 2>/dev/null && HV=true
VIRT=""; CONT=""
if have systemd-detect-virt; then VIRT=$(systemd-detect-virt -v 2>/dev/null); CONT=$(systemd-detect-virt -c 2>/dev/null); fi
WSL=false; case "$KERNEL" in *microsoft*|*Microsoft*|*WSL*) WSL=true ;; esac
REMOTE=false; [ -n "${SSH_CONNECTION-}" ] && REMOTE=true

# ---------------------------------------------------------------- installed app
APP_VER=""
if have dpkg-query; then APP_VER=$(dpkg-query -W -f '${Version}' ob-companion 2>/dev/null); fi
if [ -z "$APP_VER" ] && have rpm; then APP_VER=$(rpm -q --qf '%{VERSION}-%{RELEASE}' ob-companion 2>/dev/null | grep -v 'not installed'); fi
APP_RUN=false; pgrep -x ob-companion >/dev/null 2>&1 && APP_RUN=true

# ---------------------------------------------------------------- JSON
UUIDH=$(qh smbios_uuid "$(rd $D/product_uuid)")
ID8=$(printf '%s' "$UUIDH" | tr -d '"' | cut -c7-14); [ "$UUIDH" = null ] && ID8=nouuid
[ -z "$OUT" ] && OUT="./ob-qa-lin-${ID8}-$(date -u +%Y%m%d%H%M).json"
{
  printf '{\n "schema":"ob-qa-device-1","collector":"collect-linux.sh/1.0","collected_at":"%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf ' "matrix_id":%s,"tester":%s,\n' "$(js "$MATRIX_ID")" "$(js "$TESTER")"
  printf ' "os":{"family":"linux","distro_id":%s,"distro_version":%s,"distro_id_like":%s,"pretty":%s,"kernel":%s,"glibc":%s,"libtss2_esys":%s,"matched_distro":%s,"allowed_by_default":%s,"session_type":%s,"desktop":%s},\n' \
    "$(js "$OS_ID")" "$(js "$OS_VER")" "$(js "$OS_LIKE")" "$(js "$OS_PRETTY")" "$(js "$KERNEL")" "$(js "$GLIBC")" "$(js "$LIBTSS")" "$(js "$MATCHED")" "$ALLOWED" "$(js "${XDG_SESSION_TYPE-}")" "$(js "${XDG_CURRENT_DESKTOP-}")"
  printf ' "arch":%s,\n' "$(js "$ARCH")"
  printf ' "cpu":[{"vendor":%s,"model":%s,"cores":null,"threads":%s}],\n' "$(js "$CPU_VENDOR")" "$(js "$CPU_MODEL")" "$(jn "$THREADS")"
  printf ' "system":{"manufacturer":%s,"model":%s,"family":%s,"board_vendor":%s,"board_product":%s},\n' \
    "$(js "$(rd $D/sys_vendor)")" "$(js "$(rd $D/product_name)")" "$(js "$(rd $D/product_family)")" "$(js "$(rd $D/board_vendor)")" "$(js "$(rd $D/board_name)")"
  printf ' "firmware":{"type":"%s","vendor":%s,"version":%s,"secure_boot":%s},\n' "$FW_TYPE" "$(js "$(rd $D/bios_vendor)")" "$(js "$(rd $D/bios_version)")" "$(jb "$SB")"
  printf ' "tpm":{"present":%s,"source":"sysfs%s","version_major":%s,"acpi_hid":%s,"description":%s,"dev_tpmrm0":"%s","dev_group":%s,"user_in_group":%s,"tpm2_tools":%s,"manufacturer_id":%s,"vendor_string":%s,"fw_version":%s,"ek_cert_nv":{"rsa":%s,"ecc":%s},"kind_guess":"%s"},\n' \
    "$TPM_PRESENT" "$([ "$TOOLS" = true ] && printf '+tpm2-tools')" "$(js "$TPM_MAJOR")" "$(js "$TPM_HID")" "$(js "$TPM_DESC")" "$RM_ACCESS" "$(js "$TPM_GROUP")" "$IN_GROUP" "$TOOLS" "$(js "$MFR")" "$(js "$VSTR")" "$(js "$FWV")" "$EK_RSA" "$EK_ECC" "$KIND"
  printf ' "virt":{"hypervisor_present":%s,"systemd_virt":%s,"container":%s,"wsl_installed":%s,"vm_guess":%s,"remote_session":%s},\n' \
    "$HV" "$(js "$VIRT")" "$(js "$CONT")" "$WSL" "$(js "$(if [ -n "$VIRT" ] && [ "$VIRT" != none ]; then echo vm; elif [ "$HV" = true ]; then echo hypervisor_bit_only; else echo oem; fi)")" "$REMOTE"
  printf ' "ids_h":{"smbios_uuid":%s,"system_serial":%s,"board_serial":%s,"root_serials_readable":%s},\n' "$UUIDH" "$(qh system_serial "$(rd $D/product_serial)")" "$(qh board_serial "$(rd $D/board_serial)")" "$SERIAL_READABLE"
  printf ' "app":{"installed":%s,"running":%s,"result":%s,"reason_code":%s},\n' "$( [ -n "$APP_VER" ] && printf '{"name":"ob-companion","version":%s}' "$(js "$APP_VER")" || printf 'null')" "$APP_RUN" "$(js "$RESULT")" "$(js "$REASON")"
  printf ' "note":%s\n}\n' "$(js "$NOTE")"
} > "$OUT"

echo "OS: $OS_PRETTY ($OS_ID $OS_VER, $ARCH, kernel $KERNEL, glibc $GLIBC) allowed_by_default=$ALLOWED"
echo "TPM: present=$TPM_PRESENT major=${TPM_MAJOR:-?} mfr=${MFR:-?} kind=$KIND /dev/tpmrm0=$RM_ACCESS group=${TPM_GROUP:-?} in_group=$IN_GROUP tpm2-tools=$TOOLS"
echo "virt=${VIRT:-?} hypervisor_bit=$HV secure_boot=${SB:-?} fw=$FW_TYPE"
[ "$RM_ACCESS" != rw ] && [ "$TPM_PRESENT" = true ] && echo "ESLATMA: foydalanuvchi /dev/tpmrm0 ga yoza olmaydi (guruh ${TPM_GROUP:-tss}): ilova paketi udev qoidasi/guruhni sozlashi kerak"
echo "Natija: $OUT (ochib ko'ring: kompyuter nomi, foydalanuvchi, IP yo'q; seriyalar faqat xesh)"
