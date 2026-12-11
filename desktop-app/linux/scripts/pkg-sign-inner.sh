#!/usr/bin/env bash
# Runs INSIDE a throw-away ubuntu container (gnupg, rpm, binutils installed there). Signs packages for the 1.0.10 automatic update
# the way ob-core's `package_signer` reads them (no gpg / rpm tool is needed on the user's computer):
#   .deb  an ar member `_gpgobv` = a detached binary OpenPGP signature (RSA, SHA-256) over the bodies of the other members
#         (not starting with `_`) in file order; dpkg ignores members starting with `_`
#   .rpm  `rpmsign --resign`: the RSAHEADER (tag 268) signature of the rpm header (what rpm itself checks, `rpm -K`)
# usage: pkg-sign-inner.sh <key fingerprint> <file>...    (GNUPGHOME already holds the secret key)
set -euo pipefail
FPR="$1"; shift
sign_deb() {
  local f; f="$(readlink -f "$1")"; local t; t="$(mktemp -d)"
  ar d "$f" _gpgobv 2>/dev/null || true
  : > "$t/signed.bin"
  for n in $(ar t "$f"); do ar p "$f" "$n" >> "$t/signed.bin"; done
  gpg --batch --yes --quiet --local-user "$FPR" --digest-algo SHA256 --detach-sign --output "$t/_gpgobv" "$t/signed.bin"
  (cd "$t" && ar r "$f" _gpgobv)
  rm -rf "$t"
}
sign_rpm() {
  printf '%%_signature gpg\n%%_gpg_name %s\n%%__gpg /usr/bin/gpg\n%%_gpg_digest_algo sha256\n' "$FPR" > "$HOME/.rpmmacros"
  rpmsign --resign "$1" >/dev/null
}
for f in "$@"; do
  case "$f" in
    *.deb) sign_deb "$f" ;;
    *.rpm) sign_rpm "$f" ;;
    *) echo "skip $f" ;;
  esac
  echo "signed $f"
done
