#!/usr/bin/env bash
# 1.0.10: sign release packages for the AUTOMATIC UPDATE (the OpenPGP signature the app verifies; see pkg-sign-inner.sh) with the
# update signing key, then check the result with the app's own `update-verify`. The secret key never enters the repo or dist/:
# it is mounted read-only from OB_UPDATE_KEY_DIR (default ~/.ob-keys/linux-update-dev: secret.asc + fpr.txt) into a throw-away
# container with a tmpfs GNUPGHOME. Files are signed IN PLACE (paths relative to desktop-app/linux).
#   bash scripts/sign-update-pkg.sh dist/ob-companion_1.0.10-1_amd64-demo.deb dist/ob-companion-1.0.10-1.x86_64-demo.rpm
source "$(dirname "$0")/_lib.sh"
KD="${OB_UPDATE_KEY_DIR:-$HOME/.ob-keys/linux-update-dev}"
[ -f "$KD/secret.asc" ] && [ -f "$KD/fpr.txt" ] || { echo "no key in $KD (secret.asc, fpr.txt)"; exit 1; }
FPR="$(tr -d '[:space:]' < "$KD/fpr.txt" | tr a-f A-F)"
KDW="$(cd "$KD" && (pwd -W 2>/dev/null || pwd))"
docker rm -f oblin-upd-sign >/dev/null 2>&1 || true
docker run --rm --name oblin-upd-sign --cpus 2 --memory 1g --tmpfs /gnupg:mode=0700 -v "$HROOT":/desk/linux -v "$KDW":/keys:ro \
  -e FPR="$FPR" -w /desk/linux ubuntu:24.04 bash -c '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive GNUPGHOME=/gnupg
for i in 1 2 3 4; do timeout 180 apt-get update -qq >/dev/null 2>&1 && break; sleep 10; done
apt-get install -y -qq --no-install-recommends gnupg rpm binutils >/dev/null
gpg --batch --quiet --import /keys/secret.asc
bash scripts/pkg-sign-inner.sh "$FPR" '"$*"'
'
