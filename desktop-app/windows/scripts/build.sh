#!/usr/bin/env bash
# Host: hammasini Docker ichida yig'adi (kompyuterga hech narsa o'rnatilmaydi).
#   bash desktop-app/windows/scripts/build.sh            # test + E2E + exe + MSI (dev imzo)
#   OB_SIGN_MODE=none bash .../build.sh                   # imzosiz
#   OB_VERSION=1.0.1 bash .../build.sh
# Rasm: obwin-builder:1 (build/Dockerfile: mcr.microsoft.com/dotnet/sdk:8.0 + wixl/msitools + osslsigncode + nodejs).
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$HERE"   # windows/ (o'z-o'zidan yetarli: spec nusxasi windows/spec da)
if ! docker image inspect obwin-builder:1 >/dev/null 2>&1; then
  docker build -t obwin-builder:1 "$HERE/build"
fi
MOUNT="$ROOT"
command -v cygpath >/dev/null 2>&1 && MOUNT="$(cygpath -w "$ROOT")"
# Xotira cheklovi: mashina boshqa sessiyalar bilan bo'lingan (standart 3g; OB_DOCKER_MEM bilan o'zgartiriladi)
MSYS_NO_PATHCONV=1 docker run --rm --name obwin-build --cpus "${OB_DOCKER_CPUS:-4}" --memory "${OB_DOCKER_MEM:-3g}" \
  -e OB_OUT -e OB_DEBUG -e OB_FLAVOR -e OB_VERSION -e OB_SIGN_MODE -e OB_BOOTSTRAP -e OB_SKIP_TESTS \
  -e OB_EV_PKCS11_MODULE -e OB_EV_KEY_ID -e OB_EV_CERT -e OB_TIMESTAMP_URL \
  -v "$MOUNT:/work/windows" -v obwin-nuget:/root/.nuget/packages \
  obwin-builder:1 bash /work/windows/scripts/build-inner.sh
