#!/usr/bin/env bash
# ObCore + E2E testlari Docker'dagi rasmiy swift (Linux) rasmida. Kompyuterga hech narsa o'rnatilmaydi.
# Konteyner: obmac-test (--cpus 4 --memory 3g, --rm); SwiftPM keshi va .build: obmac-build volume (daraxt toza qoladi).
#   bash scripts/test-core-linux.sh            # build + test (+ 1.1.5: python3 -I scripts/test_check_bootstrap.py = build-mac.sh bootstrap tekshiruvi; 1.1.7: scripts/check-release.py + test_check_release.py = Release/Dev sozlamalari)
#   bash scripts/test-core-linux.sh build      # faqat build
#   bash scripts/test-core-linux.sh --filter E2E
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HROOT="$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))"
IMAGE="${OBMAC_IMAGE:-swift:6.1-jammy}"
VOL="${OBMAC_VOLUME:-obmac-build}"
export MSYS_NO_PATHCONV=1
MODE="${1:-test}"; shift || true
case "$MODE" in
  build) CMD="swift build --build-tests" ;;
  test)  CMD="swift build --build-tests && swift test --skip-build --parallel --num-workers 2 $* && python3 -I scripts/test_check_bootstrap.py && python3 -I scripts/check-release.py && python3 -I scripts/test_check_release.py && python3 -I scripts/test_verify_gzip_vectors.py && python3 -I scripts/test_set_dev_base.py" ;;
  *)     CMD="swift build --build-tests && swift test --skip-build $MODE $*" ;;
esac
docker rm -f obmac-test >/dev/null 2>&1 || true
rc=0
docker run --rm --name obmac-test --cpus 4 --memory 3g \
  -v "$HROOT":/work/macos -v "$VOL":/build \
  -w /work/macos "$IMAGE" bash -c "set -e; swift --version | head -1; export SWIFTPM_SCRATCH=/build; \
    $(printf '%s' "$CMD" | sed 's#swift build#swift build --scratch-path /build#g; s#swift test#swift test --scratch-path /build#g')" || rc=$?
docker rm -f obmac-test >/dev/null 2>&1 || true
exit $rc
