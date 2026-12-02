#!/usr/bin/env bash
# Shared helpers: everything runs in throw-away containers (name prefix oblin-), nothing is installed on the host.
# Limits: --cpus 4 --memory 3g (override: OBLIN_CPUS, OBLIN_MEM) (distro containers: --cpus 2 --memory 3g, sequential). Cargo registry + target dir live in the named volume oblin-cargo (keeps the tree clean).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# path as the Docker daemon sees it (Git Bash on Windows: D:/...; Linux/macOS: unchanged)
HROOT="$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))"
IMAGE="${OBLIN_IMAGE:-oblin-builder:1}"
VOL="${OBLIN_VOLUME:-oblin-cargo}"
export MSYS_NO_PATHCONV=1   # Git Bash on Windows must not rewrite /desk paths

ensure_image() {
  docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -f "$HROOT/Dockerfile.builder" -t "$IMAGE" "$HROOT"
}

# usage: dk NAME 'shell command' [extra docker args...]
dk() {
  local name="oblin-$1"; shift
  local cmd="$1"; shift
  ensure_image
  docker rm -f "$name" >/dev/null 2>&1 || true
  local rc=0
  docker run --rm --name "$name" --cpus "${OBLIN_CPUS:-4}" --memory "${OBLIN_MEM:-3g}" "$@" \
    -v "$HROOT":/desk/linux -v "$VOL":/cargo-cache \
    -e CARGO_HOME=/cargo-cache/home -e CARGO_TARGET_DIR=/cargo-cache/target \
    -w /desk/linux "$IMAGE" bash -c "$cmd" || rc=$?
  docker rm -f "$name" >/dev/null 2>&1 || true
  return $rc
}
