#!/usr/bin/env bash
# Full release build, ONE Docker build at a time (the machine is shared: --memory 3g each), then the release manifest.
#
#   bash desktop-app/release/build-all.sh --env dev  [--version 1.0.2] [--only windows,linux] [--key <dev secret>]
#   bash desktop-app/release/build-all.sh --env prod  --version 1.1.0 --seq 202612010     (EV token + GPG key required)
#   bash desktop-app/release/build-all.sh --env dev --skip-build      # manifest from the current dist/ folders only
#   bash desktop-app/release/build-all.sh --env prod --dry-run        # print the plan, run nothing
#
# Order: 1) Windows LAN (dev only)  2) Windows prod-flavor  3) Linux (prod + LAN packages in one container run)
#        4) installed-binary check (MSI -> ObOvoz.exe, deb -> /usr/bin/ob-companion)  5) manifest  6) self-test + verify
# prod: the manifest is written UNSIGNED (release/out/<id>/release-manifest.v1.unsigned.json): it is signed on the
# offline machine (RELEASE.md section 4). dev: signed here when --key <dev secret> is given.
# Lock: desktop-app/.release.lock (one release/rebuild at a time across sessions, docs/17-JARAYON-VA-JAMOA.md 3).
set -euo pipefail
REL="$(cd "$(dirname "$0")" && pwd)"
APP="$(cd "$REL/.." && pwd)"
ENV_=""; VERSION=""; ONLY="windows,linux"; SKIP_BUILD=0; DRY=0; SEQ=""; CHANNEL="pilot"; KEY=""; MIN=""; RELID=""
while [ $# -gt 0 ]; do
  case "$1" in
    --env) ENV_="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --seq) SEQ="$2"; shift 2 ;;
    --channel) CHANNEL="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --min) MIN="$2"; shift 2 ;;
    --release-id) RELID="$2"; shift 2 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ "$ENV_" = dev ] || [ "$ENV_" = prod ] || { echo "--env dev|prod" >&2; exit 2; }
has() { case ",$ONLY," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
run() { echo "+ $*"; [ $DRY = 1 ] || "$@"; }
export OB_DOCKER_MEM="${OB_DOCKER_MEM:-3g}" OB_DOCKER_CPUS="${OB_DOCKER_CPUS:-4}"
RELID="${RELID:-$(date -u +%Y.%m.%d-%H%M)}"
OUT="$REL/out/$RELID"

# ---------------------------------------------------------------- preflight
if [ "$ENV_" = prod ]; then
  [ -n "$VERSION" ] || { echo "prod: --version is required (RELEASE.md 2)" >&2; exit 2; }
  [ -n "$SEQ" ] || { echo "prod: --seq is required (monotonic, RELEASE.md 2)" >&2; exit 2; }
  [ -z "$KEY" ] || { echo "prod: the manifest is never signed on the build machine (no --key; RELEASE.md 4)" >&2; exit 2; }
  if [ $SKIP_BUILD = 0 ]; then
    if has windows; then
      : "${OB_EV_PKCS11_MODULE:?prod Windows: EV token (OB_EV_PKCS11_MODULE, OB_EV_KEY_ID, OB_EV_CERT, OB_TIMESTAMP_URL)}" "${OB_EV_KEY_ID:?}" "${OB_EV_CERT:?}" "${OB_TIMESTAMP_URL:?}"
      [ -f "$APP/windows/build/bootstrap.prod.json" ] || { echo "prod: windows/build/bootstrap.prod.json missing (not in the repo; RELEASE.md 3.1)" >&2; exit 2; }
    fi
    if has linux; then : "${OB_SIGN_KEY_FILE:?prod Linux: OB_SIGN_KEY_FILE + OB_SIGN_KEY_ID (GPG, RELEASE.md 3.2)}" "${OB_SIGN_KEY_ID:?}"; fi
  fi
  if [ -n "$(git -C "$APP" status --porcelain -- . 2>/dev/null)" ]; then echo "prod: uncommitted changes under desktop-app/ (build from a clean checkout)" >&2; exit 2; fi
fi
command -v node >/dev/null || { echo "node (>= 20) is required" >&2; exit 2; }

LOCK="$APP/.release.lock"
if [ $DRY = 0 ]; then
  if ! mkdir "$LOCK" 2>/dev/null; then echo "another release/rebuild is running: $(cat "$LOCK/owner" 2>/dev/null) (remove $LOCK only if that process is gone)" >&2; exit 3; fi
  echo "pid=$$ env=$ENV_ started=$(date -u +%FT%TZ) by=build-all.sh" > "$LOCK/owner"
  trap 'rm -rf "$LOCK"' EXIT
fi

# ---------------------------------------------------------------- 1-3 builds (sequential)
if [ $SKIP_BUILD = 0 ]; then
  if has windows; then
    VER_ENV=(); [ -n "$VERSION" ] && VER_ENV=(OB_VERSION="$VERSION")
    if [ "$ENV_" = dev ]; then
      echo "== 1. Windows LAN (dev imzo)"
      run env "${VER_ENV[@]}" OB_BOOTSTRAP=/work/windows/build/bootstrap.lan.json OB_SIGN_MODE=dev bash "$APP/windows/scripts/build.sh"
      echo "== 2. Windows (bootstrap.dev.json, dev imzo)"
      run env "${VER_ENV[@]}" OB_SIGN_MODE=dev bash "$APP/windows/scripts/build.sh"
    else
      echo "== 2. Windows prod (bootstrap.prod.json, EV imzo)"
      run env "${VER_ENV[@]}" OB_BOOTSTRAP=/work/windows/build/bootstrap.prod.json OB_SIGN_MODE=ev bash "$APP/windows/scripts/build.sh"
    fi
  fi
  if has linux; then
    echo "== 3. Linux (deb + rpm, prod va LAN; prod: GPG imzo)"
    if [ -n "$VERSION" ] && ! grep -q "^version = \"$VERSION\"" "$APP/linux/Cargo.toml"; then
      echo "ogohlantirish: linux/Cargo.toml [workspace.package] version != $VERSION (Linux version comes from Cargo.toml; bump it in the release commit)" >&2
      [ "$ENV_" = prod ] && exit 2
    fi
    run bash "$APP/linux/scripts/package.sh"
  fi
fi

# ---------------------------------------------------------------- 4. installed binary == the binary inside the installer
if [ $DRY = 0 ] && has windows && ls "$APP"/windows/dist/ObOvoz-*.msi >/dev/null 2>&1 && docker image inspect obwin-builder:1 >/dev/null 2>&1; then
  echo "== 4a. MSI ichidagi ObOvoz.exe == dist exe (msiextract, --memory 1g)"
  M="$APP/windows"; command -v cygpath >/dev/null 2>&1 && M="$(cygpath -w "$APP/windows")"
  MSYS_NO_PATHCONV=1 docker run --rm --name obrel-bincheck --memory 1g --cpus 2 -v "$M:/w:ro" obwin-builder:1 bash -c '
    set -e; rc=0
    for s in /w/dist/SIZES*.txt; do
      f=$(basename "$s" .txt); f=${f#SIZES}; ver=$(head -1 "$s" | grep -o "version=[^ ]*" | cut -d= -f2)
      msi=/w/dist/ObOvoz-$ver$f.msi; exe=/w/dist/ObOvoz$f.exe; [ -f "$msi" ] || continue
      d=$(mktemp -d); (cd "$d" && msiextract "$msi" >/dev/null)
      a=$(sha256sum "$(find "$d" -iname ObOvoz.exe | head -1)" | cut -c1-64); b=$(sha256sum "$exe" | cut -c1-64)
      if [ "$a" = "$b" ]; then echo "OK  $(basename "$msi") -> $(basename "$exe") $a"; else echo "XATO $(basename "$msi"): ichidagi exe $a != $(basename "$exe") $b"; rc=1; fi
    done; exit $rc'
fi
if [ $DRY = 0 ] && has linux && ls "$APP"/linux/dist/*.deb >/dev/null 2>&1; then
  echo "== 4b. deb ichidagi /usr/bin/ob-companion == dist binar (--memory 1g)"
  L="$APP/linux"; command -v cygpath >/dev/null 2>&1 && L="$(cygpath -w "$APP/linux")"
  MSYS_NO_PATHCONV=1 docker run --rm --name obrel-debcheck --memory 1g --cpus 2 -v "$L:/l:ro" debian:12 bash -c '
    set -e; rc=0
    for d in /l/dist/*.deb; do
      case "$d" in *-lan.deb) b=/l/dist/ob-companion-linux-x86_64-lan ;; *) b=/l/dist/ob-companion-linux-x86_64 ;; esac
      a=$(dpkg-deb --fsys-tarfile "$d" | tar -xO --wildcards "*usr/bin/ob-companion" | sha256sum | cut -c1-64); c=$(sha256sum "$b" | cut -c1-64)
      if [ "$a" = "$c" ]; then echo "OK  $(basename "$d") $a"; else echo "XATO $(basename "$d"): $a != $(basename "$b") $c"; rc=1; fi
    done; exit $rc'
fi

# ---------------------------------------------------------------- 5. manifest
echo "== 5. Reliz manifesti"
FLAV=prod; [ "$ENV_" = dev ] && FLAV=prod,lan
ARGS=(build --env "$ENV_" --channel "$CHANNEL" --flavors "$FLAV" --platforms "$ONLY,macos" --release-id "$RELID")
[ -n "$SEQ" ] && ARGS+=(--seq "$SEQ")
[ -n "$MIN" ] && ARGS+=(--min "$MIN")
if [ -n "$KEY" ]; then
  run node "$REL/make-manifest.mjs" "${ARGS[@]}" --key "$KEY" --out "$OUT/release-manifest.v1.json"
else
  run node "$REL/make-manifest.mjs" "${ARGS[@]}" --out "$OUT/release-manifest.v1.unsigned.json"
fi

# ---------------------------------------------------------------- 6. self-test (+ verify when signed)
echo "== 6. Tekshiruv"
run node "$REL/test/selftest.mjs"
if [ -n "$KEY" ] && [ $DRY = 0 ]; then
  PUB="${KEY%.secret.json}.pub.json"
  NAPP="$APP"; command -v cygpath >/dev/null 2>&1 && NAPP="$(cygpath -m "$APP")"   # Git Bash does not rewrite paths inside k=v
  [ -f "$PUB" ] && run node "$REL/verify-manifest.mjs" "$OUT/release-manifest.v1.json" --pub "$PUB" --dist "windows=$NAPP/windows/dist,linux=$NAPP/linux/dist"
fi
echo "Tayyor: $OUT"
[ "$ENV_" = prod ] && echo "Keyingi qadam: unsigned manifestni oflayn kompyuterga olib borib imzolash (RELEASE.md 4), keyin serverga import (RELEASE.md 5)."
exit 0
