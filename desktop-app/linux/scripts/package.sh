#!/usr/bin/env bash
# Release build + .deb (cargo-deb) + .rpm (cargo-generate-rpm) -> dist/. Runs in the builder container (Debian 11 base:
# glibc 2.31 / tpm2-tss 3.0.3, the oldest of all targets). Prints sizes, linked libraries, the newest glibc symbol used and
# the SHA-256 of the release binary (server allowlist). Packages are UNSIGNED unless OB_SIGN_KEY_FILE + OB_SIGN_KEY_ID are
# set (then scripts/sign-release.sh runs: signed apt/dnf repositories in dist/signed, see README "Paket imzosi").
# 1.0.11 (review H1): OB_PROD_FINAL=1 = the production release build: the build refuses development / test trust anchors in
# packaging/config.json (-dev / MKdev- kids, the DEV OpenPGP key, any key of spec-vectors/test-vectors) and no LAN packages are
# made. Without it the packages are a DEMO build (warning printed).
source "$(dirname "$0")/_lib.sh"
mkdir -p "$ROOT/dist"
dk package 'set -e
PF="${OB_PROD_FINAL:-}"
if [ "$PF" = 1 ]; then echo "== PROD FINAL build (OB_PROD_FINAL=1): trust anchors checked, no LAN packages (dist/ emptied: a refused build leaves no demo package behind)"; rm -f dist/*.deb dist/*.rpm dist/ob-companion-linux-x86_64* dist/SHA256SUMS; else echo "== DEMO build (OB_PROD_FINAL unset): not for production"; fi
cargo build --release -p ob-app
B=$CARGO_TARGET_DIR/release/ob-companion
# 1.0.6 integrity_fail: the package carries /usr/lib/ob-companion/binary.sha256 (root-owned, sha256sum format) naming the
# binary it ships; the app compares its own /proc/self/exe with it (no manifest = developer build = no flag)
mkdir -p packaging/generated
echo "$(sha256sum $B | cut -c1-64)  /usr/bin/ob-companion" > packaging/generated/binary.sha256
cargo deb -p ob-app --no-build --no-strip --output dist/ >/dev/null
cargo generate-rpm -p crates/ob-app --target-dir $CARGO_TARGET_DIR -o dist/ >/dev/null
cp $B dist/ob-companion-linux-x86_64
# LAN / dev packages (package ob-companion-lan): binary with feature `lan` (http base allowed), config = packaging/config-lan.json
if [ "$PF" != 1 ]; then
export CARGO_TARGET_DIR=/cargo-cache/target-lan
cargo build --release -p ob-app --features lan
echo "$(sha256sum $CARGO_TARGET_DIR/release/ob-companion | cut -c1-64)  /usr/bin/ob-companion" > packaging/generated/binary-lan.sha256
V0=$(cargo metadata --no-deps --format-version 1 | grep -o "\"version\":\"[0-9.]*\"" | head -1 | cut -d\" -f4)
cargo deb -p ob-app --variant lan --no-build --no-strip --output dist/ob-companion_${V0}-1_amd64-lan.deb >/dev/null
cargo generate-rpm -p crates/ob-app --variant lan --target-dir $CARGO_TARGET_DIR -o dist/ob-companion-${V0}-1.x86_64-lan.rpm >/dev/null
cp $CARGO_TARGET_DIR/release/ob-companion dist/ob-companion-linux-x86_64-lan
fi
cd dist && sha256sum ob-companion-linux-x86_64* *.deb *.rpm > SHA256SUMS
echo "== sizes"; ls -l ob-companion-linux-x86_64* *.deb *.rpm
echo "== libraries"; ldd ob-companion-linux-x86_64 | awk "{print \$1}"
echo "== newest glibc symbol"; objdump -T ob-companion-linux-x86_64 | grep -o "GLIBC_[0-9.]*" | sort -uV | tail -1
echo "== deb control"; dpkg-deb -f ob-companion_*_amd64.deb Package Version Depends Installed-Size
echo "== deb files"; dpkg-deb -c ob-companion_*_amd64.deb | awk "{print \$6}"
V=$(dpkg-deb -f ob-companion_*_amd64.deb Version | cut -d- -f1)
echo "== size check: release binary < 6 MB"
SZ=$(stat -c %s ob-companion-linux-x86_64)
[ "$SZ" -lt 6291456 ] && echo "SIZE ok ($SZ bytes)" || { echo "SIZE FAIL ($SZ bytes >= 6 MB)"; exit 1; }
echo "== maintainer scripts (P-11: a step that silently dropped out must fail the build; P-15: scripts never fail an install)"
rm -rf /tmp/dctl && mkdir -p /tmp/dctl && dpkg-deb -e ob-companion_*_amd64.deb /tmp/dctl
for w in dpkg-statoverride udevadm policy-sync systemd-tmpfiles try-restart "|| true"; do
  grep -q -- "$w" /tmp/dctl/postinst || { echo "SCRIPT FAIL: deb postinst lacks: $w"; exit 1; }
done
grep -q -- "policy-sync --remove" /tmp/dctl/prerm || { echo "SCRIPT FAIL: deb prerm lacks policy-sync --remove"; exit 1; }
for f in postinst prerm postrm; do
  [ -x /tmp/dctl/$f ] && tail -n 1 /tmp/dctl/$f | grep -q "^exit 0" && sh -n /tmp/dctl/$f || { echo "SCRIPT FAIL: deb $f not executable / syntax / does not end with exit 0"; exit 1; }
done
echo "SCRIPTS ok (deb postinst/prerm/postrm)"
dpkg-deb -c ob-companion_*_amd64.deb > /tmp/debfiles.txt
for u in usr/lib/systemd/system/ob-companion-policy.path usr/lib/systemd/system/ob-companion-policy.service usr/lib/systemd/system/ob-companion-update.path usr/lib/systemd/system/ob-companion-update.service usr/lib/systemd/system/ob-companion-tcglog.service usr/lib/tmpfiles.d/ob-companion.conf usr/lib/systemd/user/ob-companion.service; do
  grep -q "$u" /tmp/debfiles.txt || { echo "FILES FAIL: deb lacks $u"; exit 1; }
done
grep -q -- "tcg-log-sync" /tmp/dctl/postinst || { echo "SCRIPT FAIL: deb postinst lacks tcg-log-sync"; exit 1; }
echo "FILES ok (policy / update / tcg-log units, tmpfiles, user unit in the deb)"
# review L1: production = ob-companion, LAN / dev = ob-companion-lan (Conflicts / Replaces each other)
[ "$(dpkg-deb -f ob-companion_*_amd64.deb Package)" = ob-companion ] || { echo "NAME FAIL: production deb"; exit 1; }
if [ "$PF" != 1 ]; then
  [ "$(dpkg-deb -f *-lan.deb Package)" = ob-companion-lan ] && dpkg-deb -f *-lan.deb Conflicts | grep -qx ob-companion || { echo "NAME FAIL: LAN deb"; exit 1; }
fi
echo "NAMES ok"
if command -v rpm >/dev/null 2>&1; then
  rpm -qp --scripts ob-companion-*.x86_64.rpm | grep -q policy-sync || { echo "SCRIPT FAIL: rpm scriptlets lack policy-sync"; exit 1; }
  rpm -qpl ob-companion-*.x86_64.rpm | grep -q ob-companion-policy.path || { echo "FILES FAIL: rpm lacks the policy path unit"; exit 1; }
  rpm -qpl ob-companion-*.x86_64.rpm | grep -q ob-companion-update.path || { echo "FILES FAIL: rpm lacks the update path unit"; exit 1; }
  rpm -qpl ob-companion-*.x86_64.rpm | grep -q ob-companion-tcglog.service || { echo "FILES FAIL: rpm lacks the tcg-log unit"; exit 1; }
  rpm -qp --qf "[%{FILEMODES:perms} %{FILEGROUPNAME} %{FILENAMES}\n]" ob-companion-*.x86_64.rpm | grep -q "^-rwxr-sr-x tss /usr/bin/ob-companion$" || { echo "MODE FAIL: rpm /usr/bin/ob-companion is not root:tss 2755"; exit 1; }
  echo "RPM scripts + files ok"
else
  echo "(rpm tool not in the builder image: rpm scriptlets are checked by scripts/distro-test.sh on fedora / rocky)"
fi
echo "== integrity manifest (must equal the packaged binary)"
for P in ob-companion_*_amd64*.deb; do
  M=$(dpkg-deb --fsys-tarfile $P | tar -xO --wildcards "*usr/lib/ob-companion/binary.sha256" | cut -c1-64)
  X=$(dpkg-deb --fsys-tarfile $P | tar -xO --wildcards "*usr/bin/ob-companion" | sha256sum | cut -c1-64)
  [ -n "$M" ] && [ "$M" = "$X" ] && echo "MANIFEST ok ($P)" || { echo "MANIFEST FAIL ($P: $M vs $X)"; exit 1; }
done
if command -v rpm2cpio >/dev/null 2>&1; then
  for R in ob-companion-*.x86_64*.rpm; do
    M=$(rpm2cpio $R | cpio -i --to-stdout "./usr/lib/ob-companion/binary.sha256" 2>/dev/null | cut -c1-64)
    X=$(rpm2cpio $R | cpio -i --to-stdout "./usr/bin/ob-companion" 2>/dev/null | sha256sum | cut -c1-64)
    [ -n "$M" ] && [ "$M" = "$X" ] && echo "MANIFEST ok ($R)" || { echo "MANIFEST FAIL ($R)"; exit 1; }
  done
else
  echo "(rpm2cpio not in the builder image: the rpm manifest is checked by scripts/distro-test.sh on fedora / rocky)"
fi
[ "$PF" = 1 ] || { echo "== LAN config"; dpkg-deb --fsys-tarfile *-lan.deb | tar -xO --wildcards "*etc/ob-companion/config.json"; }
echo "== release binary for the server allowlist (panel: Versiyalar -> Ruxsat etilgan binar xeshlari; TAMPER.md bin_unknown)"
echo "os=linux version=$V bytes=$(stat -c %s ob-companion-linux-x86_64) sha256=$(sha256sum ob-companion-linux-x86_64 | cut -c1-64)"
[ "$PF" = 1 ] || echo "lan bytes=$(stat -c %s ob-companion-linux-x86_64-lan) sha256=$(sha256sum ob-companion-linux-x86_64-lan | cut -c1-64)"
echo "deb /usr/bin/ob-companion sha256=$(dpkg-deb --fsys-tarfile ob-companion_*_amd64.deb | tar -xO --wildcards "*usr/bin/ob-companion" | sha256sum | cut -c1-64) (must be equal)"' -e OB_PROD_FINAL="${OB_PROD_FINAL:-}"
if [ -n "${OB_SIGN_KEY_FILE:-}" ] && [ -n "${OB_SIGN_KEY_ID:-}" ]; then
  bash "$ROOT/scripts/sign-release.sh"
else
  echo "== UNSIGNED dev build: dist/*.deb, dist/*.rpm carry no release signature (not for publication)."
  echo "   Release: OB_SIGN_KEY_FILE=... OB_SIGN_KEY_ID=... bash scripts/package.sh  (or scripts/sign-release.sh afterwards)"
fi
