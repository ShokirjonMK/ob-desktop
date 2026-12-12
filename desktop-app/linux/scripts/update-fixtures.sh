#!/usr/bin/env bash
# Fixtures of the E2E scenario (U): throw-away OpenPGP keys A (pinned by the test app) and B (not pinned) and tiny signed packages
# built by REAL tools (dpkg-deb, rpmbuild, gpg, ar, rpmsign) in an ubuntu container, so the app's own OpenPGP reader is tested
# against what the real tools write. Output (git-ignored): target/update-fixtures/{fixtures.env, *.deb, *.rpm}.
# 1.0.11: the packages are named like the LAN build's own package (`ob-companion-lan`, review L1: the helper refuses another
# name) at a version far above the app (FIXV); `deps` has a dependency nothing provides (review M3), `wrongname` another name.
source "$(dirname "$0")/_lib.sh"
mkdir -p "$ROOT/target/update-fixtures"
docker rm -f oblin-upd-fix >/dev/null 2>&1 || true
docker run --rm --name oblin-upd-fix --cpus 2 --memory 1g --tmpfs /gnupg:mode=0700 -v "$HROOT":/desk/linux -w /desk/linux ubuntu:24.04 bash -c '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive GNUPGHOME=/gnupg
for i in 1 2 3 4; do timeout 180 apt-get update -qq >/dev/null 2>&1 && break; sleep 10; done
apt-get install -y -qq --no-install-recommends gnupg rpm binutils >/dev/null
O=target/update-fixtures; rm -rf $O; mkdir -p $O
b64u() { base64 -w0 | tr "+/" "-_" | tr -d "="; }
for K in A B; do
  gpg --batch --quiet --passphrase "" --quick-gen-key "ob e2e update key $K <noreply@example.invalid>" rsa3072 sign 1d
done
fpr() { gpg --list-keys --with-colons "ob e2e update key $1" | awk -F: "/^fpr/{print \$10; exit}"; }
FA=$(fpr A); FB=$(fpr B)
V=99.0.1
{
  echo "FIXV=$V"
  echo "FPR_A=$(echo $FA | tr A-F a-f)"; echo "PUB_A=$(gpg --export $FA | b64u)"
  echo "FPR_B=$(echo $FB | tr A-F a-f)"; echo "PUB_B=$(gpg --export $FB | b64u)"
} > $O/fixtures.env
mkdeb() { # file version [package] [extra control line]
  local d; d=$(mktemp -d); mkdir -p $d/DEBIAN $d/usr/share/ob-e2e-update
  echo "$2" > $d/usr/share/ob-e2e-update/marker
  printf "Package: %s\nVersion: %s-1\nArchitecture: all\nMaintainer: e2e <noreply@example.invalid>\n%bDescription: ob e2e update fixture\n" "${3:-ob-companion-lan}" "$2" "${4:-}" > $d/DEBIAN/control
  dpkg-deb -Zxz --root-owner-group --build $d $O/$1 >/dev/null; rm -rf $d
}
mkdeb good-$V.deb $V; cp $O/good-$V.deb $O/other-$V.deb; cp $O/good-$V.deb $O/unsigned-$V.deb
mkdeb deps-$V.deb $V ob-companion-lan "Depends: libc6, ob-e2e-missing-dep (>= 1) | ob-e2e-missing-too\n"
mkdeb wrongname-$V.deb $V ob-e2e-update
for f in good deps wrongname; do bash scripts/pkg-sign-inner.sh $FA $O/$f-$V.deb >/dev/null; done
bash scripts/pkg-sign-inner.sh $FB $O/other-$V.deb >/dev/null
# rpm: a noarch package with one file; signed with A
R=$(mktemp -d); mkdir -p $R/SPECS
cat > $R/SPECS/t.spec <<SPEC
Name: ob-companion-lan
Version: $V
Release: 1
Summary: ob e2e update fixture
License: Proprietary
BuildArch: noarch
%description
fixture
%install
mkdir -p %{buildroot}/usr/share/ob-e2e-update
echo $V > %{buildroot}/usr/share/ob-e2e-update/marker
%files
/usr/share/ob-e2e-update/marker
SPEC
rpmbuild --define "_topdir $R" -bb $R/SPECS/t.spec >/dev/null 2>&1
cp $R/RPMS/noarch/*.rpm $O/good-$V.rpm
bash scripts/pkg-sign-inner.sh $FA $O/good-$V.rpm >/dev/null
ls -la $O
'
