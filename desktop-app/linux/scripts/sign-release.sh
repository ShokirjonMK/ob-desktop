#!/usr/bin/env bash
# GPG signatures for the release packages in dist/ (owner request "paket imzosi"). Runs in a throw-away container
# (ubuntu:24.04 + gnupg, rpm, apt-utils, createrepo-c installed INSIDE the container); nothing is installed on the host.
#
# What apt / dnf actually verify (and therefore what is produced):
#   * .deb: apt does NOT check signatures inside a .deb (dpkg-sig / debsigs are ignored by default and dpkg-sig is gone
#     from Debian 12). apt verifies the REPOSITORY: InRelease (clearsigned) / Release + Release.gpg -> SHA-256 of
#     Packages -> SHA-256 of every .deb. So: a signed apt repository under dist/signed/apt (users add it with signed-by=).
#   * .rpm: rpm/dnf verify the signature EMBEDDED in the package header (gpgcheck=1, `rpm -K`). So: `rpmsign --addsign`
#     (RSA, %_gpg_name) + a dnf repository (createrepo_c) whose repomd.xml gets a detached signature (repo_gpgcheck=1).
#   * direct downloads: SHA256SUMS + SHA256SUMS.asc (clearsigned), verified with gpgv against the published key.
#
# Usage:
#   OB_SIGN_KEY_FILE=/secure/ob-release-signing.sec.asc OB_SIGN_KEY_ID=<fingerprint> [OB_SIGN_PASS_FILE=/secure/pass] \
#     bash scripts/sign-release.sh
#       the key file / passphrase file are mounted READ-ONLY into the container, imported into a tmpfs GNUPGHOME that
#       disappears with the container; nothing secret is written to dist/ or the source tree.
#   bash scripts/sign-release.sh --self-test
#       throw-away key generated inside the container, signs a COPY of dist/, then verifies like the clients do:
#       rpm -K, apt-get update against the signed repo (and a modified InRelease must be refused), gpgv SHA256SUMS.
# Output: dist/signed/{*.deb,*.rpm,apt/,rpm/,SHA256SUMS,SHA256SUMS.asc,ob-companion-release.asc}
source "$(dirname "$0")/_lib.sh"
SELF_TEST=0
[ "${1:-}" = "--self-test" ] && SELF_TEST=1
ls "$ROOT"/dist/*.deb "$ROOT"/dist/*.rpm >/dev/null 2>&1 || { echo "no packages in dist/: run scripts/package.sh first"; exit 1; }
mounts=(-v "$HROOT/dist":/dist)
if [ $SELF_TEST = 0 ]; then
  : "${OB_SIGN_KEY_FILE:?set OB_SIGN_KEY_FILE (armored secret key, kept outside the repo) or use --self-test}"
  : "${OB_SIGN_KEY_ID:?set OB_SIGN_KEY_ID (fingerprint of the signing key)}"
  kf="$(cd "$(dirname "$OB_SIGN_KEY_FILE")" && (pwd -W 2>/dev/null || pwd))/$(basename "$OB_SIGN_KEY_FILE")"
  mounts+=(-v "$kf":/run/sign/key.asc:ro)
  if [ -n "${OB_SIGN_PASS_FILE:-}" ]; then
    pf="$(cd "$(dirname "$OB_SIGN_PASS_FILE")" && (pwd -W 2>/dev/null || pwd))/$(basename "$OB_SIGN_PASS_FILE")"
    mounts+=(-v "$pf":/run/sign/pass:ro)
  fi
fi
docker rm -f oblin-sign >/dev/null 2>&1 || true
docker run --rm --name oblin-sign --cpus 2 --memory 1g --tmpfs /gnupg:mode=0700 "${mounts[@]}" \
  -e SELF_TEST=$SELF_TEST -e KEY_ID="${OB_SIGN_KEY_ID:-}" ubuntu:24.04 bash -c '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive GNUPGHOME=/gnupg
for i in 1 2 3 4; do timeout 180 apt-get update -qq -o Acquire::Retries=3 -o Acquire::http::Timeout=30 >/dev/null 2>&1 && break; sleep 10; done   # mirrors sync now and then
apt-get install -y -qq --no-install-recommends gnupg rpm apt-utils createrepo-c gzip cpio >/dev/null
if [ "$SELF_TEST" = 1 ]; then
  gpg --batch --quiet --passphrase "" --quick-gen-key "Open Budget TEST signing (self-test only) <noreply@example.invalid>" rsa3072 sign 1d
  KEY_ID=$(gpg --list-secret-keys --with-colons | awk -F: "/^fpr/{print \$10; exit}")
  OUT=/tmp/signed; PASSARGS=""
else
  gpg --batch --quiet --import /run/sign/key.asc
  OUT=/dist/signed
  PASSARGS=""; [ -f /run/sign/pass ] && PASSARGS="--pinentry-mode loopback --passphrase-file /run/sign/pass"
fi
G="gpg --batch --yes --local-user $KEY_ID $PASSARGS"
rm -rf $OUT; mkdir -p $OUT/apt/pool/main $OUT/apt/dists/stable/main/binary-amd64 $OUT/rpm
cp /dist/*.deb /dist/*.rpm $OUT/
# ---- rpm: embedded signature (what rpm -K / dnf gpgcheck=1 verify)
printf "%%_signature gpg\n%%__gpg /usr/bin/gpg\n%%_gpg_name %s\n" "$KEY_ID" > ~/.rpmmacros
if [ -n "$PASSARGS" ]; then printf "%%_gpg_sign_cmd_extra_args %s\n" "$PASSARGS" >> ~/.rpmmacros; fi
rpmsign --addsign $OUT/*.rpm >/dev/null
cp $OUT/*.rpm $OUT/rpm/
createrepo_c --quiet $OUT/rpm
$G --armor --detach-sign -o $OUT/rpm/repodata/repomd.xml.asc $OUT/rpm/repodata/repomd.xml
# ---- deb: signed apt repository (what apt verifies)
cp $OUT/*.deb $OUT/apt/pool/main/
( cd $OUT/apt && apt-ftparchive packages pool > dists/stable/main/binary-amd64/Packages && gzip -9kf dists/stable/main/binary-amd64/Packages )
apt-ftparchive -o APT::FTPArchive::Release::Origin="Open Budget" -o APT::FTPArchive::Release::Label=ob-companion \
  -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
  -o APT::FTPArchive::Release::Architectures=amd64 -o APT::FTPArchive::Release::Components=main \
  release $OUT/apt/dists/stable > /tmp/Release
mv /tmp/Release $OUT/apt/dists/stable/Release
$G --clearsign -o $OUT/apt/dists/stable/InRelease $OUT/apt/dists/stable/Release
$G --armor --detach-sign -o $OUT/apt/dists/stable/Release.gpg $OUT/apt/dists/stable/Release
# ---- checksums for direct downloads + the public key (the ONLY key material that leaves the container)
( cd $OUT && sha256sum *.deb *.rpm > SHA256SUMS && $G --clearsign -o SHA256SUMS.asc SHA256SUMS )
gpg --armor --export "$KEY_ID" > $OUT/ob-companion-release.asc
echo "== signing key fingerprint: $KEY_ID"
echo "== signed files"; ( cd $OUT && find . -type f | sort )
# ---- verification exactly as the clients do it
gpg --dearmor < $OUT/ob-companion-release.asc > /tmp/ob-release.gpg
rpm --import $OUT/ob-companion-release.asc
rpm -K --define "_pkgverify_level all" $OUT/*.rpm | sed "s|$OUT/||"
gpgv --keyring /tmp/ob-release.gpg $OUT/SHA256SUMS.asc 2>&1 | grep -q "Good signature" && echo "SHA256SUMS.asc: Good signature (gpgv)"
gpgv --keyring /tmp/ob-release.gpg $OUT/rpm/repodata/repomd.xml.asc $OUT/rpm/repodata/repomd.xml 2>&1 | grep -q "Good signature" && echo "repomd.xml.asc: Good signature (gpgv)"
echo "== /usr/bin/ob-companion inside the packages (= the allowlisted release binary)"
for d in $OUT/*.deb; do echo "deb sha256=$(dpkg-deb --fsys-tarfile $d | tar -xO --wildcards "*usr/bin/ob-companion" | sha256sum | cut -c1-64)"; done
for r in $OUT/*.rpm; do echo "rpm sha256=$(rpm2cpio $r | cpio -i --quiet --to-stdout "*usr/bin/ob-companion" | sha256sum | cut -c1-64)"; done
if [ "$SELF_TEST" = 1 ]; then
  APTO="-o Dir::Etc::sourcelist=/tmp/ob.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
  aptcheck() { apt-get update $APTO 2>&1; }
  cp /tmp/ob-release.gpg /usr/share/keyrings/ob-companion-release.gpg
  echo "deb [signed-by=/usr/share/keyrings/ob-companion-release.gpg] file:$OUT/apt stable main" > /tmp/ob.list
  if aptcheck | grep -Eq "^(E:|W:)"; then echo "APT signed repo: FAIL"; aptcheck | tail -5; exit 1; fi
  apt-cache $APTO policy ob-companion | grep -q "file:$OUT/apt stable/main" && echo "APT signed repo: OK (InRelease verified, ob-companion candidate)"
  # negative: a modified InRelease (signature no longer matches) must be refused
  sed -i "s/^Origin: .*/Origin: Evil/" $OUT/apt/dists/stable/InRelease
  rm -rf /var/lib/apt/lists/*
  R=$(aptcheck || true)
  echo "$R" | grep -Eq "BADSIG|signatures were invalid|is not signed|^E:" && echo "APT modified InRelease: refused (OK)" || { echo "APT modified InRelease: NOT refused"; echo "$R" | tail -5; exit 1; }
  echo "SELF-TEST OK (throw-away key, nothing kept)"
fi
'
