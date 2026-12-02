# Build image for the Open Budget desktop companion, LINUX build (local only, never pushed).
# Base: official rust image on Debian 11 "bullseye" on purpose: glibc 2.31 + tpm2-tss 3.0.3 headers are the OLDEST of all
# supported targets (RHEL 9 = glibc 2.34, Ubuntu 22.04 = 2.35, Debian 12 = 2.36), so one binary runs on all of them and only
# uses ESYS symbols that exist in every distro's libtss2-esys.so.0.
# The live bullseye-security index points at pool files that no longer exist (LTS ended), so the image's own pinned
# snapshot.debian.org lines are used (official Debian archive; build environment only, nothing from it is shipped).
FROM rust:1-bullseye
RUN sed -i -e 's|^deb http://deb.debian.org.*||' -e 's|^# deb http://snapshot|deb http://snapshot|' /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends pkg-config libtss2-dev libtss2-tcti-swtpm0 libtss2-tcti-device0 \
      libtss2-tcti-mssim0 ca-certificates file binutils \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add clippy rustfmt \
 && cargo install --locked cargo-deb@2.7.0 cargo-generate-rpm@0.16.0 \
 && rm -rf /usr/local/cargo/registry
