#!/usr/bin/env bash
# Live check against the LAN dev server (base in packaging/config-lan.json, http://172.28.83.82:8090) with the installed
# LAN .deb on ubuntu:24.04 and a swtpm sidecar. The server's trust roots are NOT changed: a swtpm EK must be refused
# (tpm_untrusted / ek_*); with the panel version policy the app may already stop at the signed release manifest.
source "$(dirname "$0")/_lib.sh"
docker network create oblin-net >/dev/null 2>&1 || true
docker image inspect oblin-swtpm:1 >/dev/null 2>&1 || docker build -f "$HROOT/Dockerfile.swtpm" -t oblin-swtpm:1 "$HROOT"
docker rm -f oblin-swtpm >/dev/null 2>&1 || true
docker run -d --rm --name oblin-swtpm --network oblin-net --cpus 1 --memory 512m oblin-swtpm:1 >/dev/null
sleep 8
mkdir -p "$ROOT/target/e2e-bin"
cat > "$ROOT/target/e2e-bin/live.sh" <<'IN'
#!/bin/bash
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq curl procps >/dev/null 2>&1
apt-get install -y -qq --no-install-recommends /dist/ob-companion_*_amd64-lan.deb >/dev/null 2>&1 && echo "INSTALL ok (LAN deb)"
apt-get install -y -qq libtss2-tcti-swtpm0t64 >/dev/null 2>&1
B=$(sed -n 's/.*"base_url": "\(.*\)".*/\1/p' /etc/ob-companion/config.json)
echo "BASE $B (from the installed /etc/ob-companion/config.json)"
echo "TIME $(curl -s -m 8 $B/api/desktop/v1/time)"
useradd -m tester
cat > /tmp/run.sh <<'R'
export HOME=/home/tester XDG_RUNTIME_DIR=/tmp/rt OB_TCTI=swtpm:host=oblin-swtpm,port=2321 LANG=uz_UZ.UTF-8
mkdir -p $XDG_RUNTIME_DIR; chmod 700 $XDG_RUNTIME_DIR
setsid nohup ob-companion run >/dev/null 2>&1 < /dev/null &
for i in $(seq 1 90); do s=$(ob-companion status --json 2>/dev/null); echo "$s" | grep -Eq '"state":"(rejected|outdated|online|unconfigured)"' && break; sleep 1; done
echo "STATUS $s"
R
su tester -c "bash /tmp/run.sh"
IN
chmod +x "$ROOT/target/e2e-bin/live.sh"
docker run --rm --name oblin-live --cpus 2 --memory 3g --network oblin-net -v "$HROOT/dist":/dist:ro -v "$HROOT/target/e2e-bin":/e2e:ro ubuntu:24.04 bash /e2e/live.sh 2>&1 | tee "$ROOT/target/live-dev.log"
docker rm -f oblin-swtpm >/dev/null 2>&1 || true
