#!/usr/bin/env bash
# Install the LAN dist/ packages (*-lan.deb / *-lan.rpm: the ones for the dev server) on clean distro containers and run them: --version, diag without TPM ("TPM topilmadi"),
# registration + WebSocket presence against the TEST mock server with a swtpm sidecar, then uninstall (clean removal check).
# Distros: ubuntu:22.04 ubuntu:24.04 debian:12 kalilinux/kali-rolling rockylinux:9 (RHEL 9 stand-in) fedora:41
source "$(dirname "$0")/_lib.sh"
DISTROS="${DISTROS:-ubuntu:22.04 ubuntu:24.04 debian:12 kalilinux/kali-rolling rockylinux:9 fedora:41}"
mkdir -p "$ROOT/target/e2e-bin"
dk mockbuild 'mkdir -p /desk/linux/target/e2e-bin && cargo build --release -p ob-mock-gw -q && cp $CARGO_TARGET_DIR/release/ob-mock-gw /desk/linux/target/e2e-bin/'
docker network create oblin-net >/dev/null 2>&1 || true
docker image inspect oblin-swtpm:1 >/dev/null 2>&1 || docker build -f "$HROOT/Dockerfile.swtpm" -t oblin-swtpm:1 "$HROOT"
docker rm -f oblin-swtpm >/dev/null 2>&1 || true
docker run -d --rm --name oblin-swtpm --network oblin-net --cpus 1 --memory 512m oblin-swtpm:1 >/dev/null
sleep 8
docker cp oblin-swtpm:/var/lib/swtpm-ob/issuercert.pem "$HROOT/target/e2e-bin/swtpm-issuercert.pem"
cat > "$ROOT/target/e2e-bin/inner.sh" <<'IN'
#!/bin/bash
set -u
D=/dist; B=/e2e
# P-13: a Chrome install directory exists before the package is installed (the policy helper writes for installed browsers only)
mkdir -p /opt/google/chrome
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y -qq curl procps >/dev/null 2>&1
  apt-get install -y -qq --no-install-recommends $D/ob-companion_*_amd64-lan.deb > /tmp/install.log 2>&1 && echo "INSTALL ok" || { echo "INSTALL FAIL"; tail -20 /tmp/install.log; }
  apt-get install -y -qq libtss2-tcti-swtpm0t64 >/dev/null 2>&1 || apt-get install -y -qq libtss2-tcti-swtpm0 >/dev/null 2>&1
  PM=apt
else
  dnf -y -q install curl procps-ng util-linux shadow-utils >/dev/null 2>&1
  dnf -y -q --setopt=install_weak_deps=False install $D/ob-companion-*-lan.rpm > /tmp/install.log 2>&1 && echo "INSTALL ok" || { echo "INSTALL FAIL"; tail -20 /tmp/install.log; }
  PM=dnf
fi
grep -E "PRETTY_NAME" /etc/os-release
ob-companion --version
grep -q '"base_url": "http://172.28.83.82:8090"' /etc/ob-companion/config.json && echo "LANCFG ok (LAN base + dev keys in /etc/ob-companion/config.json)" || echo "LANCFG FAIL"
grep -q "^MimeType=x-scheme-handler/obvote;" /usr/share/applications/uz.openbudget.Companion.desktop && grep -q "^Exec=/usr/bin/ob-companion --url %u" /usr/share/applications/uz.openbudget.Companion.desktop && echo "URLHANDLER ok (obvote:// .desktop handler)" || echo "URLHANDLER FAIL"
ldd /usr/bin/ob-companion | grep -q "not found" && echo "LDD missing libs" || echo "LDD ok"
# 1.0.6 integrity_fail: the package ships /usr/lib/ob-companion/binary.sha256 = SHA-256 of the installed /usr/bin/ob-companion
[ "$(stat -c '%U %a' /usr/lib/ob-companion/binary.sha256 2>/dev/null)" = "root 644" ] && [ "$(cut -c1-64 /usr/lib/ob-companion/binary.sha256)" = "$(sha256sum /usr/bin/ob-companion | cut -c1-64)" ] && echo "MANIFEST ok (root-owned integrity manifest = installed binary)" || echo "MANIFEST FAIL"
for f in /usr/lib/systemd/user/ob-companion.service /usr/lib/udev/rules.d/70-ob-companion-tpm.rules /etc/xdg/autostart/ob-companion.desktop /usr/share/applications/uz.openbudget.Companion.desktop /etc/ob-companion/config.json; do [ -f $f ] || echo "MISSING $f"; done
# P-13: browser policy written by the root helper at install time (bootstrap origin of the LAN config, no browser prompts)
PF=/etc/opt/chrome/policies/managed/ob-companion.json
if [ -f $PF ] && grep -q LoopbackNetworkAllowedForUrls $PF && grep -q LocalNetworkAccessAllowedForUrls $PF && grep -q '"protocol": "obvote"' $PF && grep -q 'http://172.28.83.82:8090' $PF; then echo "POLICY ok (Chrome managed policy written: loopback / LNA / obvote auto-launch for the bootstrap origin)"; else echo "POLICY FAIL"; cat $PF 2>&1 | head -5; fi
[ -f /usr/lib/systemd/system/ob-companion-policy.path ] && [ -f /usr/lib/systemd/system/ob-companion-policy.service ] && [ -f /usr/lib/tmpfiles.d/ob-companion.conf ] && echo "HELPERUNITS ok (policy path/service units + tmpfiles.d)" || echo "HELPERUNITS FAIL"
[ "$(stat -c %a /run/ob-companion/config-in 2>/dev/null)" = 1733 ] && echo "DROPBOX ok (/run/ob-companion/config-in 1733)" || echo "DROPBOX FAIL ($(stat -c %a /run/ob-companion/config-in 2>&1))"
useradd -m tester 2>/dev/null
cat > /tmp/notpm.sh <<'NT'
export HOME=/tmp/nt-home XDG_RUNTIME_DIR=/tmp/nt-rt OB_TCTI=device:/dev/nonexistent-tpmrm0 LANG=uz_UZ.UTF-8
mkdir -p $HOME $XDG_RUNTIME_DIR; chmod 700 $XDG_RUNTIME_DIR
setsid nohup ob-companion run >/dev/null 2>&1 < /dev/null &
for i in $(seq 1 20); do ob-companion status 2>/dev/null | grep -q "state=no_tpm" && break; sleep 1; done
ob-companion status
ob-companion diag 2>&1 | head -2 | grep -q "^usage" && echo "NODIAG ok (no diag command in release)" || echo "NODIAG FAIL"
pkill -u $(id -u) -x ob-companion
[ -z "$(find $HOME -name '*.log')" ] && [ ! -e $HOME/.local/state/ob-companion/state.bin ] && echo "NOFILES ok (no log, nothing stored without TPM)" || echo "NOFILES FAIL"
NT
chmod 755 /tmp/notpm.sh
su tester -c "bash /tmp/notpm.sh" | grep -q "state=no_tpm" && echo "NOTPM ok (state no_tpm: TPM topilmadi, ovoz berib bo'lmaydi)" || echo "NOTPM FAIL"
su tester -c "bash /tmp/notpm.sh" | grep -E "NODIAG|NOFILES"
# registration + presence through the installed binary against the TEST mock + swtpm
KEYS=$($B/ob-mock-gw --print-keys); SK=$(echo "$KEYS" | sed 's/.*"server_key":"\([^"]*\)".*/\1/'); RK=$(echo "$KEYS" | sed 's/.*"release_key":"\([^"]*\)".*/\1/')
$B/ob-mock-gw --listen 127.0.0.1:9000 --trust-ca $B/swtpm-issuercert.pem --allow-mfr IBM --allow-vm --hb 2 >/tmp/mock.log 2>&1 &
printf '{"base_url":"http://127.0.0.1:9000","allow_http":true,"server_keys":[{"kid":"dk-srv-test-1","public_raw":"%s"}],"release_keys":[{"kid":"dk-rel-test-1","public_raw":"%s"}]}' "$SK" "$RK" > /tmp/cfg.json
chmod 644 /tmp/cfg.json
cat > /tmp/run.sh <<'R'
export HOME=/home/tester XDG_RUNTIME_DIR=/tmp/rt-tester OB_CONFIG=/tmp/cfg.json OB_TCTI=swtpm:host=oblin-swtpm,port=2321 LANG=uz_UZ.UTF-8
mkdir -p $XDG_RUNTIME_DIR; chmod 700 $XDG_RUNTIME_DIR
setsid nohup ob-companion run >/tmp/app.log 2>&1 < /dev/null &
for i in $(seq 1 60); do s=$(ob-companion status --json 2>/dev/null); echo "$s" | grep -q '"state":"online"' && break; sleep 1; done
echo "STATUS $s"
ob-companion status --json | grep -q '"reg_number":"OB-' && echo "REGISTER ok" || { echo "REGISTER FAIL"; tail -5 /tmp/app.log; }
R
chmod 755 /tmp/run.sh; su tester -c "bash /tmp/run.sh"
sleep 8
curl -s 127.0.0.1:9000/mock/state | grep -q hb_chain_ok && echo "PRESENCE ok (signed hb chain)" || { echo "PRESENCE FAIL"; curl -s 127.0.0.1:9000/mock/state | cut -c1-600; tail -5 /tmp/app.log; pgrep -a ob-companion; }
curl -s 127.0.0.1:9000/mock/state | grep -q '"kind":"hb_tamper"' && ! curl -s 127.0.0.1:9000/mock/state | grep -q 'integrity_fail' && echo "INTEGRITY ok (installed binary = package manifest: hb.tamper has no integrity_fail)" || echo "INTEGRITY FAIL (integrity_fail in hb.tamper of the installed package)"
# P-15: installing the same package again while an instance runs (an upgrade) must not fail and must keep the setgid / policy state
if [ $PM = apt ]; then apt-get install -y -qq --reinstall --no-install-recommends $D/ob-companion_*_amd64-lan.deb > /tmp/reinstall.log 2>&1; RC=$?; else dnf -y -q --setopt=install_weak_deps=False reinstall $D/ob-companion-*-lan.rpm > /tmp/reinstall.log 2>&1; RC=$?; fi
[ $RC = 0 ] && [ -f $PF ] && [ -u /usr/bin/ob-companion -o -g /usr/bin/ob-companion ] && echo "REINSTALL ok (upgrade over a running instance: exit 0, policy kept, setgid kept)" || { echo "REINSTALL FAIL rc=$RC"; tail -5 /tmp/reinstall.log; }
# hardening + encrypted state of the installed binary (the app runs as `tester`)
P=$(pgrep -n -x ob-companion)
[ -n "$P" ] && grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$P/status && grep -q '^Seccomp:[[:space:]]*2' /proc/$P/status && grep -q 'Max core file size *0 *0' /proc/$P/limits && echo "HARDEN ok (no_new_privs, seccomp, core 0)" || echo "HARDEN FAIL"
SF=/home/tester/.local/state/ob-companion/state.bin
[ -s $SF ] && ! grep -q 'device_id' $SF && [ "$(stat -c %a $SF)" = 600 ] && [ -z "$(find /home/tester -name '*.log')" ] && echo "ENCRYPTED ok (state.bin encrypted 0600, no log file)" || echo "ENCRYPTED FAIL"
command -v systemd-analyze >/dev/null && { systemd-analyze verify /usr/lib/systemd/user/ob-companion.service 2>&1 | grep -v "^$" | head -3; echo "UNIT checked"; } || true
# uninstall: instances stopped, files gone
# 1.0.11 (review L1): the LAN package is named ob-companion-lan
if [ $PM = apt ]; then apt-get purge -y -qq ob-companion-lan >/dev/null 2>&1; else dnf -y -q remove ob-companion-lan >/dev/null 2>&1; fi
sleep 1
pgrep -x ob-companion >/dev/null && echo "UNINSTALL FAIL (still running)" || echo "UNINSTALL ok (no running instance)"
[ -e /usr/bin/ob-companion ] || [ -e /usr/lib/udev/rules.d/70-ob-companion-tpm.rules ] || [ -e /etc/ob-companion/config.json ] || [ -e /usr/lib/systemd/system/ob-companion-policy.path ] && echo "UNINSTALL FAIL (files left)" || echo "CLEAN ok (no files left)"
[ -e $PF ] && echo "POLICYREMOVE FAIL (policy file left)" || echo "POLICYREMOVE ok (our browser policy file removed on uninstall)"
IN
chmod +x "$ROOT/target/e2e-bin/inner.sh"
mkdir -p "$ROOT/target/distro-logs"
for d in $DISTROS; do   # one after another (memory budget), one log per distro
  n="oblin-distro-$(echo "$d" | tr '/:.' '---')"
  echo "================ $d"
  docker rm -f "$n" >/dev/null 2>&1 || true
  docker run --rm --name "$n" --cpus 2 --memory 3g --network oblin-net -v "$HROOT/dist":/dist:ro -v "$HROOT/target/e2e-bin":/e2e:ro "$d" bash /e2e/inner.sh > "$ROOT/target/distro-logs/$n.log" 2>&1
  grep -E "INSTALL|LANCFG|URLHANDLER|PRETTY|ob-companion |LDD|MISSING|NOTPM|NODIAG|NOFILES|HARDEN|ENCRYPTED|UNIT|STATUS|REGISTER|PRESENCE|UNINSTALL|CLEAN|POLICY|HELPERUNITS|DROPBOX|REINSTALL|MANIFEST|INTEGRITY" "$ROOT/target/distro-logs/$n.log" | cut -c1-220
done
docker rm -f oblin-swtpm >/dev/null 2>&1 || true
