#!/usr/bin/env bash
# E2E inside one container: real app binary + mock server + swtpm sidecar (OB_TCTI). Usage: e2e-inner.sh <bin-dir>
# Scenarios: (A) strict server rejects swtpm (tpm_untrusted)  (B) no TPM -> no_tpm, nothing sent
#            (C) TEST-trust server: register (no consent window) -> WS presence with the RANDOM local port in the signed
#                hello + signed hb chain -> site link (challenge signed with the DSK over the local port, Origin/Host
#                checks) -> vote offer -> signed intent + quote sent WITHOUT any window -> next=site_confirm -> revoke
#            (D) version policy from the signed manifest (blocked version -> outdated)
#            (T) tamper probes without a server (diag --json): real bin_sha256, not dumpable, LD_PRELOAD + foreign module,
#                ptrace (TracerPid), SSH session, automation tool process
#            (E) server tamper policy (+1.0.6 browser_debug / integrity_fail in hb and intent): hb.tamper / intent.tamper verified, hb_ack.vote_block shown, intent -> tamper_blocked
#            (F) P-17: a 4xx registration refusal -> the next attempt waits for the floor (5 min in production, 6 s here)
#            (G) P-19 / P-07 / P-09: WS upgrade 502 -> ws_unavailable -> DK-SRV-2; `latest` -> DK-OK-1 + version in status
#            (L) Windows 1.0.16: WS upgrade 4xx with X-DK-Error + Retry-After (empty body) = server answer, waits >= Retry-After
#            (H) P-01: only a browser may use the local port (a foreign process with the right Origin gets 403; a browser-named
#                copy in /tmp or /usr/local/bin too); the mock "site" runs as a browser-named binary in (C)
#            (I) P-01 with the PACKAGED setgid-tss layout, run as an ordinary user: the lookup still works (setfsgid thread)
#            (J) P-14: the installed binary replaced under the running app -> it exits with status 1 (user unit restarts it)
#            (K) P-02: HTTP CONNECT proxy for REST + WS, never a credential; 407 -> proxy_auth -> DK-NET-3
#            (S) protected local state: encrypted state.bin, no log file, no diag in the release build, process
#                hardening (NoNewPrivs, seccomp, core limit 0); edited state -> discarded -> re-sync from the server
#            (R) PROTOCOL 2.4 band 6: bootstrap unreachable -> alt base; (R2/R3) S9: 502 without Retry-After rotates, with it not
#            (W) 1.0.11 register/finish.tcg_log: a log that replays into the swtpm quote = ok (C, override file; G, the root
#                helper's copy in /run/ob-companion), one that does not = mismatch (E), none = missing (F); tcg-log-sync as root
# <bin-dir> = release feature set + `lan` (http base to the local mock; no log file, no diag); <dbg-dir> = + debug-log.
set -u
BIN="${1:-/cargo-cache/target/debug}"
DBG="${2:-$BIN}"
T=/tmp/e2e; rm -rf $T; mkdir -p $T
PASS=0; FAIL=0
ok()   { echo "PASS $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL $*"; FAIL=$((FAIL+1)); }
KEYS=$($BIN/ob-mock-gw --print-keys)
SK=$(echo "$KEYS" | sed 's/.*"server_key":"\([^"]*\)".*/\1/'); RK=$(echo "$KEYS" | sed 's/.*"release_key":"\([^"]*\)".*/\1/')
mkcfg() {
  printf '{"base_url":"http://127.0.0.1:%s","allow_http":true,"server_keys":[{"kid":"dk-srv-test-1","public_raw":"%s"}],"release_keys":[{"kid":"dk-rel-test-1","public_raw":"%s"}],"lang":"uz"}\n' "$2" "$SK" "$RK" > $T/$1.json
}
app() ( # name port tcti cmd... : runs with its own HOME / runtime dir, no D-Bus (no tray)
  n=$1; mkdir -p $T/$n/home $T/$n/run; chmod 700 $T/$n/run
  exec env -i PATH=/usr/bin:/bin HOME=$T/$n/home XDG_RUNTIME_DIR=$T/$n/run OB_CONFIG=$T/$n.json OB_TCTI="$3" LANG=uz_UZ.UTF-8 "${@:4}"
)
status() { app $1 0 "$2" $BIN/ob-companion status --json 2>/dev/null; }
kp() { for p in "$@"; do pkill -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; done; sleep 0.5; }   # job subshell + its app
mkcfgx() { # name port extra-json-fragment (e.g. ,"proxy":"127.0.0.1:3128") [base host]
  printf '{"base_url":"http://%s:%s","allow_http":true,"server_keys":[{"kid":"dk-srv-test-1","public_raw":"%s"}],"release_keys":[{"kid":"dk-rel-test-1","public_raw":"%s"}],"lang":"uz"%s}\n' "${4:-127.0.0.1}" "$2" "$SK" "$RK" "$3" > $T/$1.json
}
# P-01: the policy admits a BROWSER binary at a root-controlled place. A copy of curl as /usr/bin/chromium is "the browser" of this
# test; a copy of the mock gateway as /usr/bin/google-chrome-stable is the simulated site (it connects to the local port).
BRC=/usr/bin/chromium
cp "$(command -v curl)" $BRC
MOCKB=/usr/bin/google-chrome-stable
cp $BIN/ob-mock-gw $MOCKB
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
BINSHA=$(sha256sum $BIN/ob-companion | cut -c1-64)
DBGSHA=$(sha256sum $DBG/ob-companion | cut -c1-64)
# a harmless foreign shared object (outside /usr/lib, /lib, ...) for the LD_PRELOAD / mods probes
echo 'void ob_e2e_noop(void) {}' | cc -shared -fPIC -x c - -o $T/libobtest.so 2>/dev/null || cp "$(ls /lib/x86_64-linux-gnu/libdl.so.2 /usr/lib/x86_64-linux-gnu/libdl.so.2 2>/dev/null | head -1)" $T/libobtest.so
# minimal ptrace tracer (PTRACE_TRACEME before exec, then PTRACE_CONT with signal forwarding): TracerPid != 0 in the app
cat > $T/tracer.py <<'PY'
import ctypes, os, signal, sys
libc = ctypes.CDLL(None, use_errno=True)
pid = os.fork()
if pid == 0:
    libc.ptrace(0, 0, None, None)  # PTRACE_TRACEME
    os.execv(sys.argv[1], sys.argv[1:])
while True:
    _, st = os.waitpid(pid, 0)
    if os.WIFEXITED(st):
        sys.exit(os.WEXITSTATUS(st))
    if os.WIFSIGNALED(st):
        sys.exit(1)
    sig = os.WSTOPSIG(st)
    libc.ptrace(7, pid, None, 0 if sig == signal.SIGTRAP else sig)  # PTRACE_CONT
PY
wait_state() { # name tcti state seconds
  local s=""
  for i in $(seq 1 $4); do s=$(status $1 "$2" | sed 's/.*"state":"\([^"]*\)".*/\1/'); [ "$s" = "$3" ] && return 0; sleep 1; done
  echo "  (last: $(status $1 "$2"))"; return 1
}

# ---------------- (A) strict server (production rules): swtpm must be rejected
$BIN/ob-mock-gw --listen 127.0.0.1:9101 --allow-vm > $T/mockA.log 2>&1 & MA=$!
mkcfg A 9101; sleep 0.5
app A 9101 "$OB_TCTI" $BIN/ob-companion run > $T/appA.log 2>&1 & PA=$!
if wait_state A "$OB_TCTI" rejected 40; then ok "A strict server rejects swtpm"; else bad "A strict server rejects swtpm"; fi
status A "$OB_TCTI" | grep -q tpm_untrusted && ok "A reason = tpm_untrusted" || bad "A reason = tpm_untrusted"
kp $PA $MA; wait $PA $MA 2>/dev/null

# ---------------- (B) no TPM: state no_tpm, the server sees nothing
$BIN/ob-mock-gw --listen 127.0.0.1:9102 > $T/mockB.log 2>&1 & MB=$!
mkcfg B 9102; sleep 0.5
NT=device:/dev/nonexistent-tpmrm0
app B 9102 $NT $BIN/ob-companion run > $T/appB.log 2>&1 & PB=$!
if wait_state B $NT no_tpm 20; then ok "B no TPM -> no_tpm"; else bad "B no TPM -> no_tpm"; fi
curl -s http://127.0.0.1:9102/mock/state | grep -q '"events":\[\]' && ok "B server received nothing" || bad "B server contacted"
app B 0 $NT $DBG/ob-companion diag | grep -q "TPM 2.0 topilmadi" && ok "B diag text (uz, debug-log build)" || bad "B diag text"
status B $NT | grep -q '"dk":"DK-TPM-0"' && ok "B no TPM -> dk DK-TPM-0 in status" || bad "B dk"
[ ! -e $T/B/home/.local/state/ob-companion/state.bin ] && ok "B no TPM -> nothing stored on disk" || bad "B state on disk without TPM"
kp $PB $MB; wait $PB $MB 2>/dev/null

# ---------------- (T) tamper probes (no server; the same report every hb / intent carries)
mkcfg T 1
NT=device:/dev/nonexistent-tpmrm0
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q "\"bin_sha256\":\"$DBGSHA\"" && ok "T bin_sha256 = SHA-256 of the running binary" || { bad "T bin_sha256"; echo "  $DJ" | cut -c1-400; }
echo "$DJ" | grep -q '"code_sig":"unsupported"' && ok "T code_sig = unsupported (Linux)" || bad "T code_sig"
echo "$DJ" | grep -q '"dumpable":false' && ok "T PR_SET_DUMPABLE=0 and /proc/self reads still work" || bad "T dumpable"
echo "$DJ" | grep -q '"bin_location"' && ok "T bin_location (not /usr/bin/ob-companion)" || bad "T bin_location"
FL=$(echo "$DJ" | grep -o '"flags":\[[^]]*\]')
[ "$FL" = '"flags":["bin_location"]' ] && ok "T clean run has no other flags" || bad "T clean run has no other flags ($FL)"
DJ=$(app T 0 $NT env LD_PRELOAD=$T/libobtest.so $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"preload"' && ok "T LD_PRELOAD -> preload" || { bad "T preload"; echo "  $DJ" | cut -c1-400; }
echo "$DJ" | grep -q '"mods":\["libobtest.so"\]' && ok "T foreign .so mapping -> mods [libobtest.so]" || { bad "T mods"; echo "  $DJ" | cut -c1-400; }
DJ=$(app T 0 $NT python3 $T/tracer.py $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"debugger"' && ok "T traced (TracerPid != 0) -> debugger" || { bad "T debugger"; echo "  $DJ" | cut -c1-400; }
DJ=$(app T 0 $NT env SSH_CONNECTION="10.0.0.1 50000 10.0.0.2 22" $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"remote_session"' && ok "T SSH_CONNECTION -> remote_session" || bad "T remote_session"
DJ=$(app T 0 $NT env DISPLAY=localhost:10.0 $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"remote_session"' && ok "T DISPLAY=localhost:10.0 -> remote_session" || bad "T display"
cp /bin/sleep $T/xdotool; $T/xdotool 30 & XD=$!; sleep 0.3
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"automation_tool"' && ok "T process xdotool -> automation_tool" || bad "T automation_tool"
kill $XD 2>/dev/null; wait $XD 2>/dev/null
# 1.0.6 browser_debug: a browser-named process (copy of python3 as `chrome`) with --remote-debugging-port. Only OBSERVED.
cp "$(readlink -f "$(command -v python3)")" $T/chrome; $T/chrome -c 'import time; time.sleep(300)' --remote-debugging-port=9222 & BD=$!; sleep 0.5
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"browser_debug"' && ok "T browser with --remote-debugging-port -> browser_debug" || { bad "T browser_debug"; echo "  $DJ" | cut -c1-400; }
kill $BD 2>/dev/null; wait $BD 2>/dev/null
$T/chrome -c 'import time; time.sleep(300)' --remote-debugging-addr=1 & BD=$!; sleep 0.5
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"browser_debug"' && bad "T look-alike switch must not flag" || ok "T browser without a debugging switch -> no browser_debug"
kill $BD 2>/dev/null; wait $BD 2>/dev/null
# 1.0.6 integrity_fail: root-owned package manifest /usr/lib/ob-companion/binary.sha256 vs the running binary
MAN=/usr/lib/ob-companion/binary.sha256; mkdir -p /usr/lib/ob-companion
echo "$DBGSHA  /usr/bin/ob-companion" > $MAN; chmod 644 $MAN
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"integrity_fail"' && bad "T manifest matches the binary: no flag" || ok "T manifest = binary hash -> no integrity_fail"
echo "$(printf 'cd%.0s' $(seq 1 32))  /usr/bin/ob-companion" > $MAN
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"integrity_fail"' && ok "T manifest differs -> integrity_fail (observed, the app keeps running)" || { bad "T integrity_fail"; echo "  $DJ" | cut -c1-400; }
chmod 666 $MAN
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"integrity_fail"' && ok "T world-writable manifest cannot be trusted -> integrity_fail" || bad "T writable manifest"
rm -f $MAN
DJ=$(app T 0 $NT $DBG/ob-companion diag --json)
echo "$DJ" | grep -q '"integrity_fail"' && bad "T no manifest (dev build) must not flag" || ok "T no manifest (developer build) -> no integrity_fail"

# ---------------- (C) full flow with a TEST server that trusts swtpm's CA (never in production)
# (W) synthetic TCG logs: `clean` replays into swtpm's PCR 0-7 (all zero), `pcr0` does not
$BIN/ob-mock-gw --tcg-fixture clean $T/tcg-clean.bin; $BIN/ob-mock-gw --tcg-fixture pcr0 $T/tcg-pcr0.bin
tcg_verdict() { curl -s http://127.0.0.1:$1/mock/state | python3 -c 'import sys,json;e=json.load(sys.stdin)["data"]["events"];v=[x["detail"]["status"] for x in e if x["kind"]=="tcg_log"];print(v[-1] if v else "none")'; }
$MOCKB --listen 127.0.0.1:9103 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 > $T/mockC.log 2>&1 & MC=$!
mkcfg C 9103; sleep 0.5
app C 9103 "$OB_TCTI" env OB_TCG_LOG=$T/tcg-clean.bin $BIN/ob-companion run > $T/appC.log 2>&1 & PC=$!
if wait_state C "$OB_TCTI" online 60; then ok "C registered without any window + WS presence (online)"; else bad "C register"; curl -s http://127.0.0.1:9103/mock/state; cat $T/C.json; fi
[ "$(tcg_verdict 9103)" = ok ] && ok "W register/finish.tcg_log (gzip + base64url) replays into the verified quote: ok" || bad "W tcg_log C: $(tcg_verdict 9103)"
status C "$OB_TCTI" | grep -q '"reg_number":"OB-' && ok "C reg number shown" || bad "C reg number"
status C "$OB_TCTI" | grep -q '"dk":"DK-OK-0"' && ok "C online -> dk DK-OK-0 (no code in the tray line)" || bad "C dk online"
status C "$OB_TCTI" | grep -q "\"version\":\"$($BIN/ob-companion --version | awk '{print $2}')\"" && ok "C status carries the version" || bad "C status version"
sleep 5
curl -s http://127.0.0.1:9103/mock/state | grep -q hb_chain_ok && ok "C signed heartbeat chain accepted" || bad "C hb chain"
ST=$(curl -s http://127.0.0.1:9103/mock/state)
echo "$ST" | grep -q "\"tamper\":{\"bin_sha256\":\"$BINSHA\",\"code_sig\":\"unsupported\",\"flags\":\[\"bin_location\"\],\"v\":1}},\"kind\":\"hb_tamper\"" && ok "C every hb carries tamper (signed) with the real bin_sha256" || { bad "C hb tamper"; echo "$ST" | cut -c1-600; }
echo "$ST" | grep -Eq '"kind":"(tamper_invalid|report_missing)"' && bad "C tamper shape accepted by the server" || ok "C tamper shape accepted by the server (sorted, unique)"
curl -s http://127.0.0.1:9103/mock/state | grep -q '"kind":"inventory"' && ok "C inventory report (signed request) accepted" || bad "C inventory"
LP=$(curl -s http://127.0.0.1:9103/mock/state | grep -o '"local_port":[0-9]*' | head -1 | cut -d: -f2)
[ -n "$LP" ] && [ "$LP" -ge 1024 ] && ok "C random local port $LP announced in the signed WS hello" || bad "C hello.local_port"
HX=$(printf %04X "${LP:-0}")
grep -q "0100007F:$HX 00000000:0000 0A" /proc/net/tcp && ! grep -q "00000000:$HX 00000000:0000 0A" /proc/net/tcp && ok "C local port bound on 127.0.0.1 only" || bad "C local bind"
LP=${LP:-1}
pre() { $BRC -s -o /dev/null -w '%{http_code}' -X OPTIONS "$@" http://127.0.0.1:$LP/ob-local/v1; }
[ "$(pre -H 'Origin: https://openbudget.uz')" = 204 ] && ok "C allowed Origin -> PNA preflight 204" || bad "C preflight"
[ "$(pre -H 'Origin: https://evil.example')" = 403 ] && ok "C foreign Origin -> 403" || bad "C foreign origin"
[ "$(pre -H 'Origin: https://openbudget.uz' -H "Host: evil.example:$LP")" = 403 ] && ok "C rebinding Host -> 403" || bad "C host"
[ "$(pre -H 'Origin: https://OPENBUDGET.UZ')" = 403 ] && ok "C upper-case Origin -> 403 (byte-exact)" || bad "C origin case"
# ---- (H) P-01: who is calling. Same Origin + Host, but the process is not a browser -> 403 before anything is read
[ "$(code -X OPTIONS -H 'Origin: https://openbudget.uz' http://127.0.0.1:$LP/ob-local/v1)" = 403 ] && ok "H foreign process (curl) with the allowed Origin -> 403" || bad "H foreign process admitted"
cat > $T/ws.py <<'PY'
import socket, sys, base64, os
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5)
k = base64.b64encode(os.urandom(16)).decode()
s.sendall(("GET /ob-local/v1 HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nOrigin: https://openbudget.uz\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ob-local.v1\r\n\r\n" % (sys.argv[1], k)).encode())
print(s.recv(200).decode(errors="replace").split("\r\n")[0])
PY
python3 $T/ws.py $LP | grep -q "403" && ok "H python WebSocket client with the allowed Origin -> 403 (no challenge can be signed)" || bad "H python ws admitted"
cp $BRC /tmp/chromium; mkdir -p /usr/local/bin; cp $BRC /usr/local/bin/chromium
[ "$(/tmp/chromium -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://openbudget.uz' http://127.0.0.1:$LP/ob-local/v1)" = 403 ] && ok "H browser-named copy in /tmp -> 403" || bad "H /tmp copy admitted"
[ "$(/usr/local/bin/chromium -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://openbudget.uz' http://127.0.0.1:$LP/ob-local/v1)" = 403 ] && ok "H browser-named copy in /usr/local/bin -> 403" || bad "H /usr/local/bin copy admitted"
rm -f /tmp/chromium /usr/local/bin/chromium
# a "browser" that speaks WebSocket (python3 copied to /usr/bin/firefox): hello -> status {state, dk, version} (LOCAL-PORT 5)
cp "$(readlink -f "$(command -v python3)")" /usr/bin/firefox
cat > $T/wsstatus.py <<'PY'
import socket, sys, base64, os, json, struct
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), 5)
k = base64.b64encode(os.urandom(16)).decode()
s.sendall(("GET /ob-local/v1 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: https://openbudget.uz\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ob-local.v1\r\n\r\n" % (port, k)).encode())
buf = b""
while b"\r\n\r\n" not in buf: buf += s.recv(4096)
head, _, rest = buf.partition(b"\r\n\r\n")
if b" 101 " not in head.split(b"\r\n")[0]: print("HTTP", head.split(b"\r\n")[0].decode()); sys.exit(1)
def send(obj):
    d = json.dumps(obj).encode(); m = os.urandom(4)
    s.sendall(bytes([0x81, 0x80 | len(d)]) + m + bytes(b ^ m[i % 4] for i, b in enumerate(d)))
def recv():
    global rest
    while len(rest) < 2: rest += s.recv(4096)
    n = rest[1] & 0x7f
    while len(rest) < 2 + n: rest += s.recv(4096)
    d, rest = rest[2:2 + n], rest[2 + n:]
    return json.loads(d)
send({"t": "hello", "proto": 1}); print(json.dumps(recv()))
send({"t": "status"}); print(json.dumps(recv()))
PY
WS=$(/usr/bin/firefox $T/wsstatus.py $LP 2>&1)
echo "$WS" | grep -q '"dk": "DK-OK-0", "state": "online", "t": "status", "version": "' && ok "C local port: hello -> status {state online, dk DK-OK-0, version} (LOCAL-PORT 5)" || { bad "C local status"; echo "  $WS" | cut -c1-300; }
echo "$WS" | grep -Eq 'device_id|reg_number|OB-|"port"' && bad "C status leaks an identifier" || ok "C status carries nothing identifying"
rm -f /usr/bin/firefox
[ "$(pre -H 'Origin: https://openbudget.uz')" = 204 ] && ok "H a browser at /usr/bin passes (PNA preflight 204)" || bad "H browser refused"
curl -s -X POST "http://127.0.0.1:9103/mock/link?origin=https%3A%2F%2Fevil.example" | grep -q '"linked":false' && ok "C site link from a foreign Origin refused" || bad "C link foreign origin"
L=$(curl -s -X POST http://127.0.0.1:9103/mock/link)
echo "$L" | grep -q '"linked":true' && ok "C site link: challenge signed with the DSK over the local port, verified by the server" || { bad "C site link"; echo "  $L"; }
# url_scheme fallback (PROTOCOL 4.4): obvote://link handed over by the OS -> signed link_claim over WSS -> ack; no output
U=$(curl -s -X POST http://127.0.0.1:9103/mock/link-url | sed 's/.*"url":"\([^"]*\)".*/\1/')
OUT=$(app C 0 "$OB_TCTI" $BIN/ob-companion --url "$U" 2>&1)
sleep 2
curl -s http://127.0.0.1:9103/mock/state | grep -q '"kind":"link_claim"' && curl -s http://127.0.0.1:9103/mock/state | grep -o '"detail":{[^}]*},"kind":"link_claim"' | tail -1 | grep -q '"result":"linked"' && ok "C obvote://link -> DSK-signed link_claim over WSS -> linked" || { bad "C link_claim"; curl -s http://127.0.0.1:9103/mock/state | grep -o '.\{0,200\}link_claim.\{0,100\}'; }
[ -z "$OUT" ] && ok "C URL handler prints / returns nothing (no window)" || bad "C handler output: $OUT"
app C 0 "$OB_TCTI" $BIN/ob-companion --url "$U" >/dev/null 2>&1; sleep 4
curl -s http://127.0.0.1:9103/mock/state | grep -o '"detail":{[^}]*},"kind":"link_claim"' | tail -1 | grep -q '"reason":"used"' && ok "C same link claimed again -> link_gone/used (one-time)" || bad "C link reuse"
N0=$(curl -s http://127.0.0.1:9103/mock/state | grep -o '"kind":"link_claim"' | wc -l)
app C 0 "$OB_TCTI" $BIN/ob-companion --url "obvote://pair?code=K7Q4M2XD" >/dev/null 2>&1
app C 0 "$OB_TCTI" $BIN/ob-companion --url "${U%%&b=*}&b=AAAAAAAAAAA" >/dev/null 2>&1; sleep 4
[ "$(curl -s http://127.0.0.1:9103/mock/state | grep -o '"kind":"link_claim"' | wc -l)" = "$N0" ] && ok "C obvote://pair and another server's link (b mismatch) ignored, nothing sent" || bad "C bad URLs sent"
curl -s -X POST http://127.0.0.1:9103/mock/offer > /dev/null
sleep 4
ST=$(curl -s http://127.0.0.1:9103/mock/state)
echo "$ST" | grep -q '"approve":true' && ok "C offer -> signed intent + AK quote sent without any window, accepted" || { bad "C intent"; tail -5 $T/appC.log; }
echo "$ST" | grep -q "\"tamper\":{\"bin_sha256\":\"$BINSHA\"[^}]*\"v\":1}},\"kind\":\"intent\"" && ok "C intent carries tamper inside the signed doc" || bad "C intent tamper"
# 1.0.8 WAF: the mock answers 405 to a POST body without application/json (like the proxy in front of demo.openbudget.uz)
echo "$ST" | grep -q '"kind":"waf_405"' && bad "C a request body went out without Content-Type: $(echo "$ST" | grep -o '"detail":{[^}]*},"kind":"waf_405"' | head -3)" || ok "C WAF: no body without Content-Type (no 405)"
for r in register/begin register/finish inventory vote/intent/; do
  echo "$ST" | grep -q "\"content_type\":\"application/json; charset=utf-8\",\"path\":\"/api/desktop/v1/$r" && ok "C WAF: POST /api/desktop/v1/$r carries Content-Type application/json" || bad "C WAF: $r Content-Type"
done
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type:' --data-binary '{}' http://127.0.0.1:9103/api/desktop/v1/register/begin)" = 405 ] && ok "C WAF emulation: a body without Content-Type -> 405" || bad "C WAF emulation no CT"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data 'a=%00%ff' http://127.0.0.1:9103/api/desktop/v1/register/begin)" = 405 ] && ok "C WAF emulation: form-urlencoded -> 405" || bad "C WAF emulation form"
curl -s -X POST http://127.0.0.1:9103/mock/revoke > /dev/null
wait_state C "$OB_TCTI" revoked 10 && ok "C signed revoke -> revoked, no reconnect" || bad "C revoke"
# ---- (S) protected local state + process hardening (production feature set)
SD=$T/C/home/.local/state/ob-companion
[ -z "$(find $T/C -name '*.log' 2>/dev/null)" ] && ok "S no log file written (release: in-memory ring only)" || bad "S log file exists: $(find $T/C -name '*.log')"
$BIN/ob-companion diag 2>&1 | grep -q '^usage' && ok "S no diag command in the release feature set" || bad "S diag available"
RN=$(status C "$OB_TCTI" | grep -o '"reg_number":"[^"]*"' | cut -d'"' -f4)
if [ -s $SD/state.bin ] && ! grep -q 'device_id\|base_url\|install_id' $SD/state.bin && { [ -z "$RN" ] || ! grep -q "$RN" $SD/state.bin; }; then ok "S state.bin is encrypted (no plaintext ids)"; else bad "S state not encrypted"; fi
[ "$(stat -c %a $SD)" = 700 ] && [ "$(stat -c %a $SD/state.bin)" = 600 ] && ok "S state dir 0700 / file 0600" || bad "S permissions $(stat -c %a $SD) $(stat -c %a $SD/state.bin)"
AP=$(pgrep -P $PC -x ob-companion || echo $PC)
grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$AP/status && ok "S PR_SET_NO_NEW_PRIVS=1" || { bad "S no_new_privs"; grep -E "Name|NoNewPrivs|Seccomp|PPid" /proc/$AP/status; ps -ef | grep -v grep | grep ob-companion | head -5; }
grep -q '^Seccomp:[[:space:]]*2' /proc/$AP/status && ok "S seccomp filter active (ptrace / process_vm_readv denied)" || bad "S seccomp"
grep -q 'Max core file size *0 *0' /proc/$AP/limits && ok "S RLIMIT_CORE = 0" || bad "S core limit"
kp $PC $MC; wait $PC $MC 2>/dev/null
# edited state: discarded, re-sync from the server (same EK -> same device, re-registration created=false)
$BIN/ob-mock-gw --listen 127.0.0.1:9106 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 > $T/mockS.log 2>&1 & MS=$!
mkcfg S 9106; sleep 0.5
app S 9106 "$OB_TCTI" $BIN/ob-companion run > $T/appS.log 2>&1 & PS=$!
wait_state S "$OB_TCTI" online 60 || bad "S first registration"
kp $PS; wait $PS 2>/dev/null
SF=$T/S/home/.local/state/ob-companion/state.bin
python3 -c "import sys;b=bytearray(open(sys.argv[1],'rb').read());b[-12]^=1;open(sys.argv[1],'wb').write(b)" $SF
app S 9106 "$OB_TCTI" $BIN/ob-companion run > $T/appS2.log 2>&1 & PS=$!
sleep 3
wait_state S "$OB_TCTI" online 60 && ok "S edited state discarded, app re-synced from the server" || bad "S re-sync"
[ "$(curl -s http://127.0.0.1:9106/mock/state | grep -o '"kind":"registered"' | wc -l)" = 2 ] && curl -s http://127.0.0.1:9106/mock/state | grep -q '"created":false' && ok "S server: same device re-registered (created=false)" || { bad "S re-registration"; curl -s http://127.0.0.1:9106/mock/state | cut -c1-900; tail -5 $T/appS2.log; }
kp $PS $MS; wait $PS $MS 2>/dev/null

# ---------------- (D) version policy: blocked version in the signed manifest -> outdated, voting off
V=$($BIN/ob-companion --version | awk '{print $2}')
$BIN/ob-mock-gw --listen 127.0.0.1:9104 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --blocked "$V" > $T/mockD.log 2>&1 & MD=$!
mkcfg D 9104; sleep 0.5
app D 9104 "$OB_TCTI" $BIN/ob-companion run > $T/appD.log 2>&1 & PD=$!
wait_state D "$OB_TCTI" outdated 20 && ok "D blocked version -> outdated (no registration, no voting)" || bad "D version policy"
curl -s http://127.0.0.1:9104/mock/state | grep -q 'distro=' && ok "D version check sends os/arch/distro/channel/v" || bad "D version query"
kp $PD $MD; wait $PD $MD 2>/dev/null

# ---------------- (E) server tamper policy (TEST mock blocks preload + foreign modules)
$BIN/ob-mock-gw --listen 127.0.0.1:9105 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 --block-on preload --block-on injected_module > $T/mockE.log 2>&1 & ME=$!
mkcfg E 9105; sleep 0.5
# 1.0.6: both new flags must travel in hb AND intent: a debugging browser + a manifest that does not name this binary
$T/chrome -c 'import time; time.sleep(300)' --remote-debugging-pipe & BE=$!
mkdir -p /usr/lib/ob-companion; echo "$(printf 'cd%.0s' $(seq 1 32))  /usr/bin/ob-companion" > /usr/lib/ob-companion/binary.sha256; chmod 644 /usr/lib/ob-companion/binary.sha256
app E 9105 "$OB_TCTI" env OB_TCG_LOG=$T/tcg-pcr0.bin LD_PRELOAD=$T/libobtest.so SSH_CONNECTION="10.0.0.1 50000 10.0.0.2 22" $BIN/ob-companion run > $T/appE.log 2>&1 & PE=$!
if wait_state E "$OB_TCTI" online 60; then ok "E registered with tamper signals (the app never blocks itself)"; else bad "E register"; fi
[ "$(tcg_verdict 9105)" = mismatch ] && ok "W a log with a PCR 0 event the TPM never saw -> mismatch" || bad "W tcg_log E: $(tcg_verdict 9105)"
sleep 5
ST=$(curl -s http://127.0.0.1:9105/mock/state)
echo "$ST" | grep -q '"flags":\["bin_location","browser_debug","integrity_fail","preload","remote_session"\],"mods":\["libobtest.so"\]' && ok "E hb.tamper flags + mods sent (sorted)" || { bad "E hb flags"; echo "$ST" | cut -c1-800; }
status E "$OB_TCTI" | grep -q '"vote_block":{"signals":\["injected_module","preload"\]' && ok "E hb_ack.vote_block shown in the app state" || { bad "E vote_block"; status E "$OB_TCTI"; }
curl -s -X POST http://127.0.0.1:9105/mock/offer > /dev/null
sleep 3
ST=$(curl -s http://127.0.0.1:9105/mock/state)
echo "$ST" | grep -q '"code":"tamper_blocked"' && ok "E server refused the intent: tamper_blocked" || bad "E tamper_blocked"
echo "$ST" | grep -q '"tamper":{"bin_sha256":"'$BINSHA'","code_sig":"unsupported","flags":\["bin_location","browser_debug","integrity_fail","preload","remote_session"\],"mods":\["libobtest.so"\],"v":1}},"kind":"intent_refused"' && ok "E intent.tamper carried the same signals" || { bad "E intent tamper"; echo "$ST" | grep -o '.\{0,300\}"kind":"intent_refused"'; }
status E "$OB_TCTI" | grep -q '"last_error":"tamper_blocked"' && ok "E app shows tamper_blocked (show_tamper)" || { bad "E app tamper_blocked"; status E "$OB_TCTI"; }
kp $PE $ME $BE; wait $PE $ME $BE 2>/dev/null
rm -f /usr/lib/ob-companion/binary.sha256

# ---------------- (F) P-17: 4xx refusal -> the next registration attempt waits for the floor
$BIN/ob-mock-gw --listen 127.0.0.1:9107 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --reg-refuse 1 > $T/mockF.log 2>&1 & MF=$!
mkcfgx F 9107 ',"reg_refusal_min_ms":6000'; sleep 0.5
app F 9107 "$OB_TCTI" $BIN/ob-companion run > $T/appF.log 2>&1 & PF=$!
for i in $(seq 1 40); do curl -s http://127.0.0.1:9107/mock/state | grep -q quote_replay && break; sleep 0.5; done
sleep 3
ST=$(curl -s http://127.0.0.1:9107/mock/state)
echo "$ST" | grep -q 'quote_replay' && ok "F server refused the first registration (409 quote_replay)" || bad "F no refusal seen"
echo "$ST" | grep -q '"kind":"registered"' && bad "F a new attempt came within 3 s of the refusal" || ok "F no new attempt 3 s after the 4xx refusal"
status F "$OB_TCTI" | grep -q '"state":"unregistered"' && ok "F waiting (unregistered)" || bad "F state: $(status F "$OB_TCTI")"
status F "$OB_TCTI" | grep -q '"hold_s":[1-9]' && ok "F status shows hold_s (seconds left of the wait)" || bad "F hold_s: $(status F "$OB_TCTI")"
app F 0 "$OB_TCTI" $BIN/ob-companion status | grep -q 'hold_s=[1-9]' && ok "F plain status prints hold_s" || bad "F plain hold_s"
if wait_state F "$OB_TCTI" online 40; then ok "F registered after the wait"; else bad "F never registered"; fi
if [ ! -e /sys/kernel/security/tpm0/binary_bios_measurements ]; then
  [ "$(tcg_verdict 9107)" = missing ] && ok "W no log anywhere -> the field is omitted (missing)" || bad "W tcg_log F: $(tcg_verdict 9107)"
fi
D=$(curl -s http://127.0.0.1:9107/mock/state | python3 -c 'import sys,json;e=json.load(sys.stdin)["data"]["events"];a=[x["at"] for x in e if x["kind"]=="error" and isinstance(x["detail"],dict) and x["detail"].get("code")=="quote_replay"];b=[x["at"] for x in e if x["kind"]=="registered"];print(b[0]-a[0] if a and b else -1)')
[ "${D:--1}" -ge 5800 ] && ok "F the next attempt came ${D} ms after the refusal (floor 6000 ms here, 300000 in production)" || bad "F interval ${D} ms"
kp $PF $MF; wait $PF $MF 2>/dev/null

# ---------------- (G) P-19 + P-07 + P-09
$BIN/ob-mock-gw --listen 127.0.0.1:9108 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 --latest 9.9.9 --ws-down 502 > $T/mockG.log 2>&1 & MG=$!
mkcfg G 9108; sleep 0.5
# (W) the production source: the root helper's copy /run/ob-companion/tcg-log.bin (root 0644 in a root 0755 directory)
mkdir -p /run/ob-companion; chmod 755 /run/ob-companion; cp $T/tcg-clean.bin /run/ob-companion/tcg-log.bin; chmod 644 /run/ob-companion/tcg-log.bin
app G 9108 "$OB_TCTI" $BIN/ob-companion run > $T/appG.log 2>&1 & PG=$!
for i in $(seq 1 60); do status G "$OB_TCTI" | grep -q '"last_error":"ws_unavailable"' && break; sleep 1; done
SG=$(status G "$OB_TCTI")
echo "$SG" | grep -q '"last_error":"ws_unavailable"' && ok "G WebSocket upgrade 502 -> ws_unavailable" || { bad "G ws_unavailable"; echo "  $SG"; }
echo "$SG" | grep -q '"dk":"DK-SRV-2"' && ok "G dk = DK-SRV-2 (server busy, the app reconnects by itself), not DK-NET-5 (blocked)" || bad "G dk: $SG"
echo "$SG" | grep -q '"latest":"9.9.9"' && ok "G latest 9.9.9 from the signed release manifest (status version/latest)" || bad "G latest"
app G 0 "$OB_TCTI" $BIN/ob-companion status | grep -q "dk=DK-SRV-2" && ok "G plain status prints the code" || bad "G plain status"
curl -s -X POST http://127.0.0.1:9108/mock/ws-up > /dev/null
if wait_state G "$OB_TCTI" online 100; then ok "G server back: the app reconnected by itself"; else bad "G no reconnect"; fi
[ "$(tcg_verdict 9108)" = ok ] && ok "W the root helper's copy in /run/ob-companion is sent (ok)" || bad "W tcg_log G: $(tcg_verdict 9108)"
SG=$(status G "$OB_TCTI")
echo "$SG" | grep -q '"dk":"DK-OK-1"' && ok "G online + newer version -> DK-OK-1" || bad "G DK-OK-1: $SG"
app G 0 "$OB_TCTI" $BIN/ob-companion status | grep -q "latest=9.9.9" && ok "G plain status shows latest" || bad "G plain latest"
app G 0 "$OB_TCTI" $BIN/ob-companion lang ru | grep -q ru && sleep 0.5 && status G "$OB_TCTI" | grep -q '"lang":"ru"' && ok "G language choice applied at once" || bad "G lang"
[ "$(cat $T/G/home/.local/state/ob-companion/lang)" = ru ] && ok "G language choice saved for the next start" || bad "G lang file"
kp $PG $MG; wait $PG $MG 2>/dev/null
# (W) root helper: without a kernel log it removes a stale copy and says so; never fails
if [ ! -e /sys/kernel/security/tpm0/binary_bios_measurements ]; then
  $BIN/ob-companion tcg-log-sync | grep -q "no copy (no_log)" && [ ! -e /run/ob-companion/tcg-log.bin ] && ok "W tcg-log-sync (root): no kernel log -> stale copy removed" || bad "W tcg-log-sync"
fi
rm -f /run/ob-companion/tcg-log.bin

# ---------------- (L) Windows 1.0.16: WS upgrade 429 with X-DK-Error + Retry-After (empty body): a server answer, waits >= Retry-After
$BIN/ob-mock-gw --listen 127.0.0.1:9112 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 --ws-down 429 > $T/mockL.log 2>&1 & ML=$!
mkcfg L 9112; sleep 0.5
app L 9112 "$OB_TCTI" $BIN/ob-companion run > $T/appL.log 2>&1 & PL=$!
for i in $(seq 1 60); do [ "$(curl -s http://127.0.0.1:9112/mock/state | grep -o 'ws_refused' | wc -l)" -ge 3 ] && break; sleep 1; done
SL=$(status L "$OB_TCTI")
echo "$SL" | grep -q '"last_error":"rate_limited"' && ok "L upgrade 429: the code came from the X-DK-Error header (body empty)" || { bad "L code"; echo "  $SL"; }
echo "$SL" | grep -q '"dk":"DK-SRV-2"' && ok "L dk = DK-SRV-2" || bad "L dk: $SL"
G=$(curl -s http://127.0.0.1:9112/mock/state | python3 -c 'import sys,json;e=[x["at"] for x in json.load(sys.stdin)["data"]["events"] if x["kind"]=="ws_refused"];print(min(b-a for a,b in zip(e,e[1:])) if len(e)>1 else -1)')
[ "${G:--1}" -ge 5800 ] && ok "L attempts are >= Retry-After apart (${G} ms, Retry-After 6 s)" || bad "L interval ${G} ms"
kp $PL $ML; wait $PL $ML 2>/dev/null

# ---------------- (I) P-01 with the packaged setgid-tss layout, as an ordinary user
groupadd -f -r tss; id obt >/dev/null 2>&1 || useradd -m obt
mkdir -p /opt/obsg && cp $BIN/ob-companion /opt/obsg/ob-companion && chgrp tss /opt/obsg/ob-companion && chmod 2755 /opt/obsg/ob-companion
$BIN/ob-mock-gw --listen 127.0.0.1:9109 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 > $T/mockI.log 2>&1 & MI=$!
mkcfg I 9109; chmod 644 $T/I.json; mkdir -p $T/I/home $T/I/run; chown -R obt $T/I; chmod 700 $T/I/run; sleep 0.5
su obt -s /bin/bash -c "exec env -i PATH=/usr/bin:/bin HOME=$T/I/home XDG_RUNTIME_DIR=$T/I/run OB_CONFIG=$T/I.json OB_TCTI='$OB_TCTI' LANG=uz_UZ.UTF-8 /opt/obsg/ob-companion run" > $T/appI.log 2>&1 & PI=$!
for i in $(seq 1 60); do su obt -s /bin/bash -c "env -i HOME=$T/I/home XDG_RUNTIME_DIR=$T/I/run OB_CONFIG=$T/I.json /opt/obsg/ob-companion status --json" 2>/dev/null | grep -q '"state":"online"' && break; sleep 1; done
AP=$(pgrep -x ob-companion | head -1)
GT=$(getent group tss | cut -d: -f3)
if [ -n "$AP" ] && grep -q "^Gid:.*[[:space:]]$GT[[:space:]]" /proc/$AP/status; then ok "I the app runs with egid tss (setgid binary, as packaged)"; else bad "I not setgid? $(grep Gid /proc/${AP:-0}/status 2>&1)"; fi
LP=$(curl -s http://127.0.0.1:9109/mock/state | grep -o '"local_port":[0-9]*' | head -1 | cut -d: -f2)
if [ -n "$LP" ]; then
  R=$(su obt -s /bin/bash -c "$BRC -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://openbudget.uz' http://127.0.0.1:$LP/ob-local/v1")
  [ "$R" = 204 ] && ok "I setgid app: the browser (same user) is found through /proc (setfsgid thread) -> 204" || bad "I browser refused under setgid ($R)"
  R=$(su obt -s /bin/bash -c "curl -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://openbudget.uz' http://127.0.0.1:$LP/ob-local/v1")
  [ "$R" = 403 ] && ok "I setgid app: a non-browser (same user, same Origin) -> 403" || bad "I foreign admitted under setgid ($R)"
  ST=$(curl -s http://127.0.0.1:9109/mock/state); echo "$ST" | grep -q '"online":true' && ok "I the TPM still works with the lookup in use (egid unchanged)" || bad "I TPM/presence"
else bad "I no local port"; fi
kp $PI $MI; pkill -u obt -x ob-companion 2>/dev/null; wait $PI $MI 2>/dev/null

# ---------------- (J) P-14: the installed binary is replaced under the running app
mkdir -p $T/J/bin; cp $BIN/ob-companion $T/J/bin/ob-companion
mkcfg J 1
NT=device:/dev/nonexistent-tpmrm0
app J 0 $NT env OB_STALE_CHECK_S=2 $T/J/bin/ob-companion run > $T/appJ.log 2>&1 & PJ=$!
sleep 3
if kill -0 $PJ 2>/dev/null; then ok "J app running"; else bad "J app not running"; fi
cp $BIN/ob-companion $T/J/bin/ob-companion.new && mv $T/J/bin/ob-companion.new $T/J/bin/ob-companion   # what dpkg / rpm do
for i in $(seq 1 15); do kill -0 $PJ 2>/dev/null || break; sleep 1; done
if kill -0 $PJ 2>/dev/null; then bad "J the old process is still alive after the upgrade"; kp $PJ; else wait $PJ; RC=$?; [ "$RC" = 1 ] && ok "J replaced binary -> the old process exits with status 1 (systemd Restart=on-failure starts the new one)" || bad "J exit status $RC"; fi

# ---------------- (K) P-02: proxy (CONNECT, no credentials), 407 -> proxy_auth -> DK-NET-3
IP=$(hostname -i | awk '{print $1}')
cat > $T/proxy.py <<'PY'
import socket, sys, threading
port, mode, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", port)); ls.listen(20)
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    for x in (a, b):
        try: x.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def handle(c):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = c.recv(4096)
        if not d: return
        buf += d
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    meth, target, ver = lines[0].split(" ", 2)
    cred = any(l.lower().startswith("proxy-authorization") for l in lines)
    if meth == "CONNECT": host, p = target.rsplit(":", 1); path = None
    else:
        u = target.split("://", 1)[1]; hp, _, path = u.partition("/"); path = "/" + path
        host, _, p = hp.partition(":"); p = p or "80"
    with open(log, "a") as f:
        f.write("VIA %s:%s %s\n" % (host, p, meth))
        if cred: f.write("CREDENTIAL-SENT\n")
    if mode == "407":
        c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=x\r\nContent-Length: 0\r\n\r\n"); c.close(); return
    u = socket.create_connection((host, int(p)), 5)
    if meth == "CONNECT":
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if rest: u.sendall(rest)
    else:
        keep = [l for l in lines[1:] if not l.lower().startswith("proxy-")]
        u.sendall((("%s %s %s\r\n" % (meth, path, ver)) + "\r\n".join(keep) + "\r\n\r\n").encode() + rest)
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    pipe(c, u)
while True:
    c, _ = ls.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
python3 $T/proxy.py 3128 ok $T/proxy-ok.log & PX=$!
$BIN/ob-mock-gw --listen 0.0.0.0:9111 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 > $T/mockK.log 2>&1 & MK=$!
mkcfgx K 9111 ',"proxy":"127.0.0.1:3128"' $IP; sleep 1
app K 9111 "$OB_TCTI" $BIN/ob-companion run > $T/appK.log 2>&1 & PK=$!
if wait_state K "$OB_TCTI" online 60; then ok "K registered + online through the proxy"; else bad "K through the proxy"; cat $T/proxy-ok.log 2>/dev/null | head -3; fi
NC=$(grep -c "^VIA $IP:9111" $T/proxy-ok.log 2>/dev/null || echo 0)
NW=$(grep -c "^VIA $IP:9111 CONNECT" $T/proxy-ok.log 2>/dev/null || echo 0)
[ "$NC" -ge 3 ] && ok "K REST ($((NC-NW)) forwarded, plain http in a LAN build) and the WebSocket ($NW CONNECT) both went through the proxy" || { bad "K proxy use: $NC lines"; head -5 $T/proxy-ok.log; tail -3 $T/appK.log; }
[ "$NW" -ge 1 ] && ok "K the WebSocket channel uses an HTTP CONNECT tunnel" || bad "K no CONNECT for the WebSocket"
grep -q CREDENTIAL-SENT $T/proxy-ok.log && bad "K a credential reached the proxy" || ok "K no Proxy-Authorization ever sent"
kp $PK; wait $PK 2>/dev/null; kill $PX 2>/dev/null
python3 $T/proxy.py 3129 407 $T/proxy-407.log & PX=$!
mkcfgx K2 9111 ',"proxy":"127.0.0.1:3129"' $IP; sleep 1
app K2 9111 "$OB_TCTI" $BIN/ob-companion run > $T/appK2.log 2>&1 & PK=$!
for i in $(seq 1 30); do status K2 "$OB_TCTI" | grep -q '"dk":"DK-NET-3"' && break; sleep 1; done
status K2 "$OB_TCTI" | grep -q '"dk":"DK-NET-3"' && ok "K proxy answers 407 -> proxy_auth -> DK-NET-3" || { bad "K 407 dk"; status K2 "$OB_TCTI"; }
grep -q CREDENTIAL-SENT $T/proxy-407.log && bad "K credential sent after 407" || ok "K 407: still no credential sent"
kp $PK $MK; kill $PX 2>/dev/null; wait $PK $MK 2>/dev/null

# ---------------- (R) 1.0.7 PROTOCOL 2.4 band 6: bootstrap base unreachable -> 2 transport failures -> next base of the ring
# (alt_bases), the app registers and goes online there with no signed config involved
$BIN/ob-mock-gw --listen 127.0.0.1:9112 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 > $T/mockR.log 2>&1 & MR=$!
mkcfgx R 9199 ',"alt_bases":[{"base_url":"http://127.0.0.1:9112","tls_pins":[]}]'; sleep 0.5
app R 0 "$OB_TCTI" $BIN/ob-companion run > $T/appR.log 2>&1 & PR=$!
if wait_state R "$OB_TCTI" online 120; then ok "R bootstrap unreachable -> ring rotated to the alt base -> online"; else bad "R ring rotation"; tail -5 $T/appR.log; fi
curl -s http://127.0.0.1:9112/mock/state | grep -q '"kind":"registered"' && ok "R registration reached the alt base" || bad "R alt base not used"
kp $PR $MR; wait $PR $MR 2>/dev/null

# ---------------- (R2/R3) 1.0.8 S9: the bootstrap base answers 502 like nginx with the backend down
# R2: 502 WITHOUT Retry-After = transport failure -> 2 in a row -> ring rotates to the alt base -> online there
# R3: 502 WITH Retry-After = the server says "later" -> NOT a transport failure -> the app stays on its base
cat > $T/http502.py <<'PY'
import sys, http.server
port, ra, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def _a(self):
        open(log, "a").write(self.command + " " + self.path + "\n")
        b = b"<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>\n"
        self.send_response(502)
        self.send_header("Server", "nginx")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        if ra != "-":
            self.send_header("Retry-After", ra)
        self.end_headers(); self.wfile.write(b)
    do_GET = do_POST = do_PUT = _a
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
python3 $T/http502.py 9113 - $T/r2-502.log & PX=$!
$BIN/ob-mock-gw --listen 127.0.0.1:9114 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 > $T/mockR2.log 2>&1 & MR=$!
mkcfgx R2 9113 ',"alt_bases":[{"base_url":"http://127.0.0.1:9114","tls_pins":[]}]'; sleep 0.5
app R2 0 "$OB_TCTI" $BIN/ob-companion run > $T/appR2.log 2>&1 & PR=$!
if wait_state R2 "$OB_TCTI" online 120; then ok "R2 bootstrap 502 without Retry-After -> ring rotated to the alt base -> online"; else bad "R2 ring rotation on 502"; tail -5 $T/appR2.log; fi
N=$(wc -l < $T/r2-502.log 2>/dev/null || echo 0)
[ "${N:-0}" -ge 2 ] && ok "R2 the 502 base was tried ${N} times before the move (2 consecutive failures)" || bad "R2 502 hits ${N}"
curl -s http://127.0.0.1:9114/mock/state | grep -q '"kind":"registered"' && ok "R2 registration reached the alt base" || bad "R2 alt base not used"
kp $PR $MR; kill $PX 2>/dev/null; wait $PR $MR $PX 2>/dev/null
python3 $T/http502.py 9115 30 $T/r3-502.log & PX=$!
$BIN/ob-mock-gw --listen 127.0.0.1:9116 --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 > $T/mockR3.log 2>&1 & MR=$!
mkcfgx R3 9115 ',"alt_bases":[{"base_url":"http://127.0.0.1:9116","tls_pins":[]}]'; sleep 0.5
app R3 0 "$OB_TCTI" $BIN/ob-companion run > $T/appR3.log 2>&1 & PR=$!
for i in $(seq 1 75); do [ "$(wc -l < $T/r3-502.log 2>/dev/null || echo 0)" -ge 3 ] && break; sleep 1; done
sleep 3
N=$(wc -l < $T/r3-502.log 2>/dev/null || echo 0)
[ "${N:-0}" -ge 3 ] && ok "R3 the base answering 502 + Retry-After was retried ${N} times (still held)" || bad "R3 502+RA hits ${N}"
curl -s http://127.0.0.1:9116/mock/state | grep -q '"kind":"registered"' && bad "R3 rotated away on 502 + Retry-After" || ok "R3 502 + Retry-After is not a transport failure: no move to the alt base"
status R3 "$OB_TCTI" | grep -q '"state":"online"' && bad "R3 online?" || ok "R3 stays offline on its base"
kp $PR $MR; kill $PX 2>/dev/null; wait $PR $MR $PX 2>/dev/null


# ---------------- (U) 1.0.10 automatic update: update/check -> one-time download -> SHA-256 + OpenPGP signature -> drop box -> the
# root helper (here started by hand, the path unit does it in a package) -> dpkg -i. Packages and keys come from REAL tools
# (scripts/update-fixtures.sh): key A is pinned by the app, key B is not.
FX=/desk/linux/target/update-fixtures
if [ -f $FX/fixtures.env ]; then
. $FX/fixtures.env
ROOT_PUB=lOC2GIT9q2UAXAHo58hUlKyKmPNY292CemVC4GIpyWg   # MKdev-root-2026 of the spec's TEST hierarchy (the mock signs with it)
updcfg() { mkcfgx $1 $2 ",\"update\":{\"enabled\":true,\"roots\":[{\"kid\":\"MKdev-root-2026\",\"pub\":\"$ROOT_PUB\"}],\"signers\":[\"$FPR_A\"],\"pgp_keys\":[\"$PUB_A\"]}"; }
updcfg U0 9199
vf() { app U0 0 "$OB_TCTI" $BIN/ob-companion update-verify "$1" 2>&1; }
[ "$(vf $FX/good-$FIXV.deb)" = "signer=$FPR_A pinned=yes" ] && ok "U0 deb signed by gpg+ar (key A): the app's own OpenPGP reader accepts it" || { bad "U0 good deb: $(vf $FX/good-$FIXV.deb)"; }
[ "$(vf $FX/good-$FIXV.rpm)" = "signer=$FPR_A pinned=yes" ] && ok "U0 rpm signed by rpmsign (key A): RSAHEADER accepted" || { bad "U0 good rpm: $(vf $FX/good-$FIXV.rpm)"; }
vf $FX/other-$FIXV.deb | grep -q '^unsigned=signer_unknown' && ok "U0 deb signed by key B (not pinned) is refused" || bad "U0 other key: $(vf $FX/other-$FIXV.deb)"
vf $FX/unsigned-$FIXV.deb | grep -q '^unsigned=' && ok "U0 unsigned deb is refused" || bad "U0 unsigned"
cp $FX/good-$FIXV.deb $T/tampered.deb; printf 'X' | dd of=$T/tampered.deb bs=1 seek=220 conv=notrunc 2>/dev/null
vf $T/tampered.deb | grep -q '^unsigned=' && ok "U0 a changed byte in the signed part is refused" || bad "U0 tampered: $(vf $T/tampered.deb)"
mkdir -p /run/ob-companion/update-in; chmod 755 /run/ob-companion; chmod 1733 /run/ob-companion/update-in
upd_run() { # name port mock-args... : mock + app online; leaves MU / PU set
  local n=$1 port=$2; shift 2
  $BIN/ob-mock-gw --listen 127.0.0.1:$port --trust-ca "$OB_SWTPM_CA" --allow-mfr IBM --allow-vm --hb 2 "$@" > $T/mock$n.log 2>&1 & MU=$!
  updcfg $n $port; sleep 0.5
  app $n 0 "$OB_TCTI" $BIN/ob-companion run > $T/app$n.log 2>&1 & PU=$!
  wait_state $n "$OB_TCTI" online 120
}
upd_phase() { status $1 "$OB_TCTI" | python3 -c 'import sys,json; print(json.load(sys.stdin)["update"]["phase"])' 2>/dev/null; }
upd_code() { status $1 "$OB_TCTI" | python3 -c 'import sys,json; print(json.load(sys.stdin)["update"]["code"] or "")' 2>/dev/null; }
upd_apply() { # name: ask for the update; wait until the app is done with it (phase left checking/downloading)
  app $1 0 "$OB_TCTI" $BIN/ob-companion update apply >/dev/null 2>&1
  for i in $(seq 1 40); do case "$(upd_phase $1)" in failed|wait|current|available) return;; esac; sleep 1; done
}
state_has() { curl -s http://127.0.0.1:$1/mock/state | grep -q "$2"; }

# U1 happy path
dpkg -r ob-companion-lan >/dev/null 2>&1; rm -rf /run/ob-companion/update-status.json /run/ob-companion/update-status
upd_run U1 9120 --update-file $FX/good-$FIXV.deb --update-version $FIXV --update-signer $FPR_A && ok "U1 online" || bad "U1 not online"
app U1 0 "$OB_TCTI" $BIN/ob-companion update apply | grep -q started && ok "U1 'update apply' accepted by the running app" || bad "U1 update apply"
for i in $(seq 1 60); do ls /run/ob-companion/update-in/*.json >/dev/null 2>&1 && break; sleep 1; done
ls /run/ob-companion/update-in/*.json >/dev/null 2>&1 && ok "U1 the app verified the package and dropped it for the root helper" || { bad "U1 nothing dropped"; status U1 "$OB_TCTI"; }
state_has 9120 '"kind":"update_file"' && ok "U1 the one-time download URL was used" || bad "U1 no download"
app U1 0 "$OB_TCTI" $BIN/ob-companion update-apply | grep -q "done" && ok "U1 root helper re-verified (manifest chain, sha, signature) and ran dpkg -i" || bad "U1 helper"
[ "$(cat /usr/share/ob-e2e-update/marker 2>/dev/null)" = "$FIXV" ] && ok "U1 the package is installed (dpkg -i)" || bad "U1 marker missing"
grep -q '"result":"ok"' /run/ob-companion/update-status.json && ok "U1 helper status ok" || bad "U1 status: $(cat /run/ob-companion/update-status.json 2>/dev/null)"
cat /run/ob-companion/update-status/*.json 2>/dev/null | grep -q '"result":"ok"' && ok "U1 per-job status file (1.0.11: jobs of two users never overwrite each other)" || bad "U1 per-job status"
for i in $(seq 1 15); do [ "$(upd_phase U1)" = wait ] && break; sleep 1; done
[ "$(upd_phase U1)" = wait ] && [ "$(upd_code U1)" = restart ] && ok "U1 the menu waits for the restart (wait / restart)" || { bad "U1 phase $(upd_phase U1)/$(upd_code U1)"; status U1 "$OB_TCTI"; }
ls /run/ob-companion/update-in/ 2>/dev/null | grep -q . && bad "U1 drop box not emptied" || ok "U1 drop box emptied by the helper"
# the "new version" never started (the fixture is not the app): the next start reports the pending install as failed / upd_rollback
kp $PU; wait $PU 2>/dev/null
app U1 0 "$OB_TCTI" $BIN/ob-companion run > $T/appU1b.log 2>&1 & PU=$!
wait_state U1 "$OB_TCTI" online 120
app U1 0 "$OB_TCTI" $BIN/ob-companion update check >/dev/null 2>&1; sleep 3
state_has 9120 '"code":"upd_rollback"' && ok "U1 the restarted app reports the unfinished install (failed / upd_rollback)" || { bad "U1 pending report"; tail -3 $T/appU1b.log; }
kp $PU $MU; wait $PU $MU 2>/dev/null
dpkg -r ob-companion-lan >/dev/null 2>&1; rm -rf /usr/share/ob-e2e-update

# U2 package signed by a key the build does not pin -> E-UP-3, nothing dropped
upd_run U2 9122 --update-file $FX/other-$FIXV.deb --update-version $FIXV --update-signer $FPR_A && upd_apply U2
[ "$(upd_phase U2)" = failed ] && [ "$(upd_code U2)" = "E-UP-3" ] && ok "U2 package signed by an unpinned key -> failed E-UP-3" || { bad "U2 $(upd_phase U2)/$(upd_code U2)"; }
state_has 9122 '"code":"E-UP-3"' && ok "U2 update/report rejected E-UP-3" || bad "U2 no report"
ls /run/ob-companion/update-in/*.json >/dev/null 2>&1 && bad "U2 dropped" || ok "U2 nothing handed to the helper"
kp $PU $MU; wait $PU $MU 2>/dev/null
# U3 manifest names another SHA-256 -> E-UP-2
upd_run U3 9123 --update-file $FX/good-$FIXV.deb --update-version $FIXV --update-signer $FPR_A --update-bad-sha && upd_apply U3
[ "$(upd_code U3)" = "E-UP-2" ] && ok "U3 SHA-256 differs from the signed manifest -> E-UP-2" || bad "U3 $(upd_phase U3)/$(upd_code U3)"
kp $PU $MU; wait $PU $MU 2>/dev/null
# U4 the manifest does not list the package's signer -> E-UP-4
upd_run U4 9124 --update-file $FX/good-$FIXV.deb --update-version $FIXV --update-signer 0000000000000000000000000000000000000000 && upd_apply U4
[ "$(upd_code U4)" = "E-UP-4" ] && ok "U4 signer not in the manifest signers[] -> E-UP-4" || bad "U4 $(upd_phase U4)/$(upd_code U4)"
kp $PU $MU; wait $PU $MU 2>/dev/null
# U5 rollout halted -> wait, nothing downloaded
upd_run U5 9125 --update-file $FX/good-$FIXV.deb --update-version $FIXV --update-signer $FPR_A --update-halted && upd_apply U5
[ "$(upd_phase U5)" = wait ] && [ "$(upd_code U5)" = halted ] && ok "U5 halted rollout -> wait / halted" || bad "U5 $(upd_phase U5)/$(upd_code U5)"
state_has 9125 '"kind":"update_file"' && bad "U5 downloaded while halted" || ok "U5 nothing downloaded while halted"
kp $PU $MU; wait $PU $MU 2>/dev/null
# U6 no newer version on offer -> current
upd_run U6 9126 --update-file $FX/good-$FIXV.deb --update-version 0.0.1 --update-signer $FPR_A && upd_apply U6
[ "$(upd_phase U6)" = current ] && ok "U6 nothing newer -> 'current'" || bad "U6 $(upd_phase U6)"
# U7 (d): update_required while the signed manifest says min_version <= ours -> NOT outdated, reconnects
curl -s -X POST http://127.0.0.1:9126/mock/update-required >/dev/null; sleep 3
status U6 "$OB_TCTI" | grep -q '"state":"update_required"' && bad "U7 marked outdated although min_version <= ours" || ok "U7 update_required with min_version <= ours: not outdated"
wait_state U6 "$OB_TCTI" online 60 && ok "U7 back online after the hint" || { bad "U7 not online again"; status U6 "$OB_TCTI"; }
kp $PU $MU; wait $PU $MU 2>/dev/null
# U8 / U9 (1.0.11, review M3 / L1): the helper reads the package's own control data before dpkg runs
upd_helper_case() { # name port file expect-result expect-code
  rm -f /usr/share/ob-e2e-update/marker
  upd_run $1 $2 --update-file $3 --update-version $FIXV --update-signer $FPR_A || bad "$1 not online"
  app $1 0 "$OB_TCTI" $BIN/ob-companion update apply >/dev/null 2>&1
  for i in $(seq 1 60); do ls /run/ob-companion/update-in/*.json >/dev/null 2>&1 && break; sleep 1; done
  app $1 0 "$OB_TCTI" $BIN/ob-companion update-apply >/dev/null 2>&1
  grep -q "\"result\":\"$4\",\"code\":\"$5\"\|\"code\":\"$5\".*\"result\":\"$4\"" /run/ob-companion/update-status.json && ok "$1 helper: $4 / $5, dpkg not run" || bad "$1 status: $(cat /run/ob-companion/update-status.json 2>/dev/null)"
  [ -e /usr/share/ob-e2e-update/marker ] && bad "$1 the package was installed" || ok "$1 nothing installed"
  for i in $(seq 1 15); do state_has $2 "\"code\":\"$5\"" && break; sleep 1; done
  state_has $2 "\"code\":\"$5\"" && ok "$1 the app reported $5 to the server" || bad "$1 no report of $5"
  kp $PU $MU; wait $PU $MU 2>/dev/null
}
upd_helper_case U8 9127 $FX/deps-$FIXV.deb failed upd_deps
upd_helper_case U9 9128 $FX/wrongname-$FIXV.deb rejected upd_pkg_mismatch
dpkg -s ob-e2e-update >/dev/null 2>&1 && bad "U9 the wrongly named package got installed" || ok "U9 a package with another name is never installed"
dpkg -r ob-companion-lan >/dev/null 2>&1
else
bad "U fixtures missing (scripts/update-fixtures.sh)"
fi

echo "E2E: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
