#!/usr/bin/env bash
# Full test run in containers: fmt, clippy -D warnings, unit + vector tests, swtpm integration, E2E (app + mock + swtpm).
# 1.0.11 (review H1): also proves that OB_PROD_FINAL=1 refuses to build with the packaged demo / test trust anchors.
source "$(dirname "$0")/_lib.sh"
docker network create oblin-net >/dev/null 2>&1 || true
docker image inspect oblin-swtpm:1 >/dev/null 2>&1 || docker build -f "$HROOT/Dockerfile.swtpm" -t oblin-swtpm:1 "$HROOT"
docker rm -f oblin-swtpm >/dev/null 2>&1 || true
docker run -d --rm --name oblin-swtpm --network oblin-net --cpus 1 --memory 512m oblin-swtpm:1 >/dev/null
sleep 4
bash "$(dirname "$0")/update-fixtures.sh" >/dev/null
mkdir -p "$ROOT/target"
docker cp oblin-swtpm:/var/lib/swtpm-ob/issuercert.pem "$HROOT/target/swtpm-issuercert.pem"
rc=0
dk test 'set -e; cd /desk/linux; cargo fmt --all -- --check; echo FMT_OK; cargo clippy --workspace --all-targets -- -D warnings; cargo clippy -p ob-app --all-targets --features debug-log -- -D warnings; cargo clippy -p ob-app --all-targets --features lan -- -D warnings; echo CLIPPY_OK; cargo test --workspace --no-fail-fast 2>&1 | tee /tmp/t.log | grep -E "test result|FAILED|panicked"; if grep -q FAILED /tmp/t.log || ! grep -q "test result" /tmp/t.log; then echo TESTS_FAILED; exit 1; fi; echo TESTS_OK; if OB_PROD_FINAL=1 cargo build -p ob-app >/tmp/pf.log 2>&1; then echo "PROD_FINAL_GUARD_MISSING (the demo trust anchors were accepted)"; exit 1; fi; grep -q "OB_PROD_FINAL refused" /tmp/pf.log || { echo PROD_FINAL_GUARD_ERROR; tail -20 /tmp/pf.log; exit 1; }; echo "PROD_FINAL_GUARD_OK ($(grep -c "OB_PROD_FINAL refused" /tmp/pf.log) refusals of the packaged demo config)"; cargo build -p ob-mock-gw; cargo build -p ob-app --features lan; cargo build -p ob-app --features lan,debug-log --target-dir /cargo-cache/target-dbg; cp /cargo-cache/target/debug/ob-mock-gw /cargo-cache/target-dbg/debug/; bash scripts/e2e-inner.sh /cargo-cache/target/debug /cargo-cache/target-dbg/debug' \
  --network oblin-net -e OB_TCTI=swtpm:host=oblin-swtpm,port=2321 -e OB_SWTPM_CA=/desk/linux/target/swtpm-issuercert.pem || rc=$?
docker rm -f oblin-swtpm >/dev/null 2>&1 || true
exit $rc
