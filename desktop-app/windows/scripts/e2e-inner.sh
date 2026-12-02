#!/usr/bin/env bash
# Konteyner ichida: o'z-imzoli sertifikat -> SPKI pin -> Node mock gateway -> C# E2E (soxta TPM).
set -euo pipefail
W=/work/windows
T=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
PIN="sha256/$(openssl x509 -in "$T/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"
echo "$PIN" > "$T/pin.txt"
MOCK_PINS="$PIN,$PIN" node "$W/tools/mock-server/server.mjs" "$T/cert.pem" "$T/key.pem" $W/spec/test-vectors/keys.json 8443 > "$T/mock.log" 2>&1 &
MOCK=$!
for i in $(seq 1 50); do grep -q "MOCK READY" "$T/mock.log" && break; sleep 0.2; done
set +e
dotnet run -c Release --project "$W/tests/ObCompanion.E2E" -- https://localhost:8443/ "$T/pin.txt" $W/spec/test-vectors/keys.json
RC=$?
set -e
kill $MOCK 2>/dev/null || true
echo "--- mock jurnali (xatolar) ---"; grep -E "FAIL|xato" "$T/mock.log" || echo "(yo'q)"
exit $RC
