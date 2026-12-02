#!/bin/sh
# Creates a fresh software TPM 2.0 with an EK + EK certificate (swtpm-localca) and serves it on TCP 2321 (cmd) / 2322 (ctrl).
set -e
STATE=/var/lib/swtpm-ob
mkdir -p "$STATE"
if [ ! -f "$STATE/tpm2-00.permall" ]; then
  swtpm_setup --tpm2 --tpmstate "$STATE" --create-ek-cert --create-platform-cert --lock-nvram \
              --overwrite --display >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }
fi
# export the local CA so the mock server can be run in "test CA allowed" mode
cp /var/lib/swtpm-localca/issuercert.pem /var/lib/swtpm-localca/swtpm-localca-rootca-cert.pem "$STATE"/ 2>/dev/null || true
exec swtpm socket --tpm2 --tpmstate dir="$STATE" --server type=tcp,port=2321,bindaddr=0.0.0.0 \
     --ctrl type=tcp,port=2322,bindaddr=0.0.0.0 --flags not-need-init,startup-clear
