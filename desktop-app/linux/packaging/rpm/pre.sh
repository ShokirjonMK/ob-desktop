# 1.0.11 (review L2): /usr/bin/ob-companion is root:tss 2755 IN THE PACKAGE (rpm -V stays clean, no chmod afterwards), so group
# tss must exist before rpm unpacks the files (tpm2-tss normally creates it; this covers a system where it did not).
# P-15: never fails the install.
getent group tss >/dev/null 2>&1 || groupadd -r tss >/dev/null 2>&1 || true
exit 0
