# audit L-02: /dev/tpmrm0 = root:tss 0660 (udev rule); /usr/bin/ob-companion = root:tss 2755 (setgid tss): only the companion
# process gets TPM access, the desktop user is NOT added to group tss and no uaccess ACL is used (tpm2-tss normally creates tss).
# 1.0.11 (review L2): the owner and mode come from the package itself (pre.sh creates tss first); nothing to change here. Only if
# tss could not be created rpm unpacked the file as root:root, and a setgid-ROOT binary must never stay: setgid is dropped.
# P-15: never fails the install.
if [ "$(stat -c %G /usr/bin/ob-companion 2>/dev/null)" != tss ]; then
  chmod g-s /usr/bin/ob-companion >/dev/null 2>&1 || true
  echo "Open Budget: 'tss' guruhi yo'q: TPM'ga ruxsat yo'q (ovoz berib bo'lmaydi)."
fi
if command -v udevadm >/dev/null 2>&1; then
  udevadm control --reload-rules >/dev/null 2>&1 || true
  udevadm trigger --subsystem-match=tpmrm --action=change >/dev/null 2>&1 || true
  udevadm settle >/dev/null 2>&1 || true
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
[ -e /dev/tpmrm0 ] || echo "Open Budget: TPM 2.0 topilmadi (/dev/tpmrm0 yo'q): bu kompyuterdan ovoz berib bo'lmaydi."
# P-13: browser policy (no browser prompts): drop box, path unit, a first run for the browsers installed now
command -v systemd-tmpfiles >/dev/null 2>&1 && systemd-tmpfiles --create /usr/lib/tmpfiles.d/ob-companion.conf >/dev/null 2>&1 || true
if [ ! -d /run/ob-companion/config-in ]; then
  mkdir -p /run/ob-companion/config-in >/dev/null 2>&1 && chmod 755 /run/ob-companion && chmod 1733 /run/ob-companion/config-in || true
fi
# 1.0.10 automatic update: drop box for the root installer + its path unit
if [ ! -d /run/ob-companion/update-in ]; then
  mkdir -p /run/ob-companion/update-in >/dev/null 2>&1 && chmod 755 /run/ob-companion && chmod 1733 /run/ob-companion/update-in || true
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now ob-companion-policy.path >/dev/null 2>&1 || true
  systemctl enable --now ob-companion-update.path >/dev/null 2>&1 || true
  # 1.0.11: TPM boot log copy for register/finish.tcg_log (root oneshot at every boot)
  systemctl enable ob-companion-tcglog.service >/dev/null 2>&1 || true
fi
[ -x /usr/bin/ob-companion ] && /usr/bin/ob-companion policy-sync >/dev/null 2>&1 || true
[ -x /usr/bin/ob-companion ] && /usr/bin/ob-companion tcg-log-sync >/dev/null 2>&1 || true
# P-14: running instances (old code) restart now, per logged-in user
if [ -d /run/systemd/system ] && command -v loginctl >/dev/null 2>&1; then
  for uid in $(loginctl list-users --no-legend 2>/dev/null | awk '{print $1}'); do
    systemctl --user --machine="${uid}@.host" try-restart ob-companion.service >/dev/null 2>&1 || true
  done
fi
exit 0
