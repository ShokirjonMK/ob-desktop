# $1 = 0: final removal (not an upgrade): stop running instances so no loopback listener survives; take our policy files away (P-13)
if [ "$1" = "0" ]; then
  if [ -x /usr/bin/ob-companion ]; then /usr/bin/ob-companion policy-sync --remove >/dev/null 2>&1 || true; fi
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now ob-companion-policy.path >/dev/null 2>&1 || true
    systemctl disable --now ob-companion-update.path >/dev/null 2>&1 || true
    systemctl disable ob-companion-tcglog.service >/dev/null 2>&1 || true
  fi
  pkill -x ob-companion >/dev/null 2>&1 || true
fi
exit 0
