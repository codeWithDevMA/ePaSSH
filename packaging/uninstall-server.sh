#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo $0)"
  exit 1
fi

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl disable --now epasshd 2>/dev/null || true
  rm -f /etc/systemd/system/epasshd.service
  systemctl daemon-reload || true
fi

rm -f /etc/ssh/sshd_config.d/99-epassh.conf
if [[ -f /etc/pam.d/sshd.epassh.bak ]]; then
  mv /etc/pam.d/sshd.epassh.bak /etc/pam.d/sshd
fi

rm -f /lib/security/pam_epassh.so /lib/*-linux-gnu/security/pam_epassh.so /usr/lib64/security/pam_epassh.so 2>/dev/null || true
rm -f /usr/local/bin/epasshd /usr/local/bin/epassh-server /usr/local/bin/epassh

if command -v sshd >/dev/null 2>&1; then
  sshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true)
fi

echo "Uninstalled epassh cleanly. /etc/epassh and /var/lib/epassh preserved (remove manually if desired)."
