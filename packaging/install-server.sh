#!/usr/bin/env bash
set -euo pipefail

# Easy multi-distro Linux server installer for epassh.
# Does NOT touch or replace /usr/sbin/sshd or /usr/bin/ssh so OpenSSH updates continue normally.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported Linux architecture: $ARCH"; exit 1 ;;
esac

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo $0)"
  exit 1
fi

echo "[1/5] Checking dependencies (openssh-server, gcc, libpam-dev)..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server gcc make libpam0g-dev
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q openssh-server gcc make pam-devel
fi

echo "[2/5] Installing epasshd, epassh-server, and epassh binaries..."
BIN_DIR="${ROOT_DIR}/dist/linux-${GOARCH}"
if [[ ! -f "${BIN_DIR}/epasshd" ]]; then
  echo "Prebuilt binaries not found in ${BIN_DIR}; building with Go..."
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 go build -o /usr/local/bin/epasshd ./cmd/epasshd)
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 go build -o /usr/local/bin/epassh-server ./cmd/epassh-server)
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 go build -o /usr/local/bin/epassh ./cmd/epassh)
else
  install -m 0755 "${BIN_DIR}/epasshd" /usr/local/bin/epasshd
  install -m 0755 "${BIN_DIR}/epassh-server" /usr/local/bin/epassh-server
  install -m 0755 "${BIN_DIR}/epassh" /usr/local/bin/epassh
fi

echo "[3/5] Building & installing pam_epassh.so..."
make -C "${ROOT_DIR}/pam" clean all
PAM_DIR="/lib/security"
if [[ -d "/lib/$(uname -m)-linux-gnu/security" ]]; then
  PAM_DIR="/lib/$(uname -m)-linux-gnu/security"
elif [[ -d "/usr/lib64/security" ]]; then
  PAM_DIR="/usr/lib64/security"
fi
install -D -m 0644 "${ROOT_DIR}/pam/pam_epassh.so" "${PAM_DIR}/pam_epassh.so"

echo "[4/5] Configuring OpenSSH PAM & drop-in (non-invasive)..."
install -D -m 0644 "${ROOT_DIR}/packaging/sshd_config.d/99-epassh.conf" /etc/ssh/sshd_config.d/99-epassh.conf

if [[ ! -f /etc/pam.d/sshd.epassh.bak ]]; then
  cp /etc/pam.d/sshd /etc/pam.d/sshd.epassh.bak
fi
if ! grep -q "pam_epassh.so" /etc/pam.d/sshd; then
  tmp_pam="$(mktemp)"
  {
    echo "# BEGIN EPASS_PAM"
    echo "auth required ${PAM_DIR}/pam_epassh.so socket=/run/epassh/pam.sock"
    echo "# END EPASS_PAM"
    sed -e 's/^@include common-auth/# @include common-auth (disabled by epassh)/' \
        -e 's/^auth[[:space:]]\+substack[[:space:]]\+password-auth/# & (disabled by epassh)/' /etc/pam.d/sshd
  } > "${tmp_pam}"
  mv "${tmp_pam}" /etc/pam.d/sshd
  chmod 0644 /etc/pam.d/sshd
fi

echo "[5/5] Installing systemd service & generating .env + epassh.json if missing..."
mkdir -p /etc/epassh /var/lib/epassh /var/log/epassh /run/epassh
chmod 0750 /etc/epassh /var/lib/epassh /var/log/epassh
if [[ ! -f /etc/epassh/epassh.json ]]; then
  /usr/local/bin/epassh-server init --config /etc/epassh/epassh.json --env /etc/epassh/.env
fi

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  install -D -m 0644 "${ROOT_DIR}/packaging/systemd/epasshd.service" /etc/systemd/system/epasshd.service
  systemctl daemon-reload
  systemctl enable --now epasshd
  sshd -t
  systemctl reload ssh || systemctl reload sshd
else
  sshd -t
  echo "systemd not running (e.g. WSL); start epasshd manually: sudo epasshd --config /etc/epassh/epassh.json --env /etc/epassh/.env"
fi

echo "Done! Original /usr/sbin/sshd and /usr/bin/ssh remain untouched."
