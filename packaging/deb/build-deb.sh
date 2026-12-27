#!/usr/bin/env bash
set -euo pipefail

# Builds a multi-arch Debian/Ubuntu .deb package for epassh-server + epassh CLI.
# Usage (inside Ubuntu/Debian Linux or WSL): ./packaging/deb/build-deb.sh [amd64|arm64]

ARCH="${1:-$(dpkg --print-architecture)}"
VERSION="${2:-0.1.0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STAGE="$(mktemp -d "/tmp/epassh-deb-${ARCH}.XXXXXX")"
trap 'rm -rf "${STAGE}"' EXIT

mkdir -p "${ROOT_DIR}/dist" \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/local/bin" \
  "${STAGE}/lib/security" \
  "${STAGE}/etc/ssh/sshd_config.d" \
  "${STAGE}/lib/systemd/system"
chmod 0755 "${STAGE}" "${STAGE}/DEBIAN"

BIN_DIR="${ROOT_DIR}/dist/linux-${ARCH}"
if [[ ! -f "${BIN_DIR}/epasshd" ]]; then
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -o "${STAGE}/usr/local/bin/epasshd" ./cmd/epasshd)
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -o "${STAGE}/usr/local/bin/epassh-server" ./cmd/epassh-server)
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -o "${STAGE}/usr/local/bin/epassh" ./cmd/epassh)
else
  install -m 0755 "${BIN_DIR}/epasshd" "${STAGE}/usr/local/bin/epasshd"
  install -m 0755 "${BIN_DIR}/epassh-server" "${STAGE}/usr/local/bin/epassh-server"
  install -m 0755 "${BIN_DIR}/epassh" "${STAGE}/usr/local/bin/epassh"
fi

make -C "${ROOT_DIR}/pam" clean all
install -m 0644 "${ROOT_DIR}/pam/pam_epassh.so" "${STAGE}/lib/security/pam_epassh.so"
install -m 0644 "${ROOT_DIR}/packaging/sshd_config.d/99-epassh.conf" "${STAGE}/etc/ssh/sshd_config.d/99-epassh.conf"
install -m 0644 "${ROOT_DIR}/packaging/systemd/epasshd.service" "${STAGE}/lib/systemd/system/epasshd.service"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: epassh
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Depends: openssh-server, openssh-client, libpam0g
Maintainer: ePassh Maintainers <security@epassauthenticator.com>
Description: Out-of-band ePass biometric/passport authentication for OpenSSH
 Passwordless/keyless SSH authentication via optical air-gap QR codes
 without touching OpenSSH binaries, ssh-agent, or SSH_ASKPASS.
EOF

cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
mkdir -p /etc/epassh /var/lib/epassh /var/log/epassh /run/epassh
chmod 0750 /etc/epassh /var/lib/epassh /var/log/epassh
if [ ! -f /etc/epassh/epassh.json ]; then
  /usr/local/bin/epassh-server init --config /etc/epassh/epassh.json --env /etc/epassh/.env
fi
if [ -f /etc/pam.d/sshd ] && ! grep -q "pam_epassh.so" /etc/pam.d/sshd; then
  cp /etc/pam.d/sshd /etc/pam.d/sshd.epassh.bak
  tmp="$(mktemp)"
  {
    echo "# BEGIN EPASS_PAM"
    echo "auth required /lib/security/pam_epassh.so socket=/run/epassh/pam.sock"
    echo "# END EPASS_PAM"
    sed 's/^@include common-auth/# @include common-auth (disabled by epassh)/' /etc/pam.d/sshd
  } > "${tmp}"
  mv "${tmp}" /etc/pam.d/sshd
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable epasshd || true
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

cat > "${STAGE}/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -e
if [ "$1" = "remove" ] && [ -f /etc/pam.d/sshd.epassh.bak ]; then
  mv /etc/pam.d/sshd.epassh.bak /etc/pam.d/sshd
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/prerm"

OUT_DEB="${ROOT_DIR}/dist/epassh_${VERSION}_${ARCH}.deb"
dpkg-deb --build "${STAGE}" "${OUT_DEB}"
echo "Built Debian package: ${OUT_DEB}"
