#!/usr/bin/env bash
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "Please run as root (e.g., sudo ./scripts/harden_vps.sh)"
  exit 1
fi

BACKUP_DIR="/root/vps-hardening-backup-$(date +%F-%H%M%S)"
mkdir -p "$BACKUP_DIR"

echo "[*] Backing up current configs to $BACKUP_DIR ..."
[ -f /etc/ssh/sshd_config ] && cp /etc/ssh/sshd_config "$BACKUP_DIR/sshd_config.bak"
[ -f /etc/sysctl.d/99-hardening.conf ] && cp /etc/sysctl.d/99-hardening.conf "$BACKUP_DIR/99-hardening.conf.bak"

echo "[*] Applying basic sysctl network hardening..."
cat <<'EOF' > /etc/sysctl.d/99-hardening.conf
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.tcp_syncookies = 1
EOF
sysctl --system >/dev/null

echo "[*] Checking UFW defaults (does not enable automatically without confirmation)..."
if command -v ufw >/dev/null 2>&1; then
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow OpenSSH
  echo "UFW rules staged. Run 'sudo ufw enable' after verifying SSH access."
fi

echo "[*] SSH reminder: ensure your SSH public key is added to ~/.ssh/authorized_keys"
echo "    before disabling PasswordAuthentication in /etc/ssh/sshd_config."
echo "[+] Done. Backups saved in $BACKUP_DIR"
