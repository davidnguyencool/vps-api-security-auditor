#!/usr/bin/env bash
set -euo pipefail

echo "=== [1] OS & Kernel ==="
uname -a
cat /etc/os-release 2>/dev/null | head -n 4 || true

echo -e "\n=== [2] Listening Ports & Sockets ==="
if command -v ss >/dev/null 2>&1; then
  ss -tulnp
else
  netstat -tulnp 2>/dev/null || echo "ss/netstat not found"
fi

echo -e "\n=== [3] Firewall Status ==="
if command -v ufw >/dev/null 2>&1; then
  ufw status verbose || true
elif command -v nft >/dev/null 2>&1; then
  nft list ruleset | head -n 30 || true
else
  echo "No UFW/nftables detected; check iptables manually."
fi

echo -e "\n=== [4] SSH Daemon Key Settings ==="
if [ -f /etc/ssh/sshd_config ]; then
  grep -Ei '^(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|Port|MaxAuthTries)' /etc/ssh/sshd_config || true
fi

echo -e "\n=== [5] Pending Security / Package Updates ==="
if command -v apt >/dev/null 2>&1; then
  apt list --upgradable 2>/dev/null | head -n 20 || true
fi
