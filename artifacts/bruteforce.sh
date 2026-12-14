#!/bin/bash
# Phase 7 SSH brute-force emulation - runs ON backend-sim against 127.0.0.1.
# Generates genuine failed SSH password authentications (MITRE T1110) so the
# manager fires rule 5763 and Active Response (firewall-drop) bans 127.0.0.1.
set -uo pipefail
echo "=== brute force start $(date -Is) ==="
for i in $(seq 1 14); do
  sshpass -p "WrongPass!$i" ssh -o StrictHostKeyChecking=no \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=1 -o ConnectTimeout=4 \
      ubuntu@127.0.0.1 true 2>/dev/null
  sleep 1
done
echo "=== brute force complete $(date -Is) ==="
echo "--- recent auth failures ---"
sudo grep -c "Failed password" /var/log/auth.log || true
echo "--- iptables INPUT ---"
sudo iptables -L INPUT -n --line-numbers | head -12
