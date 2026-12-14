#!/bin/bash
# Extended CIS Ubuntu 24.04 hardening for backend-sim (Wazuh monitored endpoint).
# Safety: validates sshd config before reload, allows SSH before enabling UFW,
# never removes key-based access for 172.31.44.68 / <ADMIN_PUBLIC_IP>.
set -uo pipefail
LOG=/home/ubuntu/cis-hardening.log
exec > >(tee -a "$LOG") 2>&1
echo "=== CIS hardening start $(date -Is) ==="

sudo mkdir -p /root/cis-backup
sudo tar czf "/root/cis-backup/pre-hardening-$(date +%s).tgz" \
  /etc/ssh /etc/sysctl.conf /etc/sysctl.d /etc/login.defs /etc/issue /etc/issue.net \
  /etc/crontab /etc/pam.d /var/ossec/etc 2>/dev/null || true
echo "[+] backups written to /root/cis-backup"

# ---------- 1. SSH ----------
sudo tee /etc/ssh/sshd_config.d/99-cis-hardening.conf >/dev/null <<'EOF'
# CIS Ubuntu 24.04 - SSH hardening (Wazuh lab)
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 4
MaxSessions 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 0
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
HostbasedAuthentication no
IgnoreRhosts yes
LogLevel VERBOSE
Banner /etc/issue.net
UsePAM yes
EOF
if sudo sshd -t; then
  sudo systemctl reload ssh
  echo "[+] sshd config validated (sshd -t) and reloaded"
else
  echo "[!] sshd -t FAILED - removing file to preserve access"
  sudo rm -f /etc/ssh/sshd_config.d/99-cis-hardening.conf
  exit 1
fi

# ---------- 2. Host firewall ----------
export DEBIAN_FRONTEND=noninteractive
sudo apt-get install -y -qq ufw >/dev/null 2>&1 || true
sudo ufw --force reset >/dev/null
sudo ufw default deny incoming >/dev/null
sudo ufw default allow outgoing >/dev/null
sudo ufw allow 22/tcp >/dev/null
sudo ufw allow from 172.31.44.68 to any port 22 proto tcp >/dev/null
sudo ufw allow from <ADMIN_PUBLIC_IP> to any port 22 proto tcp >/dev/null
sudo ufw --force enable >/dev/null
echo "[+] ufw enabled:"; sudo ufw status verbose | head -12

# ---------- 3. Kernel / network sysctl ----------
sudo tee /etc/sysctl.d/99-cis.conf >/dev/null <<'EOF'
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.secure_redirects = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1
kernel.sysrq = 0
kernel.core_uses_pid = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF
sudo sysctl --system >/dev/null 2>&1 && echo "[+] sysctl --system applied"

# ---------- 4. Banners ----------
BANNER='Authorized uses only. All activity may be monitored and reported.\nDisconnect IMMEDIATELY if you are not an authorized user.'
printf "$BANNER\n" | sudo tee /etc/issue >/dev/null
printf "$BANNER\n" | sudo tee /etc/issue.net >/dev/null
sudo chmod 644 /etc/issue /etc/issue.net
echo "[+] login banners set"

# ---------- 5. Password / umask policy ----------
sudo sed -i -E 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/; s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/; s/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/; s/^UMASK.*/UMASK           027/; s/^ENCRYPT_METHOD.*/ENCRYPT_METHOD SHA512/' /etc/login.defs
echo "[+] /etc/login.defs hardened"

# ---------- 6. File permissions ----------
sudo chmod 644 /etc/passwd /etc/group
sudo chmod 640 /etc/shadow /etc/gshadow
sudo chmod 600 /etc/ssh/sshd_config /etc/crontab
sudo chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly
sudo chown root:root /etc/crontab
echo "[+] sensitive file permissions tightened"

# ---------- 7. auditd ----------
sudo apt-get install -y -qq auditd audispd-plugins >/dev/null 2>&1 || true
sudo tee /etc/audit/rules.d/99-cis.rules >/dev/null <<'EOF'
-D
-b 8192
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/ssh/sshd_config -p wa -k sshd
-w /var/ossec/etc -p wa -k wazuh_config
-a always,exit -F arch=b64 -S execve -F euid=0 -k root_exec
EOF
sudo augenrules --load >/dev/null 2>&1 || true
sudo systemctl enable --now auditd >/dev/null 2>&1 || true
echo "[+] auditd rules loaded: $(sudo auditctl -l | wc -l) rules"

# ---------- 8. Disable unused filesystems ----------
sudo tee /etc/modprobe.d/99-cis-blacklist.conf >/dev/null <<'EOF'
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install squashfs /bin/true
install udf /bin/true
install usb-storage /bin/true
EOF
echo "[+] unused filesystem modules disabled"

# ---------- 9. Core dumps / crash collection ----------
echo "*     hard   core    0" | sudo tee /etc/security/limits.d/99-cis.conf >/dev/null
echo "[+] core dumps disabled"

# ---------- 10. Unattended security upgrades ----------
sudo apt-get install -y -qq unattended-upgrades >/dev/null 2>&1 || true
sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
echo "[+] unattended-upgrades enabled"

# ---------- 11. Restart Wazuh agent to force fresh SCA / syscollector ----------
sudo systemctl restart wazuh-agent && echo "[+] wazuh-agent restarted (fresh SCA scan triggered)"
echo "=== CIS hardening complete $(date -Is) ==="
