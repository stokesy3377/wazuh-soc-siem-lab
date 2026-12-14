#!/bin/bash
# backend-sim endpoint configuration: FIM target dir, YARA + AR script, tooling.
# Run as root (piped over ssh).
set -uo pipefail
echo "=== agent setup $(date -Is) ==="

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq yara sshpass jq python3 >/dev/null 2>&1
echo "[+] yara $(yara --version), sshpass installed"

# ---- YARA rules ----
mkdir -p /var/ossec/etc/yara
cp /tmp/rules.yar /var/ossec/etc/yara/rules.yar
chown -R root:wazuh /var/ossec/etc/yara
chmod 640 /var/ossec/etc/yara/rules.yar
yara -w /var/ossec/etc/yara/rules.yar /dev/null && echo "[+] YARA ruleset compiles"

# ---- Active Response script ----
cp /tmp/yara.sh /var/ossec/active-response/bin/yara.sh
chown root:wazuh /var/ossec/active-response/bin/yara.sh
chmod 750 /var/ossec/active-response/bin/yara.sh
echo "[+] yara.sh installed"

# ---- FIM: monitor /tmp/ransom-test in realtime ----
python3 - <<'PY'
import re
p = '/var/ossec/etc/ossec.conf'
s = open(p).read()
if '/tmp/ransom-test' in s:
    print('[=] FIM dir already present')
else:
    m = re.search(r'^[ \t]*<syscheck>(.*?)^[ \t]*</syscheck>', s, re.S | re.M)
    if not m:
        raise SystemExit('no syscheck block found')
    block = m.group(1)
    if '<disabled>' in block:
        block = re.sub(r'<disabled>\s*\w+\s*</disabled>', '<disabled>no</disabled>', block, count=1)
    else:
        block = '\n    <disabled>no</disabled>' + block
    block = block.rstrip('\n') + '\n    <directories realtime="yes" check_all="yes">/tmp/ransom-test</directories>\n  '
    s = s[:m.start(1)] + block + s[m.end(1):]
    open(p, 'w').write(s)
    print('[+] FIM directory /tmp/ransom-test added (realtime)')
PY

mkdir -p /tmp/ransom-test
chmod 755 /tmp/ransom-test

systemctl restart wazuh-agent
sleep 5
systemctl is-active wazuh-agent
echo "=== agent setup done ==="
