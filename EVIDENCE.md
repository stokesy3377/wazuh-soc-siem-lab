# Evidence appendix — live alert excerpts

Captured from `wazuh-alerts-*` on `soc-siem` (indexer `https://127.0.0.1:9200`) after the controlled
adversary emulation. Timestamps are UTC.

## 1. YARA malware detection (EICAR)

```
rule.id  : 100510
time     : 2026-12-14T07:38:56.220+0000
level    : 12
rule     : YARA malware signature detected: EICAR_Test_File in /tmp/ransom-test/eicar12.com
mitre    : T1204 (User Execution / Execution), T1486 (Data Encrypted for Impact / Impact)
source   : agent 001 backend-sim, decoder yara-detect (syslog tagged yara-detect)
```

Agent-side AR log:

```
2026-12-14T07:38:54+00:00 input={"version":1,...,"alert":{"rule":{"id":"554",...},"syscheck":{"path":"/tmp/ransom-test/eicar12.com"}}}
2026-12-14T07:38:54+00:00 MATCH file=/tmp/ransom-test/eicar12.com rule=EICAR_Test_File
```

## 2. Simulated ransomware encryption burst (T1486 / T1485)

```
rule.id  : 100500  level 12  file renamed to /tmp/ransom-test/report_11.txt.locked     07:22:55.525
rule.id  : 100501  level 13  5+ .locked files within 90 s                             07:22:55.483
rule.id  : 100502  level 10  deleted /tmp/ransom-test/report_14.txt                   07:22:56.548
```

## 3. SSH brute force + automated block (T1110)

```
rule.id  : 5760  level 5   sshd: authentication failed.      srcip 127.0.0.1   07:39:32 … 07:40:00
rule.id  : 5763  level 10  sshd: brute force trying to get access (freq 8/240 s)   07:40:04.227
rule.id  : 651   level 3   Host Blocked by firewall-drop Active Response           07:40:06.264
```

Agent-side firewall evidence (during the 600 s window):

```
$ sudo iptables -L INPUT -n
Chain INPUT (policy DROP)
target     prot opt source        destination
DROP       all  --  127.0.0.1     0.0.0.0/0        # inserted by firewall-drop
```

Agent-side active-response log:

```
2026/12/14 07:40:04 active-response/bin/firewall-drop: {"version":1,...,"rule":{"id":"5763","mitre":{"id":["T1110"],...}},...}
2026/12/14 07:40:04 active-response/bin/firewall-drop: Ended
```

## 4. Rule/decoder validation (`wazuh-logtest`)

```
$ echo 'Dec 14 07:20:00 backend-sim yara-detect: yara_match file=/tmp/ransom-test/eicar.com rule=EICAR_Test_File' \
    | sudo /var/ossec/bin/wazuh-logtest

**Phase 2: Completed decoding.
    name: 'yara-detect'
    file: '/tmp/ransom-test/eicar.com'
    rule: 'EICAR_Test_File'

**Phase 3: Completed filtering (rules).
    id: '100510'
    level: '12'
    description: 'YARA malware signature detected: EICAR_Test_File in /tmp/ransom-test/eicar.com'
    mitre.id: '['T1204', 'T1486']'
    mitre.tactic: '['Execution', 'Impact']'
    mitre.technique: '['User Execution', 'Data Encrypted for Impact']'
```

## 5. Configuration Assessment (SCA API)

```
score 51 -> 57   pass 121 -> 150   fail 116 -> 113   invalid 42 -> 16
policy  CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0
scan    2026-12-14T07:13:04  (before)
scan    2026-12-14T07:21:24  (after)
```

## 5b. Vulnerability Detection (indexer)

```
index    wazuh-states-vulnerabilities-soc-siem
agent    backend-sim (001), Ubuntu 24.04.5 LTS
matches  4,822
  Critical 30 | High 894 | Medium 1,330 | Low 298 | Pending 2,270
top pkg  linux-image-7.0.0-1021-aws (2,528), linux-aws (2,294)
feed     ~14 GB RocksDB corpus built in ~85 min on 2 vCPU
```

## 5c. Public HTTPS (Let's Encrypt)

```
$ getent hosts soc-mranga.cloud-ip.cc
13.201.15.97    soc-mranga.cloud-ip.cc

$ curl -I --resolve soc-mranga.cloud-ip.cc:443:127.0.0.1 https://soc-mranga.cloud-ip.cc
HTTP/1.1 302 Found
location: /app/login?
osd-name: soc-siem

$ curl -o /dev/null -w '%{ssl_verify_result} %{http_code}\n' \
    --resolve soc-mranga.cloud-ip.cc:443:127.0.0.1 https://soc-mranga.cloud-ip.cc/
0 302

$ openssl s_client -connect 127.0.0.1:443 -servername soc-mranga.cloud-ip.cc -verify_return_error
subject=CN=soc-mranga.cloud-ip.cc
issuer=C=US, O=Let's Encrypt, CN=YE1
notBefore=Dec 14 09:25:21 2026 GMT
notAfter=Mar 14 09:25:20 2027 GMT
Verify return code: 0 (ok)

$ sudo certbot renew --dry-run
Congratulations, all simulated renewals succeeded
```

## 6. Reproduce

```bash
# On soc-siem
cd ~/soc-lab
.venv/bin/python artifacts/shot.py --password "$(python3 -c "import re;print(re.search(r\"indexer_username: 'admin'\n\s*indexer_password: '([^']+)'\",open('wazuh-creds.txt').read()).group(1))")" \
  --url /app/endpoints-summary --out screenshots/01_agents_active.png

# On backend-sim (via ssh)
sudo bash /tmp/harden.sh        # CIS hardening
bash /tmp/attack.sh             # EICAR + AES-256 burst in /tmp/ransom-test
bash /tmp/bruteforce.sh         # real failed SSH logins to 127.0.0.1
```
