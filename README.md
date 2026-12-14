# soc-lab workspace

Everything used to build, harden, attack and document the AWS Wazuh 4.14 lab.

```
~/soc-lab/
├── LAB_REPORT.md              # executive deliverable (start here)
├── EVIDENCE.md                # raw alert excerpts + timings
├── README.md                  # this file
├── wazuh-creds.txt            # admin/API credentials (0600)
├── wazuh-install.sh           # Wazuh 4.14.11 assisted installer
├── wazuh-install-files.tar    # generated certs/keys/passwords
├── .venv/                     # Playwright + Chromium capture env
├── .auth.json                 # dashboard session state (transient)
├── screenshots/               # 01..06 evidence captures (1920x1080)
├── logs/                      # wazuh-install.log
└── artifacts/
    ├── shot.py                # Playwright dashboard screenshot helper
    ├── harden.sh              # extended CIS hardening (backend-sim)
    ├── agent_setup.sh         # FIM/YARA/AR endpoint setup (backend-sim)
    ├── attack.sh              # EICAR + AES-256 burst (backend-sim)
    ├── bruteforce.sh          # real loopback SSH failures (backend-sim)
    ├── yara.sh                # Active Response scanner (agent)
    ├── rules.yar              # YARA rules (EICAR + ransom note)
    ├── soc_lab_rules.xml      # custom rules 100500-100510 (manager)
    ├── soc_lab_decoders.xml   # yara-detect decoder (manager)
    ├── manager_setup.py       # first-pass AR config (superseded)
    └── manager_setup2.py      # final AR config in first ossec_config block
```

## Rebuild order

1. **soc-siem**: `sudo bash wazuh-install.sh -a`; extract `admin` password from
   `wazuh-install-files.tar`.
2. **backend-sim**: install agent 4.14.11 with `WAZUH_MANAGER=172.31.44.68`,
   `WAZUH_AGENT_NAME=backend-sim`; run `agent_setup.sh`.
3. **soc-siem**: copy the decoder/rule XML, run `manager_setup2.py`,
   `wazuh-analysisd -t`, restart manager.
4. **backend-sim**: `harden.sh` → SCA before/after; `attack.sh`; `bruteforce.sh`.
5. **soc-siem**: `.venv/bin/python artifacts/shot.py --url ... --out ...`.

## Gotchas discovered (worth knowing for the write-up)

- `active-response` blocks must live in the first `<ossec_config>` block, and the
  canonical config needs `<disabled>no</disabled>`.
- AR scripts must not read stdin with `cat` — use `read -r [-t N]`, because execd
  keeps the pipe open and the command will hang the AR worker.
- The agent only executes AR commands listed in its own
  `/var/ossec/etc/shared/ar.conf`; push/force a sync before testing.
- Agent `systemd` unit is installed disabled; `systemctl enable --now wazuh-agent`.
- Ubuntu 26.04 is supported by the 4.14 installer (verified in its distro list).
- Vulnerability feed is ~14 GB and takes ~85 min to unpack on 2 vCPU; don't restart the manager
  mid-download.
- Remove `127.0.0.1` from `<white_list>` if you want to demo a loopback ban.
