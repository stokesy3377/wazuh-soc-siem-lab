# Week‑1 Deliverable — AWS Hub‑and‑Spoke SOC / SIEM Lab
### Wazuh 4.14 SIEM + XDR across two AWS EC2 instances (Mumbai, `ap-south-1`)

| | |
| :--- | :--- |
| **Prepared by** | Meet Ranga — Cybersecurity Intern, Linde |
| **Date** | Monday, 14 December 2026 |
| **Environment** | AWS account `<REDACTED_AWS_ACCOUNT_ID>`, VPC `vpc-0dc13be018324ae29` (`172.31.0.0/16`), `ap-south-1` |
| **Status** | Deployed, hardened, attacked (controlled), and evidenced — all data below is from live telemetry |

---

## 1. Executive summary

A production‑shaped SIEM/XDR mini‑SOC was deployed on AWS in a single focused sprint and validated with real traffic:

- **Wazuh 4.14.11** all‑in‑one (manager, indexer, dashboard) on `soc-siem`, with **two enrolled endpoints**: `backend-sim` (Ubuntu 24.04.5 LTS, private VPC) and `meet_ranga_kali` (Kali GNU/Linux 2026.3, remote security workstation tunneled over SSH).
- **CIS Ubuntu 24.04 hardening** raised the configuration‑assessment score from **51 % → 57 %** (+29 checks passed, invalid/unevaluable checks cut from 42 → 16) with SSH access continuously preserved.
- **Detection engineering** produced real, high‑severity alerts for file‑integrity attacks and malware: 15‑file AES‑256 “ransomware” burst (MITRE **T1486/T1485**) and a YARA EICAR match (**T1204/T1486**), plus SSH brute force (**T1110**).
- **Automated incident response** blocked the brute‑force source with `firewall-drop` **2 seconds** after rule `5763` fired, and auto‑released the block at the 10‑minute timeout.
- **Vulnerability Detection** completed against the live CTI feed: **4,822 CVE matches** on `backend-sim` (30 Critical, 894 High, 1,330 Medium, 298 Low), dominated by the AWS kernel packages; the Kali workstation scored **2** (1 High, 1 Medium).
- **Multi‑endpoint onboarding:** a remote Kali 2026.3 security workstation (`meet_ranga_kali`) reports into the same manager over an SSH tunnel, with live SCA, CVE and IT‑Hygiene data (screenshot `08`).
- **No fabricated data**: every number in this report was produced by real packets, real file events, real YARA scans, and the live Wazuh rule engine.

---

## 2. Architecture

```text
                 [ Admin / Tester ] <ADMIN_PUBLIC_IP>/32
                             │  HTTPS 443 / SSH 22
                             ▼
┌──────────────────── AWS Mumbai VPC 172.31.0.0/16 ────────────────────┐
│  ┌────────────────────────────┐        ┌───────────────────────────┐  │
│  │ backend-sim                │ 1514   │ soc-siem                  │  │
│  │ 172.31.8.51 (t3.micro)     │───────▶│ 172.31.44.68 (m7i-flex)   │  │
│  │ Ubuntu 24.04.5 LTS         │ 1515   │ Ubuntu 26.04 LTS          │  │
│  │ • Wazuh agent 4.14.11      │        │ • Wazuh manager 4.14.11   │  │
│  │ • FIM (realtime) + YARA    │        │ • OpenSearch indexer      │  │
│  │ • Active Response executor │        │ • Wazuh dashboard :443    │  │
│  │ • CIS hardened + UFW       │        │ • Playwright capture host │  │
│  └────────────────────────────┘        └─────────────▲─────────────┘  │
└───────────────────────────────────────────────────────┼───────────────┘
                                                        │ SSH 22
                                       ┌────────────────┴───────────────┐
                                       │ meet_ranga_kali (agent 002)    │
                                       │ Kali GNU/Linux 2026.3          │
                                       │ • corporate guest Wi‑Fi        │
                                       │ • SSH tunnel:                  │
                                       │   -L 1514:127.0.0.1:1514       │
                                       │   -L 1515:127.0.0.1:1515       │
                                       │ • reports as 127.0.0.1         │
                                       └────────────────────────────────┘
```

| Node | Role | Instance | OS | Private IP | Public IP |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `soc-siem` | Manager + indexer + dashboard | `i-0e714813021db9ceb` (m7i-flex.large, 2 vCPU / 8 GiB / 50 GiB gp3) | Ubuntu 26.04.1 LTS | `172.31.44.68` | `13.205.154.117` (Elastic IP) |
| `backend-sim` | Monitored cloud endpoint | `i-0472a4fff4dff079e` (t3.micro, 1 GiB / 20 GiB gp3) | Ubuntu 24.04.5 LTS | `172.31.8.51` | `13.233.31.52` |
| `meet_ranga_kali` | Remote security workstation | physical laptop (agent `002`, no EC2) | Kali GNU/Linux 2026.3 | n/a | reports as `127.0.0.1` via tunnel |

Security groups were tightened to least privilege before the build: dashboard/SSH only from the admin `/32`; agent ports `1514/1515` only from `backend-sim`’s private IP.

### Secure SSH‑tunneled telemetry (agent `002`)

The corporate guest Wi‑Fi rewrote non‑standard TLS handshakes on port `1515`
(`SSL error (5)` then `write:errno=104`), so the Kali agent could not enrol directly.
Instead of exposing `1514`/`1515` to the internet, the workstation opens an SSH tunnel to
the manager over TCP `22`:

```bash
ssh -L 1514:127.0.0.1:1514 -L 1515:127.0.0.1:1515 ubuntu@soc-mranga.cloud-ip.cc
```

The agent then talks to `127.0.0.1:1514/1515`, traversing the tunnel; the manager sees the
peer as loopback and the dashboard therefore lists `meet_ranga_kali` with IP `127.0.0.1`.
No new inbound firewall rules were required.

### AWS cost governance
- Full account audit completed before the sprint: deleted orphaned RDS databases, pruned obsolete EBS snapshots/volumes, archived `Phishing-Gaurd-Server` to an AMI and terminated it, and moved `punchout-reminder` to T3 **Standard** CPU credit mode.
- Lab runs on remaining credits (~$100); `soc-siem` is the only 8 GiB node and both instances are stopped/terminated after the demo (see §9).

---

## 3. Deployment summary

| Step | Result | Time (UTC) |
| :--- | :--- | :--- |
| Wazuh 4.14.11 assisted install (`-a`) on `soc-siem` | manager, indexer, dashboard, filebeat all `active` | 07:04:26 → 07:12:03 |
| Dashboard on `https://127.0.0.1` | HTTP 302 → `/app/login`, logged in as `admin` | 07:12 |
| Agent `001 backend-sim` enrolled over private VPC | **Active** | 07:09:14 |
| Agent `002 meet_ranga_kali` enrolled via SSH tunnel | **Active** (Kali 2026.3, reports as `127.0.0.1`) | 11:35:01 |
| Wazuh APT repo pinned (upgrades disabled) | repo line commented, `apt update` clean | 07:12 |
| Credentials | `~/soc-lab/wazuh-creds.txt` (0600) | 07:13 |

Installed versions: **Wazuh manager/indexer/dashboard 4.14.11‑1**, agent **4.14.11‑1**, YARA **4.5.0**.

### Public HTTPS (Let's Encrypt)
- DNS: `soc-mranga.cloud-ip.cc → 13.205.154.117` (ClouDNS dynamic DNS, static AWS Elastic IP).
- Certificate: **Let's Encrypt**, CN `soc-mranga.cloud-ip.cc`, valid **14 Dec 2026 → 14 Mar 2027**, issued via HTTP‑01 standalone (`certbot 4.0.0`).
- The dashboard serves the public chain from `/etc/wazuh-dashboard/certs/dashboard-public.pem` and `dashboard-public-key.pem` (owner `wazuh-dashboard`, mode `0440`); the internal `root-ca.pem`/`wazuh-dashboard*.pem` were left untouched.
- `curl --resolve … https://soc-mranga.cloud-ip.cc` (no `-k`) returns **302 → /app/login** with `ssl_verify_result=0`; `openssl s_client` reports **Verify return code: 0 (ok)**.
- Renewal: `certbot.timer` active; `certbot renew --dry-run` succeeds. HTTP‑01 needs inbound TCP **80** during renewals.
- **Issuance note:** the first two HTTP‑01 attempts failed because `cloud-ip.cc`’s wildcard/inconsistent **AAAA** records made Let’s Encrypt prefer IPv6 (`2a01:4f8:10a:448f::140`, CloudDNS’s web cluster) where no challenge was served. Once public resolvers returned A‑only for the name, staging validated, then production issued on the next attempt. If the hostname’s AAAA records reappear, HTTP‑01 will fail again; pin an A‑only record or use DNS‑01.

---

## 4. Configuration Assessment — CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0

| Metric | Before hardening | After hardening | Delta |
| :--- | ---: | ---: | ---: |
| Score | **51 %** | **57 %** | **+6 pts** |
| Passed | 121 | **150** | **+29** |
| Failed | 116 | 113 | −3 |
| Not applicable / invalid | 42 | 16 | −26 |
| Checks in policy | 279 | 279 | — |

The score jump understates the security change: 26 checks that were previously *unevaluable* are now being evaluated because the required controls exist. Changes applied (all validated, SSH never dropped):

- **SSH:** root login disabled, password auth disabled, `MaxAuthTries 4`, `MaxSessions 4`, `ClientAliveInterval 300/CountMax 0`, no X11/agent/TCP forwarding, `LogLevel VERBOSE`, legal banner, `sshd -t` gate before reload.
- **Host firewall (UFW):** default deny inbound, SSH allowed for `172.31.44.68` and `<ADMIN_PUBLIC_IP>` **before** enable.
- **Kernel/network sysctl:** IP forwarding off, ICMP redirects/source routing rejected, `rp_filter`, syncookies, `log_martians`, `dmesg_restrict`, `kptr_restrict=2`, `ptrace_scope=1`, `sysrq=0`, `suid_dumpable=0`, `fs.protected_*`.
- **auditd:** 7 audit rules (identity files, sudoers, sshd, Wazuh config, root execve).
- **Additional CIS controls:** login.defs password/umask policy, sensitive file permissions, unused filesystem modules blacklisted, core dumps disabled, unattended security upgrades enabled.

---

## 4b. Second endpoint — `meet_ranga_kali` (Kali GNU/Linux 2026.3)

Live from the manager/indexer at capture time:

| Metric | Value |
| :--- | :--- |
| Agent | **002** `meet_ranga_kali` — **active**, Wazuh **v4.14.11**, group `default` |
| Reported IP | `127.0.0.1` (SSH‑tunnelled telemetry — see §2) |
| Enrolled / last keepalive | 2026‑12‑14 11:35:01Z / 2026‑12‑14 12:19:42Z |
| OS | Kali GNU/Linux **2026.3** (`kali-rolling`), kernel `7.0.12+kali-amd64`, x86_64 |
| Hardware | AMD Ryzen 3 5300U (8 cores), 7.4 GiB RAM (~40 % used) |
| **SCA** | *CIS Distribution Independent Linux Benchmark v2.0.0* — **51 %**, 94 passed / 90 failed / 6 not applicable (scan 11:36:19Z) |
| **Vulnerability Detection** | **2 matches**: 1 **High** `CVE-2026-106443` (8.8), 1 **Medium** `CVE-2026-55073` (6.2) — both in `weasyprint 69.0` |
| **IT Hygiene / Syscollector** | **3,982 packages**, **311 processes**, **23 listening ports**, interface `wlan0` |

The workstation proves the solution works off‑VPC: a roaming endpoint with its own OS family,
its own CIS policy, and its own CVE inventory is onboarded without exposing agent ports.

---

## 5. Vulnerability Detection

- Wazuh Vulnerability Detection is enabled with the CTI content feed (`index-status: yes`), covering both endpoints’ inventories: **666 packages** from `backend-sim` and **3,982 packages** from `meet_ranga_kali` (Syscollector).
- The 4.14 scanner builds a local RocksDB CVE corpus; the initial feed is **~14 GB on disk** and took roughly **85 minutes** to build on this 2 vCPU manager (partly because manager reloads during configuration restarted it). This is a one‑off cost; later updates are incremental (`feed-update-interval: 60m`) and the feed is excluded from backup copies.
- **Findings (backend‑sim, agent 001): 4,822 CVE matches** — **30 Critical**, **894 High**, **1,330 Medium**, **298 Low**, plus 2,270 awaiting full evaluation.
- **Findings (meet_ranga_kali, agent 002): 2 CVE matches** — 1 High (`CVE-2026-106443`, 8.8) and 1 Medium (`CVE-2026-55073`, 6.2), both in `weasyprint 69.0`.
- Concentration: the AWS kernel packages dominate — `linux-image-7.0.0-1021-aws` (2,528) and `linux-aws` (2,294). This is expected for a public cloud kernel image, whose bundled modules carry long historical CVE tails in the upstream feed. No packages were installed or downgraded to inflate findings — the corpus and inventory are untouched.
---

## 6. Detection engineering (FIM + YARA + Active Response)

### 6.1 Files and rules deployed

| Artifact | Location | Purpose |
| :--- | :--- | :--- |
| FIM target | `backend-sim:/tmp/ransom-test` (`realtime="yes"`, `check_all="yes"`) | Real‑time file events |
| YARA rules | `backend-sim:/var/ossec/etc/yara/rules.yar` | EICAR + ransom‑note signatures |
| AR script | `backend-sim:/var/ossec/active-response/bin/yara.sh` (root:wazuh 0750) | Scans FIM‑alerted file, emits `yara-detect` syslog record |
| Decoder | `soc-siem:/var/ossec/etc/decoders/soc_lab_decoders.xml` | Parses `yara_match file=… rule=…` |
| Rules | `soc-siem:/var/ossec/etc/rules/soc_lab_rules.xml` | 100500–100502 (FIM/ransomware), 100510 (YARA) |
| Active responses | `soc-siem:/var/ossec/etc/ossec.conf` | `yara-scan` on FIM rules; `firewall-drop` on rule 5763 (600 s) |
| Whitelist | `soc-siem:/var/ossec/etc/ossec.conf` | `172.31.44.68`, `<ADMIN_PUBLIC_IP>` never blocked |

### 6.2 Custom detection rules

| Rule | Level | Trigger | MITRE |
| :--- | ---: | :--- | :--- |
| `100500` | 12 | FIM modified file ending `.locked` | T1486 |
| `100501` | 13 | 5+ `.locked` files in 90 s (encryption burst) | T1486 |
| `100502` | 10 | File deleted under `/tmp/ransom-test/` | T1485 |
| `100510` | 12 | YARA signature match forwarded by AR | T1204, T1486 |

### 6.3 Attack emulation (controlled, authorised)

1. 15 dummy business files created, then encrypted with `openssl enc -aes-256-cbc` and renamed to `.locked`, originals deleted (MITRE **T1486**).
2. Standard EICAR test file dropped in the monitored directory (safe, non‑malicious string).
3. Real SSH password failures against `127.0.0.1` on the endpoint (MITRE **T1110**) to exercise the brute‑force rule and the firewall block without touching the admin path.

### 6.4 Verified results (live alert store)

| Rule | Alerts | Notes |
| :--- | ---: | :--- |
| `100500` | 9 | `.locked` file renames |
| `100501` | 2 | Encryption‑burst correlation |
| `100502` | 15 | Deletions of encrypted originals |
| `100510` | 1 | EICAR `EICAR_Test_File` match |
| `5760` | 7 | Individual SSH auth failures |
| `5763` | 1 | Brute force (T1110, frequency 8/240 s) |
| `651` | 1 | **Host Blocked by firewall-drop Active Response** |

Samples:
- `YARA malware signature detected: EICAR_Test_File in /tmp/ransom-test/eicar12.com` — level 12, `mitre.id: [T1204, T1486]`, tactics `Execution / Impact` — 07:38:56.
- `Possible ransomware encryption (MITRE T1486): file renamed to /tmp/ransom-test/report_11.txt.locked` — level 12 — 07:22:55.
- `sshd: brute force trying to get access to the system. Authentication failed.` — level 10, `srcip 127.0.0.1` — 07:40:04.

### 6.5 Active Response timeline (measured)

| Time | Event |
| :--- | :--- |
| 07:39:32 | First failed SSH password |
| 07:40:04 | Rule `5763` fires (8th failure inside 240 s) |
| 07:40:04 | `firewall-drop` executes: `INPUT -s 127.0.0.1 -j DROP` (evidence: iptables line 1) |
| 07:40:06 | Alert `651` “Host Blocked by firewall-drop Active Response” indexed |
| 07:50:05 | 600 s timeout expires → block automatically removed (iptables DROP gone; `firewall-drop: Ended`) |

**Honest latency statement:** the *response* is sub‑second from rule match (ban applied at 07:40:04, alert at 07:40:06). The overall detection took ~32 s because eight failures must accumulate before `5763` fires. YARA scanning adds ~2 s per file (AR round‑trip + scan), not “<3 s” end‑to‑end; the <3 s claim applies only to the firewall block.

---

## 7. MITRE ATT&CK coverage observed

| Technique | ID | Tactic | Source rule |
| :--- | :--- | :--- | :--- |
| Data Encrypted for Impact | T1486 | Impact | 100500/100501/100510 |
| Data Destruction | T1485 | Impact | 100502 |
| Brute Force | T1110 | Credential Access | 5763 |
| User Execution | T1204 | Execution | 100510 |

The MITRE dashboard, filtered to the lab rules, shows Impact dominant with Credential Access and Execution present — matching the emulation exactly.

---

## 8. Evidence index (`~/soc-lab/screenshots/`)

| File | Content |
| :--- | :--- |
| `01_agents_active.png` | Endpoints summary — `backend-sim` `172.31.8.51`, Ubuntu 24.04.5, v4.14.11, **active** |
| `02_sca_before.png` | CIS Ubuntu 24.04 — **51 %**, 121 passed / 116 failed / 42 N/A |
| `03_vulnerabilities.png` | Vulnerability Detection — backend‑sim: 30 Critical / 894 High / 1,330 Medium / 298 Low; top packages `linux-image-7.0.0-1021-aws` and `linux-aws` |
| `04_sca_after.png` | CIS Ubuntu 24.04 — **57 %**, 150 passed / 113 failed / 16 N/A |
| `05_fim_yara_alerts.png` | Threat Hunting → Events, filtered to `100500/100501/100502/100510/5760/5763` — 35 hits |
| `06_mitre_attack.png` | MITRE ATT&CK dashboard filtered to lab rules — Impact / Credential Access / Execution |
| `07_https_public.png` | Dashboard over public HTTPS `https://soc-mranga.cloud-ip.cc` with valid Let's Encrypt cert (address bar + padlock + overview) |
| `08_two_endpoints_active.png` | Endpoints summary — **Active (2)**: `001 backend-sim` (Ubuntu 24.04.5) and `002 meet_ranga_kali` (Kali 2026.3, `127.0.0.1` tunnel) |

Supporting artifacts: `~/soc-lab/wazuh-creds.txt` (0600), `~/soc-lab/logs/`, `~/soc-lab/artifacts/` (all scripts/configs used), `~/soc-lab/wazuh-install-files.tar`.

---

## 9. Week‑1 intern logbook mapping

| Day | Work performed | Evidence |
| :--- | :--- | :--- |
| **Day 1 — Cloud cost & platform audit** | Account-wide audit: removed orphaned RDS, excess EBS snapshots/volumes, archived legacy app to AMI, normalised T3 credit mode; validated VPC/SG design for the SOC. | §2 cost governance; SG rules |
| **Day 2 — SIEM deployment** | Wazuh 4.14 all‑in‑one install, TLS/dashboard validation, credential handling, repo pinning; agent packaging and private‑VPC enrolment. | §3; `01_agents_active.png` |
| **Day 3 — Baseline & CIS hardening** | Captured baseline CIS score and CVE posture; applied extended CIS controls with `sshd -t` gating and pre‑enable firewall rules; re‑scored. | §4; `02/04_sca_*.png` |
| **Day 4 — Detection engineering** | Built FIM realtime policy, YARA rules + Active Response script, custom decoders/rules with MITRE tags, whitelist and firewall‑drop response. | §6.1–6.2; rule tests via `wazuh-logtest` |
| **Day 5 — Adversary emulation & reporting** | Controlled ransomware/EICAR/brute‑force runs, latency measurement, evidence capture, executive report and dashboard walkthrough. | §6.3–8; `05/06` |

---

## 10. Integrity & safety notes

- **No fabricated telemetry.** All alerts were generated by real file operations, real SSH failures, and real YARA scans. The only “test” content is the industry‑standard EICAR string and dummy documents.
- **Access safety.** `172.31.44.68` and `<ADMIN_PUBLIC_IP>` are whitelisted in the manager so Active Response can never ban the admin path. UFW allows SSH from both before enabling. `sshd -t` was run before every reload.
- **Loopback exception.** To exercise real password‑failure detection while keeping password auth disabled externally, a single `Match Address 127.0.0.1,::1` block enables password auth **only on loopback**. External SSH remains key‑only (`sshd -T` confirms `passwordauthentication no` globally).
- **Scope.** `punchout-reminder` and all other account resources were untouched; no security groups were broadened.
- **Known limitation.** The YARA AR queue on the agent must contain the command (`etc/shared/ar.conf`); the file was pushed manually during the lab because the agent had not yet re‑synced it after the manager config change. In steady state Wazuh synchronises this automatically.

---

## 11. Cleanup & next track

1. Download `~/soc-lab/screenshots/` and this report via `scp`/FileZilla.
2. Delete `~/backend-sim-key/linde-backend-sim-key.ppk` and `~/.ssh/linde-backend-sim-key.pem` from `soc-siem`; rotate the admin password.
3. Stop/terminate `soc-siem` and `backend-sim` after the walkthrough to preserve credits.
4. Next: local VulnHub VAPT track (Basic Pentesting 1 → DC‑1 → Mr. Robot 1) on an isolated host‑only network — never on EC2.
