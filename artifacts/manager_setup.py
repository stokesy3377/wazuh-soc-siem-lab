#!/usr/bin/env python3
"""Idempotently configure the Wazuh manager on soc-siem for the SOC lab:
   - white_list for admin/manager IPs
   - YARA Active Response (FIM rules 550/554)
   - firewall-drop Active Response (SSH brute force rule 5763)
Run with sudo.
"""
import re, sys, shutil, os

CONF = "/var/ossec/etc/ossec.conf"
backup = CONF + ".pre-soclab"
if not os.path.exists(backup):
    shutil.copy2(CONF, backup)

s = open(CONF).read()

# ---- 1. white_list inside <global> ----
for ip in ("172.31.44.68", "<ADMIN_PUBLIC_IP>"):
    if f"<white_list>{ip}</white_list>" not in s:
        s = s.replace("</global>", f"    <white_list>{ip}</white_list>\n  </global>", 1)

# ---- 2. active response commands ----
cmd_block = """
  <!-- SOC lab: YARA scan on FIM events (agent-side script yara.sh) -->
  <command>
    <name>yara-scan</name>
    <executable>yara.sh</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>

  <!-- SOC lab: automated IP ban for SSH brute force -->
  <command>
    <name>firewall-drop</name>
    <executable>firewall-drop</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>
"""
ar_block = """
  <!-- SOC lab: scan added/modified files with YARA -->
  <active-response>
    <command>yara-scan</command>
    <location>local</location>
    <rules_id>550,554</rules_id>
  </active-response>

  <!-- SOC lab: auto-ban SSH brute-force sources for 10 minutes -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>5763</rules_id>
    <timeout>600</timeout>
  </active-response>
"""
if "<name>yara-scan</name>" not in s:
    idx = s.rfind("</ossec_config>")
    s = s[:idx] + cmd_block + ar_block + s[idx:]

open(CONF, "w").write(s)
print("ossec.conf updated")
