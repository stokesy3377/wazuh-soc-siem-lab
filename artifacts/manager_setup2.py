#!/usr/bin/env python3
"""Rebuild manager AR config inside the FIRST <ossec_config> block (the one
analysisd reads), without duplicating the built-in firewall-drop command.
Run with sudo."""
import re, shutil, os

CONF = "/var/ossec/etc/ossec.conf"
BK = CONF + ".pre-soclab"
shutil.copy2(BK, CONF)
s = open(CONF).read()

# 1. whitelist trusted admin/manager IPs; do NOT whitelist 127.0.0.1
#    (the loopback ban is the controlled brute-force demo target)
s = s.replace("    <white_list>127.0.0.1</white_list>\n",
              "    <!-- 127.0.0.1 removed from whitelist to allow the loopback brute-force AR demo -->\n", 1)
for ip in ("172.31.44.68", "<ADMIN_PUBLIC_IP>"):
    s = s.replace("</global>", f"    <white_list>{ip}</white_list>\n  </global>", 1)

# 2. AR command (firewall-drop already defined by the default config)
cmd = """
  <!-- SOC lab: YARA scan on FIM events (agent-side script yara.sh) -->
  <command>
    <name>yara-scan</name>
    <executable>yara.sh</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>

"""
ars = """
  <!-- SOC lab: YARA scan for any FIM add/modify (incl. custom ransomware rules) -->
  <active-response>
    <command>yara-scan</command>
    <location>local</location>
    <rules_id>550,554,100500,100501,100502</rules_id>
  </active-response>

  <!-- SOC lab: auto-ban SSH brute-force sources for 10 minutes -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>5763</rules_id>
    <timeout>600</timeout>
  </active-response>
"""
i = s.find("</ossec_config>")          # first (and only parsed) block
s = s[:i] + cmd + ars + s[i:]
open(CONF, "w").write(s)
print("rewrote ossec.conf, AR placed in first block")
