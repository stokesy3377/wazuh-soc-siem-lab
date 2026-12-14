#!/bin/bash
# Wazuh Active Response: scan a FIM-alerted file with YARA and emit a syslog
# record (tag "yara-detect") that the manager decodes into rule 100510.
# Deployed on backend-sim at /var/ossec/active-response/bin/yara.sh
# Installed root:wazuh 0750.

LOG=/var/ossec/logs/yara-ar.log
YARA=/usr/bin/yara
RULES=/var/ossec/etc/yara/rules.yar

IFS= read -r -t 2 INPUT || true
echo "$(date -Is) input=$INPUT" >> "$LOG" 2>/dev/null

FILE=$(printf '%s' "$INPUT" | python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
    a = d.get("parameters", {}).get("alert", {})
    print(a.get("syscheck", {}).get("path") or a.get("data", {}).get("file") or "")
except Exception:
    print("")
' 2>/dev/null)

[ -z "$FILE" ] && exit 0
[ ! -f "$FILE" ] && exit 0

OUT=$("$YARA" -w -r "$RULES" "$FILE" 2>/dev/null | head -1)
if [ -n "$OUT" ]; then
    RULE=$(printf '%s' "$OUT" | awk '{print $1}')
    logger -t yara-detect -p auth.warning "yara_match file=$FILE rule=$RULE"
    echo "$(date -Is) MATCH file=$FILE rule=$RULE" >> "$LOG"
fi
exit 0
