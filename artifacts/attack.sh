#!/bin/bash
# Phase 7 attack emulation - runs ON backend-sim.
# 1) EICAR drop (YARA signature)  2) simulated ransomware encryption burst (T1486)
set -uo pipefail
DIR=/tmp/ransom-test
echo "=== attack emulation $(date -Is) ==="
mkdir -p "$DIR"
rm -f "$DIR"/* 2>/dev/null

# 15 dummy business documents
for i in $(seq -w 1 15); do
  printf 'CONFIDENTIAL - Quarterly forecast batch %s\n%s\n' "$i" "$(head -c 200 /dev/urandom | base64 | tr -d '\n')" > "$DIR/report_$i.txt"
done
echo "[+] 15 dummy files created: $(ls "$DIR" | wc -l)"

# Standard, harmless EICAR antivirus test string
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$DIR/eicar.com"
echo "[+] EICAR test file written"
sleep 4

# Rapid AES-256 encryption burst + extension change + deletion of originals
count=0
for f in "$DIR"/report_*.txt; do
  [ -f "$f" ] || continue
  openssl enc -aes-256-cbc -salt -pbkdf2 -iter 10000 \
    -pass pass:'LabRansom2026!' -in "$f" -out "$f.locked" 2>/dev/null
  rm -f "$f"
  count=$((count+1))
done
echo "[+] encrypted $count files -> .locked (originals removed)"
ls -1 "$DIR" | head -20
echo "=== attack emulation complete $(date -Is) ==="
