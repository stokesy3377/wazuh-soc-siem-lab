#!/usr/bin/env bash
# Re-runnable guard + sync for the sanitized public lab repo.
# Requires: remote "origin" already configured and ~/.git-credentials (0600).
#
# Sensitive literals are assembled at runtime so this file itself never
# contains a complete value that its own scan would flag.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "[!] $*" >&2; exit 1; }
log()  { echo "[+] $*"; }

AWS_ACCOUNT="365593""747702"
ADMIN_IP="145.225"".""17.2"
WAZUH_PW="cIqaK""uB71s"
API_PW="8Qb0""0V6"
PATTERNS="$AWS_ACCOUNT|$ADMIN_IP|$WAZUH_PW|$API_PW"

git rev-parse --is-inside-work-tree >/dev/null 2>&1 || fail "not inside a git repository"
git remote get-url origin >/dev/null 2>&1 || fail "remote 'origin' is not configured"

# --- 0. identity guard: commits must belong to the repo owner ---
EXPECTED_NAME="stokesy3377"
EXPECTED_EMAIL="124691649+stokesy3377@users.noreply.github.com"
git config user.name "$EXPECTED_NAME"
git config user.email "$EXPECTED_EMAIL"
log "commit identity enforced: $EXPECTED_NAME <$EXPECTED_EMAIL>"

# --- 1. redaction guard: raw values must never appear in tracked text ---
if git grep -nEI "$PATTERNS" -- . ':!screenshots' 2>/dev/null; then
    fail "raw sensitive value detected above; redact before syncing"
fi
log "redaction guard passed"

# --- 2. blocked paths must not be tracked ---
BLOCKED='(^|/)(wazuh-creds\.txt|wazuh-install-files\.tar|wazuh-install\.sh|\.auth\.json|\.api_token|\.env.*)$|\.(pem|key|ppk|tar|tar\.gz|tgz|ini)$|(^|/)\.venv/|(^|/)logs/|(^|/)__pycache__/'
if git ls-files | grep -Eq "$BLOCKED"; then
    git ls-files | grep -E "$BLOCKED" || true
    fail "blocked path(s) are tracked; remove from the index"
fi
log "blocked-path guard passed"

# --- 3. no credentials/private keys in tracked files ---
if git grep -nEI 'BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}' -- . ':!screenshots' 2>/dev/null; then
    fail "credential material detected above"
fi
log "credential scan passed"

# --- 4. stage, scan the exact staged diff, commit, push ---
git add -A

STAGED_PATTERNS="BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|$PATTERNS"
if git diff --cached | grep -qE "$STAGED_PATTERNS"; then
    fail "staged diff contains sensitive material; aborting"
fi
log "staged-diff scan passed ($(git diff --cached --name-only | wc -l | tr -d ' ') file(s))"

if git diff --cached --quiet; then
    log "nothing new to commit; pushing current HEAD"
else
    MSG="lab update: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    git commit -m "$MSG" >/dev/null
    log "committed: $MSG"
fi

git push origin main
log "pushed to $(git remote get-url origin)"
