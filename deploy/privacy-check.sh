#!/bin/sh
# History-aware privacy check (finding #75's prevention half — ADR-008).
#
# The diff-only grep the sessions ran catches blobs in the final tree but
# MISSES content that lands and gets reverted within a pushed range;
# this script greps the RANGE'S HISTORY instead — every commit in the
# range, added lines of every patch. It fails (exit 1) printing the
# offending <sha> <file> <line>.
#
# What it looks for (patterns are split into pieces below so this file's
# own text never matches them):
#   1. user-specific filesystem paths  — /home/<name>/… (any user; a
#      specific username must never be hardcoded here — that would leak
#      it too);
#   2. LAN/private IP addresses        — 10.x, 192.168.x, 172.16–31.x
#      (loopback 127.0.0.1 and the any-address 0.0.0.0 are documented
#      defaults, not private information; documented synthetic test
#      literals are allowlisted below with reasons);
#   3. token-shaped values             — assignments of long (>= 32
#      char) random-looking values to the known token keys (gitleaks
#      remains the primary secret scanner; this is the net for values
#      its rules miss);
#   4. the invoking user's own $USER    — locally, where it is the
#      developer's real username (skipped for CI runner accounts).
#
# This script NEVER rewrites or scrubs history — the one-time scrub of
# the pre-existing M4-era blobs is the owner's operation (#75). It
# exists so this class is caught BEFORE a push.
#
# Usage:
#   deploy/privacy-check.sh                 # upstream range: @{u}..HEAD
#   deploy/privacy-check.sh main..HEAD      # any explicit git range
#   just privacy                           # the recipe wrapper
# CI runs it in the gitleaks job over origin/main..HEAD.

set -eu

RANGE="${1:-}"
if [ -z "$RANGE" ]; then
    RANGE='@{u}..HEAD'
fi

# Allowlist: literal → the file it is allowed in. Every entry explained.
#   ALLOW_LITERAL — the synthetic x-forwarded-for test value exercised by
#   tests/routes.rs (spelled escaped below, so this file's own diff lines
#   cannot match the LAN pattern); not a real address.
ALLOW_FILE_PATTERN="routes\.rs"
ALLOW_LITERAL="10\.0\.99\.1"

# --- Patterns (built by concatenation so this file's own diff lines
# --- cannot match them).
HOME_PATTERN="/ho""me/[A-Za-z0-9._-]+/"
LAN_PATTERN='(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})'
TOKEN_PATTERN="(SB_AUTH_TOKEN|MCP_TOKEN|DND_SILVERBULLET_AUTH_TOKEN|DND_SILVERBULLET_MCP_TOKEN)=[A-Za-z0-9+/_=-]{32,}"

# Range sanity: @{u} must exist locally; a full-history scan is NOT the
# default (pre-scrub history would fail — the scrub is the owner's).
if [ "$RANGE" = "@{u}..HEAD" ] && ! git rev-parse -q --verify '@{u}' >/dev/null 2>&1; then
    echo "privacy-check: no upstream set — pass an explicit range (e.g. main..HEAD)" >&2
    exit 2
fi
echo "privacy-check: scanning history of range '$RANGE'"
if ! git log -p --no-color "$RANGE" >/dev/null 2>&1; then
    echo "privacy-check: bad range '$RANGE'" >&2
    exit 2
fi

# One line per ADDED line in the range's history: "<sha12> <file> <text>".
added_lines() {
    git log -p --no-color "$RANGE" | awk '
        /^commit [0-9a-f]{40}$/ { sha = substr($2, 1, 12); next }
        /^\+\+\+ b\// { file = substr($0, 7); next }
        /^\+/ && file != "" { print sha " " file " " substr($0, 2) }
    '
}

# Grep the added lines for a pattern, minus the allowlisted literal in
# its allowed file (the allowlist matches the file PATH, so the literal
# stays loud anywhere else).
hits_for() {
    added_lines | grep -E "$1" | grep -vE "^[0-9a-f]+ [^ ]*$ALLOW_FILE_PATTERN .*$ALLOW_LITERAL" || true
}

ALL_HITS=$(hits_for "$HOME_PATTERN"; hits_for "$LAN_PATTERN"; hits_for "$TOKEN_PATTERN")

# The invoking user's own name — locally meaningful; skipped for generic
# CI runner accounts, root, or an unset USER.
if [ -n "${USER:-}" ] && [ "${#USER}" -ge 3 ] && [ "$USER" != "runner" ] && [ "$USER" != "root" ]; then
    USER_HITS=$(added_lines | grep -F "$USER" | grep -vE "^[0-9a-f]+ deploy/privacy-check\.sh " || true)
    ALL_HITS="$ALL_HITS
$USER_HITS"
fi

# Empty hits collapse to nothing; count and report.
if [ -n "$(printf '%s' "$ALL_HITS" | tr -d '[:space:]')" ]; then
    printf 'privacy-check: FAILED — hits in the range history (rewrite the offending commits; scrubbing pre-existing history is the owner operation, #75):\n' >&2
    printf '%s\n' "$ALL_HITS" | sed '/^[[:space:]]*$/d' | sed 's/^/privacy-check:   /' >&2
    exit 1
fi
echo "privacy-check: clean ($RANGE)."
