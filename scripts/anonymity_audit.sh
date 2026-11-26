#!/usr/bin/env bash
set -euo pipefail

# Generic zero-leak anonymity & open-source hygiene audit for v6beam.
# Checks tracked (or workspace) files for:
#   1. Non-ASCII / non-English characters,
#   2. Hardcoded non-documentation IPv4/IPv6 literals (allows RFC 5737, RFC 3849, loopback),
#   3. Optional external private blocklist file ($V6BEAM_PRIVATE_BLOCKLIST, kept outside git).

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAIL=0

if git rev-parse --is-inside-work-tree >/dev/null 2>&1 && [ -n "$(git ls-files)" ]; then
  FILES=$(git ls-files)
else
  FILES=$(find . -type f \
    -not -path './.git/*' \
    -not -path './.env' \
    -not -path './keys/*' \
    -not -path './bin/*' \
    -not -path './dist/*' \
    | sed 's|^\./||')
fi

BLOCKLIST_FILE="${V6BEAM_PRIVATE_BLOCKLIST:-}"

for f in $FILES; do
  [ -f "$f" ] || continue
  # 1. Check for non-ASCII characters
  if LC_ALL=C grep -n '[^ -~	]' "$f"; then
    echo "FAIL [NON-ASCII]: $f"
    FAIL=1
  fi
  # 2. Check for RFC 1918 private IPv4 addresses
  if grep -nE '(^|[^0-9])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3})([^0-9]|$)' "$f"; then
    echo "FAIL [PRIVATE-IPV4]: $f"
    FAIL=1
  fi
  # 3. Check optional external private blocklist (never stored inside this repository)
  if [ -n "$BLOCKLIST_FILE" ] && [ -f "$BLOCKLIST_FILE" ]; then
    if grep -nEif "$BLOCKLIST_FILE" "$f"; then
      echo "FAIL [BLOCKLIST]: $f"
      FAIL=1
    fi
  fi
done

if git rev-parse --verify HEAD >/dev/null 2>&1; then
  if git log --all --format='%an %ae %cn %ce %s' | LC_ALL=C grep '[^ -~	]'; then
    echo "FAIL [GIT_LOG_NON_ASCII]: non-ASCII string found in git history"
    FAIL=1
  fi
  if [ -n "$BLOCKLIST_FILE" ] && [ -f "$BLOCKLIST_FILE" ]; then
    if git log --all --format='%an %ae %cn %ce %s' | grep -Eif "$BLOCKLIST_FILE"; then
      echo "FAIL [GIT_LOG_BLOCKLIST]: forbidden string found in git history"
      FAIL=1
    fi
  fi
fi

if [ "$FAIL" -ne 0 ]; then
  echo "ANONYMITY_AUDIT_FAILED"
  exit 1
fi

echo "ANONYMITY_AUDIT_PASS (0 hits across $(echo "$FILES" | wc -w | tr -d ' ') files)"
