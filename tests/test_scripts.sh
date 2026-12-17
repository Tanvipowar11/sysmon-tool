#!/usr/bin/env bash
# Shell-level tests: syntax, usage errors, cron entry generation, and a real cron-wrapper run.
set -euo pipefail
cd "$(dirname "$0")/.."
pass() { echo "ok - $1"; }

for f in scripts/*.sh; do bash -n "$f"; done
pass "scripts parse"

if scripts/sysmon-cron.sh bogus 2>/dev/null; then echo "FAIL: bogus mode accepted"; exit 1; fi
pass "invalid mode rejected"

out="$(scripts/install_cron.sh install --dry-run)"
grep -q '\*/5 \* \* \* \* .*sysmon-cron.sh check' <<<"$out"
grep -q 'BEGIN sysmon' <<<"$out"
pass "cron entries generated"

SYSMON_STATE_DIR="$(mktemp -d)"
export SYSMON_STATE_DIR
trap 'rm -rf "$SYSMON_STATE_DIR"' EXIT
rc=0; scripts/sysmon-cron.sh check || rc=$?
[[ $rc -le 2 ]]
grep -q '\[check\]' "$SYSMON_STATE_DIR/cron.log"
pass "cron wrapper runs and logs (rc=$rc)"
