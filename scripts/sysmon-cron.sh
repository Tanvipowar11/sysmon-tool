#!/usr/bin/env bash
# Cron entry point for sysmon.
#   sysmon-cron.sh check    - quick health check; on WARNING/CRITICAL also writes a report + log bundle
#   sysmon-cron.sh report   - full report (with log scan), rotates old reports
#   sysmon-cron.sh logs     - collect and archive system logs
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PYTHON="${PYTHON:-python3}"
STATE_DIR="${SYSMON_STATE_DIR:-$HOME/.local/state/sysmon}"
LOG_FILE="$STATE_DIR/cron.log"
MODE="${1:-check}"

export PYTHONPATH="$PROJECT_DIR${PYTHONPATH:+:$PYTHONPATH}"
export SYSMON_STATE_DIR="$STATE_DIR"
mkdir -p "$STATE_DIR"

log() { printf '%s [%s] %s\n' "$(date '+%F %T')" "$MODE" "$*" >>"$LOG_FILE"; }
sysmon() { "$PYTHON" -m sysmon "$@"; }

# Never let two runs of the same mode overlap (a slow host must not pile up cron jobs).
if command -v flock >/dev/null 2>&1; then
    exec 9>"$STATE_DIR/.lock-$MODE"
    flock -n 9 || { log "previous run still active, skipping"; exit 0; }
fi

# Rotate the cron log at ~1 MB.
if [[ -f "$LOG_FILE" ]] && [[ "$(stat -c %s "$LOG_FILE")" -gt 1048576 ]]; then
    mv -f "$LOG_FILE" "$LOG_FILE.1"
fi

case "$MODE" in
    check)
        rc=0
        out="$(sysmon check 2>&1)" || rc=$?
        log "$(head -n1 <<<"$out") (rc=$rc)"
        if (( rc > 0 )); then
            # Surface it in the system journal so existing alerting can pick it up.
            command -v logger >/dev/null 2>&1 && logger -t sysmon -p user.warning "$(head -n1 <<<"$out")"
            sysmon report --logs --no-history >>"$LOG_FILE" 2>&1 || true
        fi
        exit "$rc"
        ;;
    report)
        rc=0
        sysmon report --logs --no-history --keep 30 >>"$LOG_FILE" 2>&1 || rc=$?
        log "daily report finished (rc=$rc)"
        # A non-zero code only means findings exist, which the report already records.
        exit 0
        ;;
    logs)
        sysmon logs >>"$LOG_FILE" 2>&1 || true
        # Delete log bundles older than 14 days.
        find "$STATE_DIR/logs" -maxdepth 1 -name "logs-*.tar.gz" -mtime +14 -delete 2>/dev/null || true
        log "log collection finished"
        ;;
    *)
        echo "usage: $0 {check|report|logs}" >&2
        exit 64
        ;;
esac
