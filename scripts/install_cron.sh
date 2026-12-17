#!/usr/bin/env bash
# Install, remove, or show sysmon's cron schedule. Idempotent: re-running replaces the old entries.
#   ./install_cron.sh install [--dry-run]
#   ./install_cron.sh uninstall
#   ./install_cron.sh show
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRON_SH="$SCRIPT_DIR/sysmon-cron.sh"
BEGIN="# BEGIN sysmon (managed)"
END="# END sysmon (managed)"

current() { crontab -l 2>/dev/null || true; }
strip()   { current | sed "/^$BEGIN\$/,/^$END\$/d"; }

block() {
    cat <<CRON
$BEGIN
*/5 * * * * $CRON_SH check
55 5 * * * $CRON_SH logs
0 6 * * * $CRON_SH report
$END
CRON
}

case "${1:-}" in
    install)
        new="$(strip; block)"
        if [[ "${2:-}" == "--dry-run" ]]; then
            echo "$new"
        else
            echo "$new" | crontab -
            echo "sysmon cron entries installed:"; block
        fi
        ;;
    uninstall)
        strip | crontab -
        echo "sysmon cron entries removed."
        ;;
    show)
        current | sed -n "/^$BEGIN\$/,/^$END\$/p"
        ;;
    *)
        echo "usage: $0 {install [--dry-run]|uninstall|show}" >&2
        exit 64
        ;;
esac
