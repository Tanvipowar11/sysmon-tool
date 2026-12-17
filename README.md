# sysmon: Linux System Monitoring and Automation Tool

![CI](https://github.com/Tanvipowar11/sysmon-tool/actions/workflows/ci.yml/badge.svg)

![CI](https://github.com/Tanvipowar11/sysmon-tool/actions/workflows/ci.yml/badge.svg)

A dependency-free (stdlib only) Python tool plus shell automation for watching the health of a Linux host:
CPU, memory, disk, processes, logs, anomaly detection, reports, and cron scheduling, all covered by CI.

Works on RHEL / CentOS Stream / Fedora (Python 3.9+) and other Linux distributions.

## Quick start

```bash
git clone <your-repo> && cd sysmon-tool
python3 -m sysmon check                 # one-line health summary, exit code 0/1/2
python3 -m sysmon check --json          # machine-readable
python3 -m sysmon report --logs         # Markdown report incl. log scan -> ~/.local/state/sysmon/reports/
python3 -m sysmon logs --since "2 hours ago"   # tar.gz bundle of journal/kernel logs + pattern scan
python3 -m sysmon history -n 10         # recorded CPU/memory samples
pip install .                           # optional: installs a `sysmon` command
```

## Features

| Requirement | Where | How |
|---|---|---|
| CPU and memory | `collectors.py` | Two `/proc/stat` samples give real utilization; `/proc/meminfo` `MemAvailable` gives accurate memory use (not inflated by cache); swap and load average too |
| Disk and processes | `collectors.py` | `statvfs` block + inode usage per real filesystem (same math as `df`); `/proc/<pid>` scan for top CPU/memory consumers and zombies |
| System logs | `logs.py` | `journalctl` (warnings + kernel), falling back to `/var/log/messages`, `secure`, `dmesg`; bundled into a `tar.gz` |
| Abnormal usage | `anomaly.py` | Static warn/crit thresholds **and** a per-host baseline check (z-score over recorded history); log signatures for OOM kills, filesystem errors, I/O errors, SELinux denials, failed units, segfaults |
| Reports | `report.py` | Markdown or JSON, timestamped, automatically rotated |
| Cron | `scripts/` | Overlap-safe wrapper (`flock`), log rotation, idempotent installer |
| GitHub Actions | `.github/workflows/ci.yml` | pytest on Python 3.9/3.11/3.12, shell tests, ruff + ShellCheck, and a **Red Hat UBI 9** container job |

### Exit codes (Nagios-style)
`0` OK, `1` WARNING, `2` CRITICAL, `3` bad config. This lets cron, scripts, and monitoring systems react without parsing output.

## Scheduling with cron

```bash
scripts/install_cron.sh install --dry-run   # preview
scripts/install_cron.sh install             # */5 check, 05:55 log bundle, 06:00 report
scripts/install_cron.sh show
scripts/install_cron.sh uninstall
```

When a scheduled `check` sees WARNING/CRITICAL, the wrapper also writes a full report with a log scan and sends a line to the
system journal via `logger -t sysmon`, so existing alerting on the journal picks it up.

## Configuration

Copy `config/sysmon.json` to `/etc/sysmon/config.json` (or set `SYSMON_CONFIG`, or pass `-c`). Anything omitted uses the defaults in
`sysmon/config.py`. Thresholds, baseline sensitivity, and log patterns are all adjustable. State lives in `$SYSMON_STATE_DIR`
(default `~/.local/state/sysmon`; use `/var/lib/sysmon` for a root install).

## Development

```bash
pip install pytest ruff
make test     # pytest + shell tests
make lint     # ruff + shellcheck
```

Collectors take a `proc=` path, so tests run against a fake `/proc` tree and are deterministic on any machine.

## How this maps to sustaining engineering

Sustaining engineers keep shipped products healthy: triaging customer cases, finding root cause, and verifying fixes don't regress.

- **Triage and diagnostics:** `report --logs` captures, in one file, the state a support engineer asks for first (load, memory pressure,
  full filesystems, runaway or zombie processes, recent OOM kills, SELinux denials, failed units).
- **Log analysis:** signature-based scanning of journald and kernel logs mirrors the way recurring bugs are recognised across cases.
- **Reproducibility:** deterministic fake-`/proc` fixtures turn "it happened on a customer box" into a repeatable test.
- **Quality gates:** CI across multiple Python versions, including RHEL 9's system Python 3.9 and a UBI 9 container, shows
  attention to backward compatibility and the supported-platform matrix.
- **Operational safety:** read-only collection, no third-party dependencies (nothing extra to vet or install on locked-down hosts), atomic
  state writes, overlap locking, bounded log reads, and graceful handling of permission errors for non-root users.
- **Automation:** cron + exit codes + journal integration let it slot into existing operational tooling.

## Ideas to extend it

systemd timer units as an alternative to cron; Prometheus textfile-collector output; email/webhook alerts; per-process
memory-growth (leak) detection; `rpm -qa` / `dnf updateinfo` snapshot in reports; auditing `systemctl --failed`.
