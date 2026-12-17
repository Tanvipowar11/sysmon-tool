"""Command-line interface: check | report | logs | history."""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .anomaly import evaluate, exit_code, load_history, overall_status, record_history
from .collectors import collect_snapshot
from .config import load_config
from .logs import collect_logs, log_findings
from .report import prune_reports, render_json, render_markdown, write_report


def _gather(cfg, with_logs: bool, record: bool):
    snap = collect_snapshot(cfg["interval"])
    history = load_history(cfg["paths"]["state_dir"]) if cfg["history"]["enabled"] else None
    findings = evaluate(snap, cfg, history)
    logs = None
    if with_logs:
        logs = collect_logs(cfg)
        findings += log_findings(logs)
        findings.sort(key=lambda f: {"CRITICAL": 0, "WARNING": 1, "OK": 2}[f.severity])
    if record and cfg["history"]["enabled"]:
        record_history(cfg["paths"]["state_dir"], snap, cfg["history"]["max_samples"])
    return snap, findings, logs


def cmd_check(args, cfg) -> int:
    snap, findings, logs = _gather(cfg, args.logs, record=not args.no_history)
    if args.json:
        print(render_json(snap, findings, logs))
    else:
        c, m = snap["cpu"], snap["memory"]
        print(f"{overall_status(findings)}: {snap['hostname']} cpu={c['percent']}% mem={m['used_percent']}% "
              f"load={c['load1']}/{c['load5']}/{c['load15']} procs={snap['processes']['total']}")
        for f in findings:
            print(f"  [{f.severity}] {f.metric}: {f.message}")
    return exit_code(findings)


def cmd_report(args, cfg) -> int:
    snap, findings, logs = _gather(cfg, args.logs, record=not args.no_history)
    content = (render_json if args.format == "json" else render_markdown)(snap, findings, logs)
    if args.stdout:
        print(content)
    else:
        path = write_report(content, args.output_dir or cfg["paths"]["report_dir"], args.format)
        print(f"report written: {path}")
        if args.keep:
            prune_reports(args.output_dir or cfg["paths"]["report_dir"], args.keep)
    return exit_code(findings)


def cmd_logs(args, cfg) -> int:
    if args.since:
        cfg["logs"]["since"] = args.since
    if args.max_lines:
        cfg["logs"]["max_lines"] = args.max_lines
    result = collect_logs(cfg, out_dir=args.out_dir)
    print(f"sources: {', '.join(result['sources']) or 'none readable (try running as root)'}")
    for name, m in result["matches"].items():
        print(f"  [{m['severity']}] {name}: {m['count']} match(es)")
    if result["archive"]:
        print(f"archive: {result['archive']}")
    return exit_code(log_findings(result))


def cmd_history(args, cfg) -> int:
    for row in load_history(cfg["paths"]["state_dir"])[-args.n:]:
        print(f"{row['ts']}  cpu={row['cpu']:5.1f}%  mem={row['memory']:5.1f}%")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sysmon", description="Linux system monitoring and automation tool")
    p.add_argument("--version", action="version", version=f"sysmon {__version__}")
    p.add_argument("-c", "--config", help="path to JSON config (default: $SYSMON_CONFIG or /etc/sysmon/config.json)")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="sample metrics and detect abnormal usage (exit 0/1/2 = OK/WARNING/CRITICAL)")
    c.add_argument("--json", action="store_true")
    c.add_argument("--logs", action="store_true", help="also scan system logs for failure signatures")
    c.add_argument("--no-history", action="store_true", help="do not record this sample")
    c.set_defaults(func=cmd_check)

    r = sub.add_parser("report", help="generate a report file")
    r.add_argument("--format", choices=["markdown", "json"], default="markdown")
    r.add_argument("--output-dir")
    r.add_argument("--stdout", action="store_true", help="print instead of writing a file")
    r.add_argument("--logs", action="store_true")
    r.add_argument("--keep", type=int, default=30, help="keep only the newest N reports (0 = keep all)")
    r.add_argument("--no-history", action="store_true")
    r.set_defaults(func=cmd_report)

    lg = sub.add_parser("logs", help="collect system logs into a tar.gz and scan them")
    lg.add_argument("--since", help='e.g. "2 hours ago"')
    lg.add_argument("--max-lines", type=int)
    lg.add_argument("--out-dir")
    lg.set_defaults(func=cmd_logs)

    h = sub.add_parser("history", help="show recorded CPU/memory samples")
    h.add_argument("-n", type=int, default=20)
    h.set_defaults(func=cmd_history)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"sysmon: cannot load config: {exc}", file=sys.stderr)
        return 3
    try:
        return args.func(args, cfg)
    except BrokenPipeError:  # e.g. `sysmon report --stdout | head`
        return 0
