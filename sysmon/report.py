"""Report rendering (Markdown or JSON) and file output."""
from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from .anomaly import Finding, overall_status


def _mb(kb: int) -> str:
    return f"{kb / 1024:.0f} MiB"


def render_markdown(snap: Dict[str, Any], findings: List[Finding], logs: Optional[Dict[str, Any]] = None) -> str:
    cpu, mem, procs = snap["cpu"], snap["memory"], snap["processes"]
    out = [
        f"# System Report: {snap['hostname']}",
        "",
        f"- **Generated:** {snap['timestamp']}",
        f"- **Overall status:** **{overall_status(findings)}**",
        "",
        "## Findings",
        "",
    ]
    out += [f"- **{f.severity}** `{f.metric}`: {f.message}" for f in findings] or ["No abnormal usage detected."]
    out += [
        "",
        "## CPU",
        "",
        f"- Utilization: {cpu['percent']}% across {cpu['cores']} core(s)",
        f"- Load average (1/5/15 min): {cpu['load1']} / {cpu['load5']} / {cpu['load15']}",
        "",
        "## Memory",
        "",
        f"- Used: {mem['used_percent']}% ({_mb(mem['total_kb'] - mem['available_kb'])} of {_mb(mem['total_kb'])})",
        f"- Swap used: {mem['swap_used_percent']}% of {_mb(mem['swap_total_kb'])}",
        "",
        "## Disk",
        "",
        "| Mount | Device | Type | Size (GiB) | Used % | Inodes % |",
        "|---|---|---|---|---|---|",
    ]
    out += [f"| {d['mount']} | {d['device']} | {d['fstype']} | {d['total_gb']} | {d['used_percent']} | {d['inode_used_percent']} |"
            for d in snap["disks"]]
    out += ["", "## Processes", "", f"- Total: {procs['total']}, zombies: {procs['zombies']}", "",
            "**Top by CPU**", "", "| PID | Name | User | CPU % |", "|---|---|---|---|"]
    out += [f"| {p['pid']} | {p['name']} | {p['user']} | {p['cpu_percent']} |" for p in procs["top_cpu"]]
    out += ["", "**Top by memory**", "", "| PID | Name | User | RSS |", "|---|---|---|---|"]
    out += [f"| {p['pid']} | {p['name']} | {p['user']} | {_mb(p['rss_kb'])} |" for p in procs["top_mem"]]
    if logs is not None:
        out += ["", "## Logs", ""]
        out.append(f"- Sources read: {', '.join(logs['sources']) or 'none (insufficient permissions?)'}")
        if logs.get("archive"):
            out.append(f"- Archive: `{logs['archive']}`")
        out += [f"- `{n}`: {m['count']} match(es), e.g. `{m['sample']}`" for n, m in logs["matches"].items()]
        if not logs["matches"]:
            out.append("- No known failure signatures found.")
    return "\n".join(out) + "\n"


def render_json(snap: Dict[str, Any], findings: List[Finding], logs: Optional[Dict[str, Any]] = None) -> str:
    return json.dumps({"status": overall_status(findings), "snapshot": snap,
                       "findings": [f.to_dict() for f in findings], "logs": logs}, indent=2)


def write_report(content: str, report_dir: str, fmt: str = "markdown") -> str:
    os.makedirs(report_dir, exist_ok=True)
    ext = "json" if fmt == "json" else "md"
    path = os.path.join(report_dir, f"report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.{ext}")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def prune_reports(report_dir: str, keep: int) -> int:
    """Delete the oldest reports beyond `keep`; returns how many were removed."""
    if not os.path.isdir(report_dir):
        return 0
    files = sorted(f for f in os.listdir(report_dir) if f.startswith("report-"))
    stale = files[:-keep] if keep > 0 else files
    for f in stale:
        os.remove(os.path.join(report_dir, f))
    return len(stale)
