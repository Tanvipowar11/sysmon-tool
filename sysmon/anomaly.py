"""Abnormal-usage detection: static thresholds plus a rolling statistical check."""
from __future__ import annotations

import json
import os
import statistics
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional

OK, WARNING, CRITICAL = "OK", "WARNING", "CRITICAL"
RANK = {OK: 0, WARNING: 1, CRITICAL: 2}


@dataclass
class Finding:
    severity: str
    metric: str
    message: str
    value: Optional[float] = None
    threshold: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def overall_status(findings: List[Finding]) -> str:
    return max((f.severity for f in findings), key=lambda s: RANK[s], default=OK)


def exit_code(findings: List[Finding]) -> int:
    """Nagios-style: 0 OK, 1 WARNING, 2 CRITICAL. Lets cron/monitoring react to the result."""
    return RANK[overall_status(findings)]


def _check(metric: str, label: str, value: float, limits: Dict[str, float], unit: str = "%") -> Optional[Finding]:
    if value >= limits["crit"]:
        return Finding(CRITICAL, metric, f"{label} is {value:g}{unit} (critical >= {limits['crit']:g}{unit})", value, limits["crit"])
    if value >= limits["warn"]:
        return Finding(WARNING, metric, f"{label} is {value:g}{unit} (warning >= {limits['warn']:g}{unit})", value, limits["warn"])
    return None


def evaluate_thresholds(snap: Dict[str, Any], th: Dict[str, Any]) -> List[Finding]:
    checks = [
        _check("cpu", "CPU utilization", snap["cpu"]["percent"], th["cpu"]),
        _check("memory", "Memory utilization", snap["memory"]["used_percent"], th["memory"]),
        _check("load", "Load average (1m) per core",
               round(snap["cpu"]["load1"] / snap["cpu"]["cores"], 2), th["load_per_core"], unit=""),
        _check("zombies", "Zombie process count", snap["processes"]["zombies"], th["zombies"], unit=""),
    ]
    if snap["memory"]["swap_total_kb"]:
        checks.append(_check("swap", "Swap utilization", snap["memory"]["swap_used_percent"], th["swap"]))
    for d in snap["disks"]:
        checks.append(_check(f"disk:{d['mount']}", f"Disk {d['mount']}", d["used_percent"], th["disk"]))
        checks.append(_check(f"inode:{d['mount']}", f"Inodes on {d['mount']}", d["inode_used_percent"], th["inode"]))
    return [c for c in checks if c]


# ------------------------------------------------------------ history
def history_path(state_dir: str) -> str:
    return os.path.join(state_dir, "history.jsonl")


def load_history(state_dir: str) -> List[Dict[str, Any]]:
    path = history_path(state_dir)
    rows: List[Dict[str, Any]] = []
    if not os.path.isfile(path):
        return rows
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue  # tolerate a torn write from an interrupted cron run
    return rows


def record_history(state_dir: str, snap: Dict[str, Any], max_samples: int) -> None:
    os.makedirs(state_dir, exist_ok=True)
    rows = load_history(state_dir)
    rows.append({"ts": snap["timestamp"], "cpu": snap["cpu"]["percent"], "memory": snap["memory"]["used_percent"]})
    rows = rows[-max_samples:]
    tmp = history_path(state_dir) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in rows))
    os.replace(tmp, history_path(state_dir))  # atomic


def evaluate_history(snap: Dict[str, Any], history: List[Dict[str, Any]], cfg: Dict[str, Any]) -> List[Finding]:
    """Flag values far above this host's own baseline, even if under the static thresholds."""
    if len(history) < cfg["min_samples"]:
        return []
    findings = []
    for metric, value in (("cpu", snap["cpu"]["percent"]), ("memory", snap["memory"]["used_percent"])):
        series = [h[metric] for h in history if metric in h]
        if len(series) < cfg["min_samples"]:
            continue
        mean = statistics.fmean(series)
        std = max(statistics.pstdev(series), 2.0)  # floor avoids false alarms on very flat series
        z = (value - mean) / std
        if z >= cfg["z_threshold"] and value >= cfg["min_value"]:
            findings.append(Finding(
                WARNING, f"{metric}_baseline",
                f"{metric} at {value:g}% is {z:.1f} sigma above its baseline of {mean:.1f}%", value, round(mean, 1)))
    return findings


def evaluate(snap: Dict[str, Any], cfg: Dict[str, Any], history: Optional[List[Dict[str, Any]]] = None) -> List[Finding]:
    findings = evaluate_thresholds(snap, cfg["thresholds"])
    if history is not None and cfg["history"]["enabled"]:
        findings += evaluate_history(snap, history, cfg["history"])
    return sorted(findings, key=lambda f: -RANK[f.severity])
