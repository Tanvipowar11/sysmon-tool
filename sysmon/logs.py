"""System log collection and pattern scanning (journald first, /var/log fallback)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .anomaly import CRITICAL, WARNING, Finding

FALLBACK_FILES = ["/var/log/messages", "/var/log/syslog", "/var/log/secure", "/var/log/auth.log"]


def _run(cmd: List[str], timeout: int = 30) -> Optional[str]:
    if not shutil.which(cmd[0]):
        return None
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, OSError):
        return None
    return res.stdout if res.returncode == 0 else None


def _tail(path: str, max_lines: int) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 2_000_000))  # read at most the last ~2 MB
            data = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None  # missing or permission denied (common for non-root)
    return "\n".join(data.splitlines()[-max_lines:])


def gather_sources(since: str, max_lines: int) -> Dict[str, str]:
    """Return {source_name: text} for whatever is readable on this host."""
    sources: Dict[str, str] = {}
    journal = _run(["journalctl", "--no-pager", "-p", "warning", "--since", since, "-n", str(max_lines)])
    if journal:
        sources["journal-warnings.log"] = journal
    kernel = _run(["journalctl", "--no-pager", "-k", "--since", since, "-n", str(max_lines)]) or \
        _run(["dmesg", "--time-format", "iso"]) or _run(["dmesg"])
    if kernel:
        sources["kernel.log"] = "\n".join(kernel.splitlines()[-max_lines:])
    if not journal:
        for path in FALLBACK_FILES:
            text = _tail(path, max_lines)
            if text:
                sources[os.path.basename(path) + ".log"] = text
    return sources


def scan_patterns(sources: Dict[str, str], patterns: Dict[str, Tuple[str, str]]) -> Dict[str, Dict[str, Any]]:
    compiled = {name: (re.compile(rx, re.I), sev) for name, (rx, sev) in patterns.items()}
    hits: Dict[str, Dict[str, Any]] = {}
    for src, text in sources.items():
        for line in text.splitlines():
            for name, (rx, sev) in compiled.items():
                if rx.search(line):
                    entry = hits.setdefault(name, {"count": 0, "severity": sev, "sample": line.strip()[:200]})
                    entry["count"] += 1
    return hits


def collect_logs(cfg: Dict[str, Any], out_dir: Optional[str] = None, archive: bool = True) -> Dict[str, Any]:
    """Collect logs, scan for known failure signatures, optionally write a tar.gz bundle."""
    lcfg = cfg["logs"]
    sources = gather_sources(lcfg["since"], lcfg["max_lines"])
    hits = scan_patterns(sources, {k: tuple(v) for k, v in lcfg["patterns"].items()})
    result: Dict[str, Any] = {"sources": sorted(sources), "matches": hits, "archive": None}

    if archive and sources:
        out_dir = out_dir or os.path.join(cfg["paths"]["state_dir"], "logs")
        os.makedirs(out_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        bundle = os.path.join(out_dir, f"logs-{stamp}.tar.gz")
        staging = os.path.join(out_dir, f".stage-{stamp}")
        os.makedirs(staging, exist_ok=True)
        try:
            for name, text in sources.items():
                with open(os.path.join(staging, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            with tarfile.open(bundle, "w:gz") as tar:
                tar.add(staging, arcname=f"logs-{stamp}")
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        result["archive"] = bundle
    return result


def log_findings(log_result: Dict[str, Any]) -> List[Finding]:
    out = []
    for name, m in log_result["matches"].items():
        sev = CRITICAL if m["severity"].upper() == "CRITICAL" else WARNING
        out.append(Finding(sev, f"log:{name}", f"{m['count']} log line(s) matched '{name}', e.g. {m['sample']}", m["count"]))
    return out
