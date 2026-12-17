"""Configuration loading: built-in defaults merged with an optional JSON file."""
from __future__ import annotations

import copy
import json
import os
from typing import Any, Dict, Optional

DEFAULTS: Dict[str, Any] = {
    "interval": 1.0,  # seconds between the two samples used for CPU deltas
    "thresholds": {
        "cpu": {"warn": 80.0, "crit": 95.0},
        "memory": {"warn": 85.0, "crit": 95.0},
        "swap": {"warn": 50.0, "crit": 80.0},
        "disk": {"warn": 85.0, "crit": 95.0},
        "inode": {"warn": 85.0, "crit": 95.0},
        "load_per_core": {"warn": 1.5, "crit": 3.0},
        "zombies": {"warn": 5, "crit": 20},
    },
    "history": {
        "enabled": True,
        "max_samples": 1000,
        "min_samples": 12,   # need this many samples before statistical checks run
        "z_threshold": 3.0,  # standard deviations above the mean
        "min_value": 30.0,   # ignore spikes below this absolute percentage
    },
    "logs": {
        "since": "1 hour ago",
        "max_lines": 500,
        # pattern name -> [regex, severity when matched]
        "patterns": {
            "oom_kill": ["Out of memory|oom-killer|Killed process", "CRITICAL"],
            "fs_error": ["EXT4-fs error|XFS .*(error|corruption)|Remounting filesystem read-only", "CRITICAL"],
            "io_error": ["I/O error|blk_update_request", "WARNING"],
            "segfault": ["segfault", "WARNING"],
            "selinux_denial": ["avc:\\s+denied", "WARNING"],
            "service_failed": ["Failed with result|Failed to start", "WARNING"],
            "auth_failure": ["authentication failure|Failed password", "WARNING"],
        },
    },
    "paths": {"state_dir": None, "report_dir": None},
}


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def find_config(explicit: Optional[str] = None) -> Optional[str]:
    candidates = [explicit, os.environ.get("SYSMON_CONFIG"), "/etc/sysmon/config.json"]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    cfg = copy.deepcopy(DEFAULTS)
    found = find_config(path)
    if path and not found:
        raise FileNotFoundError(f"config file not found: {path}")
    if found:
        with open(found, encoding="utf-8") as fh:
            cfg = _merge(cfg, json.load(fh))
    state = cfg["paths"]["state_dir"] or os.environ.get("SYSMON_STATE_DIR") or os.path.expanduser("~/.local/state/sysmon")
    cfg["paths"]["state_dir"] = state
    cfg["paths"]["report_dir"] = cfg["paths"]["report_dir"] or os.path.join(state, "reports")
    return cfg
