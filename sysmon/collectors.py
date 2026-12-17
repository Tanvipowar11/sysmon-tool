"""Metric collectors. Everything is read straight from /proc and statvfs, so
there are no third-party dependencies (important on minimal RHEL installs).
The `proc` argument exists so tests can point at a fake /proc tree."""
from __future__ import annotations

import os
import pwd
import socket
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

SKIP_FSTYPES = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "securityfs",
    "debugfs", "tracefs", "configfs", "fusectl", "mqueue", "hugetlbfs", "pstore",
    "bpf", "autofs", "binfmt_misc", "rpc_pipefs", "nsfs", "squashfs", "iso9660", "efivarfs",
    "fuse.gvfsd-fuse", "fuse.portal", "fuse.lxcfs", "rootfs",
}
SKIP_MOUNT_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/containers", "/snap")
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
PAGE_KB = (os.sysconf("SC_PAGE_SIZE") // 1024) if hasattr(os, "sysconf") else 4


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


# ---------------------------------------------------------------- CPU
def read_cpu_times(proc: str = "/proc") -> Tuple[int, int, int]:
    """Return (total_jiffies, idle_jiffies, cores) from /proc/stat."""
    total = idle = cores = 0
    for line in _read(f"{proc}/stat").splitlines():
        if line.startswith("cpu "):
            vals = [int(x) for x in line.split()[1:]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)  # idle + iowait
            total = sum(vals[:8])  # guest time is already inside user/nice
        elif line.startswith("cpu") and line[3:4].isdigit():
            cores += 1
    return total, idle, max(cores, 1)


def read_loadavg(proc: str = "/proc") -> Tuple[float, float, float]:
    parts = _read(f"{proc}/loadavg").split()
    return float(parts[0]), float(parts[1]), float(parts[2])


# ------------------------------------------------------------- memory
def memory_usage(proc: str = "/proc") -> Dict[str, Any]:
    info: Dict[str, int] = {}
    for line in _read(f"{proc}/meminfo").splitlines():
        key, _, rest = line.partition(":")
        if rest.split():
            info[key] = int(rest.split()[0])
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0) + info.get("Buffers", 0) + info.get("Cached", 0))
    swap_total = info.get("SwapTotal", 0)
    swap_used = swap_total - info.get("SwapFree", 0)
    return {
        "total_kb": total,
        "available_kb": avail,
        "used_percent": round(100.0 * (total - avail) / total, 1) if total else 0.0,
        "swap_total_kb": swap_total,
        "swap_used_percent": round(100.0 * swap_used / swap_total, 1) if swap_total else 0.0,
    }


# --------------------------------------------------------------- disk
def _unescape_mount(path: str) -> str:
    return path.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")


def disk_usage(mounts_file: str = "/proc/mounts") -> List[Dict[str, Any]]:
    """Per-filesystem block and inode usage, computed the same way `df` does.

    Skips pseudo and read-only filesystems (a full read-only image is normal, not an
    incident) and collapses mounts that are really the same filesystem (bind mounts,
    WSL's repeated drive mounts), keeping the shortest mount path.
    """
    candidates = []
    for line in _read(mounts_file).splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        device, mount, fstype = parts[0], _unescape_mount(parts[1]), parts[2]
        options = parts[3].split(",") if len(parts) > 3 else []
        if fstype in SKIP_FSTYPES or "ro" in options:
            continue
        if any(mount == p or mount.startswith(p + "/") for p in SKIP_MOUNT_PREFIXES):
            continue
        try:
            st = os.statvfs(mount)
        except OSError:
            continue
        if st.f_blocks == 0:
            continue
        candidates.append((mount, device, fstype, st))

    results, seen = [], set()
    for mount, device, fstype, st in sorted(candidates, key=lambda c: (len(c[0]), c[0])):
        identity = (fstype, st.f_blocks, st.f_bfree, st.f_bavail)
        if identity in seen:
            continue
        seen.add(identity)
        used = (st.f_blocks - st.f_bfree) * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        inode_pct = 0.0
        if st.f_files > 0 and 0 <= st.f_ffree <= st.f_files:  # some filesystems (9p, fuse) report junk
            inode_pct = 100.0 * (st.f_files - st.f_ffree) / st.f_files
        results.append({
            "mount": mount,
            "device": device,
            "fstype": fstype,
            "total_gb": round(st.f_blocks * st.f_frsize / 1024 ** 3, 2),
            "used_percent": round(100.0 * used / (used + avail), 1) if (used + avail) else 0.0,
            "inode_used_percent": round(inode_pct, 1),
        })
    return results


# ---------------------------------------------------------- processes
def process_snapshot(proc: str = "/proc") -> Dict[int, Dict[str, Any]]:
    """pid -> {name, state, ticks (utime+stime), rss_kb, user}."""
    procs: Dict[int, Dict[str, Any]] = {}
    for entry in os.listdir(proc):
        if not entry.isdigit():
            continue
        try:
            raw = _read(f"{proc}/{entry}/stat")
            # comm is in parentheses and may itself contain spaces or ')'
            lpar, rpar = raw.find("("), raw.rfind(")")
            name = raw[lpar + 1:rpar]
            fields = raw[rpar + 2:].split()
            uid = os.stat(f"{proc}/{entry}").st_uid
            try:
                user = pwd.getpwuid(uid).pw_name
            except KeyError:
                user = str(uid)
            procs[int(entry)] = {
                "pid": int(entry),
                "name": name,
                "state": fields[0],
                "ticks": int(fields[11]) + int(fields[12]),
                "rss_kb": int(fields[21]) * PAGE_KB,
                "user": user,
            }
        except (OSError, IndexError, ValueError):
            continue  # process exited mid-scan or unreadable
    return procs


def summarize_processes(before: Dict[int, Dict[str, Any]], after: Dict[int, Dict[str, Any]],
                        total_delta: int, cores: int, top_n: int = 5) -> Dict[str, Any]:
    rows = []
    for pid, p in after.items():
        prev = before.get(pid)
        cpu = 0.0
        if prev and total_delta > 0:
            cpu = max(0.0, 100.0 * (p["ticks"] - prev["ticks"]) / total_delta * cores)
        rows.append({**p, "cpu_percent": round(cpu, 1)})
    return {
        "total": len(rows),
        "zombies": sum(1 for r in rows if r["state"] == "Z"),
        "top_cpu": [_slim(r) for r in sorted(rows, key=lambda r: r["cpu_percent"], reverse=True)[:top_n]],
        "top_mem": [_slim(r) for r in sorted(rows, key=lambda r: r["rss_kb"], reverse=True)[:top_n]],
    }


def _slim(row: Dict[str, Any]) -> Dict[str, Any]:
    return {k: row[k] for k in ("pid", "name", "user", "cpu_percent", "rss_kb")}


# ----------------------------------------------------------- snapshot
def collect_snapshot(interval: float = 1.0, proc: str = "/proc", mounts_file: Optional[str] = None,
                     sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    """Take one full sample. CPU and per-process CPU are measured across `interval`."""
    total0, idle0, cores = read_cpu_times(proc)
    procs0 = process_snapshot(proc)
    sleep(interval)
    total1, idle1, cores = read_cpu_times(proc)
    procs1 = process_snapshot(proc)

    dtotal, didle = total1 - total0, idle1 - idle0
    cpu_pct = max(0.0, min(100.0, 100.0 * (1 - didle / dtotal))) if dtotal > 0 else 0.0
    l1, l5, l15 = read_loadavg(proc)

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hostname": socket.gethostname(),
        "cpu": {"percent": round(cpu_pct, 1), "cores": cores, "load1": l1, "load5": l5, "load15": l15},
        "memory": memory_usage(proc),
        "disks": disk_usage(mounts_file or f"{proc}/mounts"),
        "processes": summarize_processes(procs0, procs1, dtotal, cores),
    }
