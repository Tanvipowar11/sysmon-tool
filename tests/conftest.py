import os

import pytest

PAGE_KB = os.sysconf("SC_PAGE_SIZE") // 1024


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def stat_text(user, idle):
    cpu = f"{user} 0 0 {idle} 0 0 0 0 0 0"
    return f"cpu  {cpu}\ncpu0 {cpu}\ncpu1 {cpu}\nintr 0\n"


def proc_stat(pid, comm, state, ticks, rss_pages):
    fields = [state] + ["0"] * 10 + [str(ticks), "0"] + ["0"] * 8 + [str(rss_pages)]
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


@pytest.fixture
def fake_proc(tmp_path):
    root = str(tmp_path / "proc")
    write(f"{root}/stat", stat_text(100, 900))
    write(f"{root}/loadavg", "0.50 0.40 0.30 1/100 999\n")
    write(f"{root}/meminfo",
          "MemTotal: 8000000 kB\nMemFree: 1000000 kB\nMemAvailable: 2000000 kB\n"
          "SwapTotal: 1000000 kB\nSwapFree: 750000 kB\n")
    write(f"{root}/mounts", "/dev/root / ext4 rw 0 0\nproc /proc proc rw 0 0\n")
    write(f"{root}/101/stat", proc_stat(101, "busy proc", "R", 10, 1000))
    write(f"{root}/102/stat", proc_stat(102, "idle", "S", 0, 50))
    write(f"{root}/103/stat", proc_stat(103, "dead", "Z", 0, 0))
    return root
