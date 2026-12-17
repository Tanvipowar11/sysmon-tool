import os

from conftest import PAGE_KB, proc_stat, stat_text, write

from sysmon import collectors


def test_cpu_usage_from_two_samples(fake_proc):
    def advance(_):  # +200 busy, +200 idle jiffies per cpu line => 50%
        write(f"{fake_proc}/stat", stat_text(300, 1100))
        write(f"{fake_proc}/101/stat", proc_stat(101, "busy proc", "R", 110, 1000))

    snap = collectors.collect_snapshot(0, proc=fake_proc, sleep=advance)
    assert snap["cpu"]["percent"] == 50.0
    assert snap["cpu"]["cores"] == 2
    assert snap["cpu"]["load1"] == 0.5


def test_memory_parsing(fake_proc):
    mem = collectors.memory_usage(fake_proc)
    assert mem["used_percent"] == 75.0
    assert mem["swap_used_percent"] == 25.0


def test_memory_falls_back_without_memavailable(tmp_path):
    write(str(tmp_path / "meminfo"), "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 100 kB\nCached: 300 kB\n")
    assert collectors.memory_usage(str(tmp_path))["used_percent"] == 50.0


def test_process_summary_handles_awkward_names_and_zombies(fake_proc):
    write(f"{fake_proc}/104/stat", proc_stat(104, "we ird) name", "S", 5, 10))
    snap = collectors.process_snapshot(fake_proc)
    assert snap[104]["name"] == "we ird) name"
    assert snap[101]["rss_kb"] == 1000 * PAGE_KB

    after = {k: dict(v) for k, v in snap.items()}
    after[101]["ticks"] += 100
    summary = collectors.summarize_processes(snap, after, total_delta=400, cores=2)
    assert summary["zombies"] == 1
    assert summary["top_cpu"][0]["pid"] == 101
    assert summary["top_cpu"][0]["cpu_percent"] == 50.0
    assert summary["top_mem"][0]["pid"] == 101


def test_vanished_process_is_ignored(fake_proc):
    os.remove(f"{fake_proc}/102/stat")
    assert 102 not in collectors.process_snapshot(fake_proc)


def test_disk_usage_skips_pseudo_filesystems(fake_proc):
    disks = collectors.disk_usage(f"{fake_proc}/mounts")
    mounts = [d["mount"] for d in disks]
    assert "/proc" not in mounts
    for d in disks:
        assert 0 <= d["used_percent"] <= 100


def test_disk_skips_readonly_and_dedupes_same_filesystem(tmp_path, monkeypatch):
    mounts = tmp_path / "mounts"
    mounts.write_text(
        "/dev/a / ext4 rw,relatime 0 0\n"
        "/dev/a /mnt/wslg/distro ext4 rw 0 0\n"      # same filesystem again
        "/dev/b /usr/src/hdr ext4 ro,relatime 0 0\n"  # read-only image
        "drivers /usr/lib/wsl/drivers 9p rw 0 0\n"    # duplicate of /mnt/c
        "C:\\134 /mnt/c 9p rw 0 0\n"
    )
    import os as _os
    from collections import namedtuple
    V = namedtuple("V", "f_frsize f_blocks f_bfree f_bavail f_files f_ffree")
    fake = {
        "/": V(4096, 1000, 900, 900, 100, 90),
        "/mnt/wslg/distro": V(4096, 1000, 900, 900, 100, 90),
        "/usr/src/hdr": V(4096, 10, 0, 0, 10, 0),
        "/usr/lib/wsl/drivers": V(4096, 500, 25, 25, 0, 999999),
        "/mnt/c": V(4096, 500, 25, 25, 0, 999999),
    }
    monkeypatch.setattr(_os, "statvfs", lambda m: fake[m])
    disks = collectors.disk_usage(str(mounts))
    assert [d["mount"] for d in disks] == ["/", "/mnt/c"]
    assert disks[1]["inode_used_percent"] == 0.0  # junk 9p inode data is not reported as an error
    assert disks[1]["used_percent"] == 95.0
