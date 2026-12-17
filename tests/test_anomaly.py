from sysmon import anomaly
from sysmon.config import load_config

CFG = load_config()


def make_snap(cpu=10.0, mem=20.0, disk=40.0, zombies=0, load1=0.1, swap=0.0):
    return {
        "timestamp": "2026-01-01T00:00:00+00:00", "hostname": "h",
        "cpu": {"percent": cpu, "cores": 4, "load1": load1, "load5": 0, "load15": 0},
        "memory": {"total_kb": 100, "available_kb": 80, "used_percent": mem,
                   "swap_total_kb": 100, "swap_used_percent": swap},
        "disks": [{"mount": "/", "device": "d", "fstype": "xfs", "total_gb": 10,
                   "used_percent": disk, "inode_used_percent": 5.0}],
        "processes": {"total": 10, "zombies": zombies, "top_cpu": [], "top_mem": []},
    }


def test_healthy_system_has_no_findings():
    f = anomaly.evaluate(make_snap(), CFG)
    assert f == [] and anomaly.exit_code(f) == 0


def test_warning_and_critical_levels():
    f = anomaly.evaluate(make_snap(cpu=85, disk=97), CFG)
    sev = {x.metric: x.severity for x in f}
    assert sev["cpu"] == "WARNING" and sev["disk:/"] == "CRITICAL"
    assert anomaly.exit_code(f) == 2
    assert f[0].severity == "CRITICAL"  # sorted worst-first


def test_threshold_boundary_is_inclusive():
    assert anomaly.evaluate(make_snap(mem=85.0), CFG)[0].severity == "WARNING"
    assert anomaly.evaluate(make_snap(mem=84.9), CFG) == []


def test_load_is_normalised_per_core():
    assert anomaly.evaluate(make_snap(load1=4.0), CFG) == []        # 1.0/core
    assert anomaly.evaluate(make_snap(load1=8.0), CFG)[0].metric == "load"  # 2.0/core


def test_zombies_flagged():
    assert anomaly.evaluate(make_snap(zombies=25), CFG)[0].severity == "CRITICAL"


def test_baseline_spike_detected_below_static_threshold():
    history = [{"cpu": 30.0 + (i % 3), "memory": 40.0} for i in range(20)]
    f = anomaly.evaluate(make_snap(cpu=60.0), CFG, history)
    assert [x.metric for x in f] == ["cpu_baseline"]


def test_baseline_needs_enough_samples_and_ignores_low_values():
    few = [{"cpu": 5.0, "memory": 5.0}] * 3
    assert anomaly.evaluate(make_snap(cpu=60.0), CFG, few) == []
    quiet = [{"cpu": 1.0, "memory": 1.0}] * 20
    assert anomaly.evaluate(make_snap(cpu=20.0), CFG, quiet) == []  # below min_value


def test_history_roundtrip_trims_and_survives_corruption(tmp_path):
    state = str(tmp_path)
    for _ in range(5):
        anomaly.record_history(state, make_snap(), max_samples=3)
    assert len(anomaly.load_history(state)) == 3
    with open(anomaly.history_path(state), "a") as fh:
        fh.write("{torn write\n")
    assert len(anomaly.load_history(state)) == 3
