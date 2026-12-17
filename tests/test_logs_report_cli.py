import json
import os
import tarfile

from test_anomaly import make_snap

from sysmon import cli, logs, report
from sysmon.anomaly import evaluate
from sysmon.config import DEFAULTS, load_config

SAMPLE = (
    "kernel: Out of memory: Killed process 4242 (java)\n"
    "kernel: blk_update_request: I/O error, dev sda\n"
    "sshd: Failed password for root from 10.0.0.1\n"
    "systemd: all fine here\n"
)
PATTERNS = {k: tuple(v) for k, v in DEFAULTS["logs"]["patterns"].items()}


def test_pattern_scan_counts_and_severity():
    hits = logs.scan_patterns({"x.log": SAMPLE}, PATTERNS)
    assert hits["oom_kill"]["count"] == 1 and hits["oom_kill"]["severity"] == "CRITICAL"
    assert "io_error" in hits and "auth_failure" in hits
    assert "segfault" not in hits


def test_log_findings_map_severity():
    res = {"matches": logs.scan_patterns({"x": SAMPLE}, PATTERNS)}
    sev = {f.metric: f.severity for f in logs.log_findings(res)}
    assert sev["log:oom_kill"] == "CRITICAL" and sev["log:io_error"] == "WARNING"


def test_collect_logs_writes_archive(tmp_path, monkeypatch):
    monkeypatch.setattr(logs, "gather_sources", lambda since, n: {"messages.log": SAMPLE})
    cfg = load_config()
    res = logs.collect_logs(cfg, out_dir=str(tmp_path))
    assert os.path.isfile(res["archive"])
    with tarfile.open(res["archive"]) as tar:
        assert any(n.endswith("messages.log") for n in tar.getnames())
    assert not [p for p in os.listdir(tmp_path) if p.startswith(".stage")]


def test_markdown_and_json_reports():
    snap = make_snap(cpu=97)
    findings = evaluate(snap, load_config())
    md = report.render_markdown(snap, findings)
    assert "Overall status:** **CRITICAL**" in md and "## Disk" in md
    data = json.loads(report.render_json(snap, findings))
    assert data["status"] == "CRITICAL" and data["findings"][0]["metric"] == "cpu"


def test_report_pruning(tmp_path):
    for i in range(5):
        (tmp_path / f"report-2026010{i}-000000.md").write_text("x")
    assert report.prune_reports(str(tmp_path), keep=2) == 3
    assert len(os.listdir(tmp_path)) == 2


def test_cli_check_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SYSMON_STATE_DIR", str(tmp_path))
    rc = cli.main(["check", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc in (0, 1, 2) and out["snapshot"]["cpu"]["cores"] >= 1
    assert cli.main(["history", "-n", "5"]) == 0
    assert "cpu=" in capsys.readouterr().out


def test_cli_report_writes_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SYSMON_STATE_DIR", str(tmp_path))
    cli.main(["report", "--output-dir", str(tmp_path / "r")])
    assert "report written" in capsys.readouterr().out
    assert len(os.listdir(tmp_path / "r")) == 1


def test_bad_config_returns_3(capsys):
    assert cli.main(["-c", "/nonexistent.json", "check"]) == 3
