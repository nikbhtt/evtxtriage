import csv
import json
import subprocess
import sys
from pathlib import Path

from evtxtriage.cli import main

ROOT = Path(__file__).resolve().parents[1]


def _example(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "examples" / "build_example.py")], check=True, capture_output=True)
    return [str(ROOT / "examples" / "security.jsonl"), str(ROOT / "examples" / "system.json")]


def test_example_finds_both_planted_attacks(tmp_path):
    files = _example(tmp_path)
    out = tmp_path / "r.json"
    timeline = tmp_path / "t.csv"
    code = main(files + ["--config", str(ROOT / "examples" / "config.json"), "--format", "json",
                         "--out", str(out), "--timeline-csv", str(timeline)])
    assert code == 1
    report = json.loads(out.read_text())
    s = report["summary"]
    assert s["by_severity"] == {"critical": 2, "high": 3, "medium": 0, "low": 1, "info": 1}
    assert s["suppressed"] == {"group_changes": 2, "services": 1}
    assert len(report["chains"]) == 1
    chain = report["chains"][0]
    assert chain["host"].startswith("fs01") and chain["linked_account"] == "svc_backup"
    assert len(chain["steps"]) == 4
    spray = [f for f in report["findings"] if f["kind"] == "password_spray"]
    assert spray and spray[0]["detail"]["source_ip"] == "203.0.113.50"
    rows = list(csv.DictReader(timeline.open()))
    assert len(rows) == 7 and any(r["kind"] == "account_created" for r in rows)


def test_exit_codes_for_clean_and_bad_input(tmp_path, capsys):
    clean = tmp_path / "clean.jsonl"
    clean.write_text('{"EventID": 4624, "TimeCreated": "2026-11-02T10:00:00Z", "Computer": "a", '
                     '"EventData": {"TargetUserName": "bob", "IpAddress": "10.0.0.1"}}\n', encoding="utf-8")
    assert main([str(clean)]) == 0
    assert "No findings" in capsys.readouterr().out
    cfg = tmp_path / "cfg.json"
    cfg.write_text('{"fail_threshhold": 5}', encoding="utf-8")
    assert main([str(clean), "--config", str(cfg)]) == 2
    assert "unknown config keys" in capsys.readouterr().err
    assert main([str(tmp_path / "missing.json")]) == 2
