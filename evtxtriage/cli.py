"""Command line entry point."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from pathlib import Path

from . import __version__
from .detect import SEVERITY_ORDER, Config, triage
from .events import EventLogError, load_events
from .report import to_json, to_text, to_timeline_csv


def load_config(path: str | None) -> Config:
    cfg = Config()
    if not path:
        return cfg
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EventLogError(f"config {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise EventLogError("config must be a JSON object")
    known = {"allow_group_changers", "allow_services", "allow_ips", "fail_threshold",
             "fail_window_minutes", "success_window_minutes", "spray_min_users", "chain_gap_minutes"}
    unknown = set(raw) - known
    if unknown:
        raise EventLogError(f"unknown config keys: {', '.join(sorted(unknown))}")
    for key in ("allow_group_changers", "allow_services", "allow_ips"):
        setattr(cfg, key, set(raw.get(key, [])))
    for key in ("fail_threshold", "spray_min_users"):
        if key in raw:
            setattr(cfg, key, int(raw[key]))
    for key, attr in (("fail_window_minutes", "fail_window"), ("success_window_minutes", "success_window"),
                      ("chain_gap_minutes", "chain_gap")):
        if key in raw:
            setattr(cfg, attr, timedelta(minutes=float(raw[key])))
    return cfg


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="evtxtriage", description="Triage exported Windows event logs (JSON) for intrusion signs.")
    p.add_argument("files", nargs="+", help="JSON or JSON Lines exports (Security and System logs)")
    p.add_argument("--config", help="JSON file with allowlists and thresholds")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low")
    p.add_argument("--timeline-csv", help="also write every finding, including info, to this CSV")
    p.add_argument("--out", help="write the report here instead of stdout")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)
    try:
        cfg = load_config(args.config)
        events = load_events(args.files)
    except EventLogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = triage(events, cfg)
    text = to_json(result, args.min_severity) if args.format == "json" else to_text(result, args.min_severity)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.timeline_csv:
        Path(args.timeline_csv).write_text(to_timeline_csv(result), encoding="utf-8")
    serious = any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["high"] for f in result.findings)
    return 1 if serious else 0
