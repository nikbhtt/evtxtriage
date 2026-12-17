"""Text, JSON and CSV timeline output."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .detect import SEVERITY_ORDER, Result


def visible(result: Result, min_severity: str) -> list:
    floor = SEVERITY_ORDER[min_severity]
    return [f for f in result.findings if SEVERITY_ORDER[f.severity] >= floor]


def summary(result: Result, min_severity: str = "low") -> dict:
    counts = Counter(f.severity for f in result.findings)
    return {
        "events": result.event_count,
        "hosts": result.hosts,
        "findings": len(visible(result, min_severity)),
        "by_severity": {k: counts.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "chains": len(result.chains),
        "suppressed": result.suppressed,
    }


def to_json(result: Result, min_severity: str = "low") -> str:
    return json.dumps({
        "summary": summary(result, min_severity),
        "chains": [c.to_dict() for c in result.chains],
        "findings": [f.to_dict() for f in visible(result, min_severity)],
    }, indent=2)


def to_text(result: Result, min_severity: str = "low") -> str:
    s = summary(result, min_severity)
    sev = ", ".join(f"{k} {v}" for k, v in s["by_severity"].items() if v)
    lines = [
        f"evtxtriage: {s['events']} events from {len(s['hosts'])} host(s), {s['findings']} finding(s)"
        + (f" ({sev})" if sev else ""),
    ]
    sup = sum(result.suppressed.values())
    if sup:
        lines.append(f"Allowlisted and not reported: {sup}")
    if result.chains:
        lines += ["", "Attack chains"]
        for c in result.chains:
            lines.append(f"  [{c.severity.upper()}] {c.title}")
            lines.append(f"      {c.start:%Y-%m-%d %H:%M} to {c.end:%H:%M} UTC"
                         + (f", account {c.linked_account} logged on after failures and was then made admin" if c.linked_account else ""))
            for step in c.steps:
                lines.append(f"      - {step.start:%H:%M:%S} {step.title}")
    items = visible(result, min_severity)
    if items:
        lines += ["", "Timeline"]
        width = max(len(f.host) for f in items)
        for f in items:
            lines.append(f"  {f.start:%Y-%m-%d %H:%M:%S}  {f.host:<{width}}  {f.severity:<8} {f.title}")
            lines.append(f"      evidence: {', '.join(f.evidence)}")
    else:
        lines += ["", "No findings at or above the chosen severity."]
    return "\n".join(lines) + "\n"


def to_timeline_csv(result: Result, min_severity: str = "info") -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["time_utc", "host", "severity", "kind", "title", "evidence"])
    for f in visible(result, min_severity):
        w.writerow([f.start.isoformat(), f.host, f.severity, f.kind, f.title, " ".join(f.evidence)])
    return buf.getvalue()
