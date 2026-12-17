"""Load Windows events exported as JSON and normalise them.

Two export shapes are accepted, in a JSON array or as JSON Lines:

* flat records, as produced by ``Get-WinEvent ... | Select-Object`` style
  scripts: ``EventID``/``Id``, ``TimeCreated``, ``Computer``/``MachineName``,
  ``Channel``/``LogName`` and an ``EventData`` object;
* evtx_dump style records: ``{"Event": {"System": {...}, "EventData": {...}}}``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


class EventLogError(ValueError):
    """Raised when an export cannot be read."""


@dataclass(frozen=True)
class Event:
    time: datetime
    event_id: int
    host: str
    channel: str
    data: dict[str, str] = field(default_factory=dict)
    record_id: str = ""

    def get(self, key: str, default: str = "") -> str:
        return self.data.get(key, default)


_MS_DATE = re.compile(r"^/Date\((-?\d+)\)/$")


def parse_time(value: Any) -> datetime:
    if isinstance(value, dict):  # evtx_dump: {"#attributes": {"SystemTime": ...}}
        value = value.get("#attributes", value).get("SystemTime")
    if not isinstance(value, str) or not value.strip():
        raise EventLogError(f"missing or invalid time: {value!r}")
    text = value.strip()
    m = _MS_DATE.match(text)
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Windows writes 7 fractional digits; Python accepts at most 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise EventLogError(f"cannot parse time {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _event_id(value: Any) -> int:
    if isinstance(value, dict):
        value = value.get("#text", value.get("value"))
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise EventLogError(f"invalid EventID {value!r}") from exc


def _data(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if isinstance(value, list):  # [{"Name": "x", "#text": "y"}, ...]
        out = {}
        for item in value:
            if isinstance(item, dict) and "Name" in item:
                out[str(item["Name"])] = "" if item.get("#text") is None else str(item.get("#text"))
        return out
    if not isinstance(value, dict):
        raise EventLogError("EventData must be an object")
    return {str(k): "" if v is None else str(v) for k, v in value.items() if not str(k).startswith("#")}


def normalise(raw: dict) -> Event:
    if not isinstance(raw, dict):
        raise EventLogError("each event must be a JSON object")
    if "Event" in raw and isinstance(raw["Event"], dict):
        ev = raw["Event"]
        sysd = ev.get("System") or {}
        data = ev.get("EventData") or ev.get("UserData") or {}
        if isinstance(data, dict) and len(data) == 1 and isinstance(next(iter(data.values())), dict) and "Data" not in data:
            data = next(iter(data.values()))  # UserData wraps fields one level deeper
        if isinstance(data, dict) and "Data" in data:
            data = data["Data"]
        return Event(
            time=parse_time(sysd.get("TimeCreated")),
            event_id=_event_id(sysd.get("EventID")),
            host=str(sysd.get("Computer", "")).lower(),
            channel=str(sysd.get("Channel", "")),
            data=_data(data),
            record_id=str(sysd.get("EventRecordID", "")),
        )
    eid = raw.get("EventID", raw.get("Id"))
    return Event(
        time=parse_time(raw.get("TimeCreated")),
        event_id=_event_id(eid),
        host=str(raw.get("Computer", raw.get("MachineName", ""))).lower(),
        channel=str(raw.get("Channel", raw.get("LogName", ""))),
        data=_data(raw.get("EventData")),
        record_id=str(raw.get("RecordId", raw.get("EventRecordID", ""))),
    )


def _records(text: str) -> Iterable[tuple[int, Any]]:
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            items = json.loads(text)
        except json.JSONDecodeError as exc:
            raise EventLogError(f"invalid JSON array: {exc}") from exc
        for i, item in enumerate(items, 1):
            yield i, item
        return
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            yield i, json.loads(line)
        except json.JSONDecodeError as exc:
            raise EventLogError(f"line {i}: invalid JSON ({exc.msg})") from exc


def load_events(paths: Iterable[str | Path]) -> list[Event]:
    events: list[Event] = []
    for path in paths:
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise EventLogError(f"{p}: {exc.strerror}") from exc
        for pos, raw in _records(text):
            try:
                events.append(normalise(raw))
            except EventLogError as exc:
                raise EventLogError(f"{p.name} record {pos}: {exc}") from exc
    events.sort(key=lambda e: (e.time, e.host, e.record_id))
    return events
