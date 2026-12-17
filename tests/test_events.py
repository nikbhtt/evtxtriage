import json
from datetime import timezone

import pytest

from evtxtriage.events import EventLogError, load_events, normalise, parse_time


def test_parse_time_handles_windows_formats():
    a = parse_time("2026-11-02T10:15:30.1234567Z")
    assert (a.hour, a.minute, a.microsecond, a.tzinfo) == (10, 15, 123456, timezone.utc)
    b = parse_time("/Date(1793621730000)/")
    assert b.tzinfo == timezone.utc and b.year == 2026
    c = parse_time("2026-11-02T15:45:30+05:30")  # converted to UTC
    assert (c.hour, c.minute) == (10, 15)
    with pytest.raises(EventLogError):
        parse_time("yesterday")


def test_normalise_evtx_dump_shapes():
    failed = normalise({"Event": {"System": {
        "EventID": {"#text": 4625, "#attributes": {"Qualifiers": ""}},
        "TimeCreated": {"#attributes": {"SystemTime": "2026-11-02T10:00:00.000000Z"}},
        "Computer": "FS01.corp.example", "Channel": "Security", "EventRecordID": 77},
        "EventData": {"Data": [{"Name": "TargetUserName", "#text": "bob"}, {"Name": "IpAddress", "#text": "198.51.100.9"}]}}})
    assert failed.event_id == 4625 and failed.host == "fs01.corp.example"
    assert failed.get("TargetUserName") == "bob" and failed.record_id == "77"

    cleared = normalise({"Event": {"System": {"EventID": 1102,
        "TimeCreated": {"#attributes": {"SystemTime": "2026-11-02T10:05:00Z"}}, "Computer": "fs01", "Channel": "Security"},
        "UserData": {"LogFileCleared": {"SubjectUserName": "mallory", "SubjectDomainName": "CORP"}}}})
    assert cleared.get("SubjectUserName") == "mallory"


def test_load_events_reports_bad_line_and_sorts(tmp_path):
    good = tmp_path / "a.json"
    good.write_text(json.dumps([
        {"Id": 4624, "TimeCreated": "2026-11-02T10:05:00Z", "MachineName": "B", "LogName": "Security"},
        {"Id": 4624, "TimeCreated": "2026-11-02T10:00:00Z", "MachineName": "A", "LogName": "Security"},
    ]), encoding="utf-8")
    events = load_events([good])
    assert [e.host for e in events] == ["a", "b"]

    bad = tmp_path / "b.jsonl"
    bad.write_text('{"EventID": 4624, "TimeCreated": "2026-11-02T10:00:00Z"}\n{not json}\n', encoding="utf-8")
    with pytest.raises(EventLogError, match="line 2"):
        load_events([bad])
    missing_time = tmp_path / "c.jsonl"
    missing_time.write_text('{"EventID": 4624}\n', encoding="utf-8")
    with pytest.raises(EventLogError, match="record 1"):
        load_events([missing_time])
