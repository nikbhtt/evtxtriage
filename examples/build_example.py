"""Build a synthetic two-day export for three hosts.

Writes examples/security.jsonl (flat records) and examples/system.json
(evtx_dump style array). Background activity is mixed with two planted
attacks:

* a password spray against web01 from 203.0.113.50 (no success);
* on fs01, a brute force against svc_backup that succeeds, followed by
  svc_backup being added to Administrators, a PowerShell service being
  installed and the Security log being cleared.

All IP addresses come from documentation ranges.
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).parent
START = datetime(2026, 11, 2, tzinfo=timezone.utc)
USERS = ["alice", "bob", "carol", "dave", "erin"]
HOSTS = ["web01", "fs01", "dc01"]


def main() -> None:
    rng = random.Random(11)
    sec: list[dict] = []
    sysrecs: list[dict] = []
    rec = {"n": 1000}

    def flat(t, eid, host, **data):
        rec["n"] += 1
        sec.append({"EventID": eid, "TimeCreated": t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z",
                    "Computer": f"{host}.corp.example", "Channel": "Security",
                    "RecordId": rec["n"], "EventData": data})

    def dump(t, eid, host, **data):
        rec["n"] += 1
        sysrecs.append({"Event": {"System": {
            "EventID": eid, "TimeCreated": {"#attributes": {"SystemTime": t.isoformat().replace("+00:00", "Z")}},
            "Computer": f"{host}.corp.example", "Channel": "System", "EventRecordID": rec["n"]},
            "EventData": data}})

    # Normal logons.
    for _ in range(320):
        t = START + timedelta(seconds=rng.randrange(2 * 86400))
        u = rng.choice(USERS)
        flat(t, 4624, rng.choice(HOSTS), TargetUserName=u, TargetDomainName="CORP",
             IpAddress=f"10.0.1.{USERS.index(u) + 20}", LogonType=rng.choice(["3", "10"]))
    # Typos: a few failures, then success.
    for _ in range(18):
        t = START + timedelta(seconds=rng.randrange(2 * 86400))
        u, h = rng.choice(USERS), rng.choice(HOSTS)
        ip = f"10.0.1.{USERS.index(u) + 20}"
        for k in range(rng.randint(1, 3)):
            flat(t + timedelta(seconds=10 * k), 4625, h, TargetUserName=u, IpAddress=ip, LogonType="10",
                 Status="0xc000006d", SubStatus="0xc000006a")
        flat(t + timedelta(seconds=45), 4624, h, TargetUserName=u, IpAddress=ip, LogonType="10")

    # Routine admin work (allowlisted actor) and a non-privileged group change.
    flat(START + timedelta(hours=9, minutes=5), 4732, "dc01", TargetUserName="Remote Desktop Users",
         MemberName="CN=carol,OU=Staff,DC=corp,DC=example", MemberSid="S-1-5-21-1-1103", SubjectUserName="it-admin")
    flat(START + timedelta(hours=9, minutes=7), 4732, "dc01", TargetUserName="Backup Operators",
         MemberName="CN=erin,OU=Staff,DC=corp,DC=example", MemberSid="S-1-5-21-1-1105", SubjectUserName="it-admin")
    flat(START + timedelta(hours=11), 4732, "dc01", TargetUserName="Finance Readers",
         MemberName="CN=alice,OU=Staff,DC=corp,DC=example", MemberSid="S-1-5-21-1-1101", SubjectUserName="dave")
    flat(START + timedelta(hours=10, minutes=30), 4720, "dc01", TargetUserName="frank", SubjectUserName="it-admin")
    dump(START + timedelta(hours=3), 7045, "web01", ServiceName="GoogleUpdaterService",
         ImagePath='"C:\\Program Files (x86)\\Google\\GoogleUpdater\\updater.exe" --system --windows-service',
         ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem")
    dump(START + timedelta(hours=16, minutes=12), 7045, "web01", ServiceName="ShopSync Agent",
         ImagePath='"C:\\Program Files\\ShopSync\\agent.exe"', ServiceType="user mode service",
         StartType="auto start", AccountName="NT AUTHORITY\\LocalService")

    # Attack 1: password spray on web01.
    t0 = START + timedelta(hours=14)
    victims = [f"user{i:02d}" for i in range(1, 13)]
    for k in range(36):
        flat(t0 + timedelta(seconds=10 * k), 4625, "web01", TargetUserName=victims[k % 12],
             IpAddress="203.0.113.50", LogonType="3", Status="0xc000006d", SubStatus="0xc000006a")

    # Attack 2: brute force -> success -> admin -> service -> log cleared on fs01.
    t1 = START + timedelta(days=1, hours=1, minutes=10)
    for k in range(45):
        flat(t1 + timedelta(seconds=12 * k), 4625, "fs01", TargetUserName="svc_backup",
             IpAddress="198.51.100.23", LogonType="10", Status="0xc000006d", SubStatus="0xc000006a")
    flat(t1 + timedelta(minutes=10), 4624, "fs01", TargetUserName="svc_backup", IpAddress="198.51.100.23", LogonType="10")
    flat(t1 + timedelta(minutes=21), 4732, "fs01", TargetUserName="Administrators",
         MemberName="CN=svc_backup,OU=Service,DC=corp,DC=example", MemberSid="S-1-5-21-1-2201",
         SubjectUserName="CORP\\svc_backup")
    dump(t1 + timedelta(minutes=28), 7045, "fs01", ServiceName="WinUpdSvc",
         ImagePath="%COMSPEC% /c powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
         ServiceType="user mode service", StartType="demand start", AccountName="LocalSystem")
    flat(t1 + timedelta(minutes=42), 1102, "fs01", SubjectUserName="svc_backup", SubjectDomainName="CORP")

    rng.shuffle(sec)
    (HERE / "security.jsonl").write_text("".join(json.dumps(r) + "\n" for r in sec), encoding="utf-8")
    (HERE / "system.json").write_text(json.dumps(sysrecs, indent=1), encoding="utf-8")
    print(f"wrote {len(sec)} security and {len(sysrecs)} system events")


if __name__ == "__main__":
    main()
