# evtxtriage

Triage exported Windows event logs for the signs of an intrusion that matter most in the first hour of an incident:

- **Failed-logon bursts** (4625), split into **password spray** (many accounts from one address) and **brute force** (one account), and raised to critical when the same address then **logs on successfully** (4624) as an attacked account.
- **New members of privileged groups** (4728, 4732, 4756), such as Administrators, Domain Admins and Backup Operators.
- **New services** (7045, 4697), with reasons when the service runs PowerShell, an encoded command, a `cmd /c` one-liner, a living-off-the-land binary, or a binary from a user-writable folder or network share.
- **Cleared logs** (1102 on Security, 104 on System).
- **New accounts** (4720), kept as context in the timeline.

Findings on the same host that happen close together are linked into an **attack chain**. A chain names the account when the account that logged on after the failures is the one that was then added to an admin group.

It reads files you have already exported from your own machines. It does not connect to hosts or change anything.

## Example

`examples/build_example.py` writes a synthetic two-day export for three hosts: 460 Security events as JSON Lines and 3 System events in evtx_dump style. It contains normal logons, users mistyping passwords, routine admin work by an allowlisted account, and two planted attacks.

```
$ python examples/build_example.py
$ evtxtriage examples/security.jsonl examples/system.json --config examples/config.json
evtxtriage: 463 events from 3 host(s), 6 finding(s) (critical 2, high 3, low 1, info 1)
Allowlisted and not reported: 3

Attack chains
  [CRITICAL] Possible intrusion on fs01.corp.example: brute force succeeded -> added to admin group -> new service -> log cleared
      2026-11-03 01:10 to 01:52 UTC, account svc_backup logged on after failures and was then made admin
      - 01:10:00 Brute force from 198.51.100.23: 45 failures on svc_backup, then a successful logon as svc_backup
      - 01:31:00 svc_backup added to Administrators by svc_backup
      - 01:38:00 Service 'WinUpdSvc' installed (runs PowerShell; runs a cmd.exe one-liner; encoded command)
      - 01:52:00 Security log cleared by svc_backup

Timeline
  2026-11-02 14:00:00  web01.corp.example  high     Password spray from 203.0.113.50: 36 failures over 12 accounts
  ...
```

Both planted attacks are found. The users who mistyped their password a few times, the allowlisted admin changes and the allowlisted updater service are not reported. Every finding lists the record ids and times it is based on.

## Install and run

```
pip install -e .[dev]
evtxtriage security.jsonl system.json --config config.json
evtxtriage security.jsonl --format json --out report.json --timeline-csv timeline.csv
evtxtriage security.jsonl --min-severity high
```

Exit codes: `0` nothing high or critical, `1` at least one high or critical finding, `2` input or config error. That makes it usable as a scheduled check.

## Input

JSON arrays or JSON Lines, in either shape, mixed freely:

- flat records with `EventID` or `Id`, `TimeCreated`, `Computer` or `MachineName`, `Channel` or `LogName`, and an `EventData` object. For example, from PowerShell:
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4728,4732,4756,1102} |
    ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | % { $d[$_.Name]=$_.'#text' };
      [pscustomobject]@{EventID=$_.Id; TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o');
        Computer=$_.MachineName; Channel=$_.LogName; RecordId=$_.RecordId; EventData=$d} } |
    ForEach-Object { $_ | ConvertTo-Json -Compress } | Set-Content security.jsonl
  ```
- `evtx_dump`-style records: `{"Event": {"System": {...}, "EventData": {...}}}`, including `Data` lists and `UserData` (used by 1102).

Times may use 7 fractional digits, a `Z` or offset, or the legacy `/Date(ms)/` form. Everything is converted to UTC.

## Config

```json
{
  "allow_group_changers": ["it-admin"],
  "allow_services": ["GoogleUpdaterService"],
  "allow_ips": [],
  "fail_threshold": 10,
  "fail_window_minutes": 10,
  "success_window_minutes": 30,
  "spray_min_users": 5,
  "chain_gap_minutes": 90
}
```

Unknown keys are rejected, so a typo does not silently fall back to a default.

## How the detections decide

| Finding | Rule | Severity |
|---|---|---|
| Brute force | at least `fail_threshold` failures from one address inside `fail_window`, fewer than `spray_min_users` accounts | medium |
| Password spray | the same, across `spray_min_users` or more accounts | high |
| ... succeeded | a 4624 from the same address for an attacked account within `success_window` | critical |
| Admin group add | 4728/4732/4756 into a privileged group (semi-privileged groups such as Remote Desktop Users are medium) | high |
| New service | suspicious image path | high (remote execution tools such as PsExec: medium; others: low) |
| Log cleared | 1102, or 104 on the System channel | critical |
| Attack chain | findings on one host no more than `chain_gap` apart, at least two kinds and one high or critical | high, or critical with a successful logon, a cleared log or a linked account |

Failures are grouped per host and source address, and a group only counts when the peak inside one window reaches the threshold, so a slow drip of failures over a day does not trigger it.

## Tests

```
python examples/build_example.py
pytest -q
```

14 tests cover the time formats and both export shapes, bad input, spray against brute force, success inside and outside the window, privileged and allowlisted group changes, service rules, log clears, chain linking and the gap between chains, and an end-to-end run on the example. CI runs them on Python 3.10 and 3.12.

## Limits

- It looks at the event IDs above. It is a first-pass triage tool, not a replacement for a SIEM.
- Kerberos failures (4771) and NTLM-only events (4776) are not used yet.
- Group names are matched in English.

MIT licensed. Demo / open-source project built on synthetic data; IP addresses come from documentation ranges.
