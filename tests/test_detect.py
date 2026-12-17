from datetime import timedelta

from evtxtriage.detect import Config, service_reasons, triage


def _kinds(result):
    return sorted(f.kind for f in result.findings)


def test_typos_and_slow_drip_are_not_attacks(ev):
    events = [ev(4625, i * 0.2, TargetUserName="alice", IpAddress="10.0.0.5") for i in range(3)]
    events.append(ev(4624, 1, TargetUserName="alice", IpAddress="10.0.0.5"))
    # 20 failures, one every 9 minutes: never 10 inside a 10-minute window.
    events += [ev(4625, 60 + i * 9, TargetUserName="bob", IpAddress="10.0.0.6") for i in range(20)]
    assert triage(events).findings == []


def test_spray_and_brute_force_are_told_apart(ev):
    spray = [ev(4625, i * 0.1, TargetUserName=f"user{i % 8}", IpAddress="203.0.113.7", LogonType=3) for i in range(16)]
    brute = [ev(4625, 100 + i * 0.1, host="srv02", TargetUserName="admin", IpAddress="203.0.113.8") for i in range(12)]
    result = triage(spray + brute)
    by_kind = {f.kind: f for f in result.findings}
    assert by_kind["password_spray"].severity == "high"
    assert by_kind["password_spray"].detail["account_count"] == 8
    assert by_kind["brute_force"].severity == "medium"
    assert by_kind["brute_force"].detail["accounts"] == ["admin"]


def test_success_after_failures_is_critical_only_inside_window(ev):
    fails = [ev(4625, i * 0.2, TargetUserName="svc_sql", IpAddress="198.51.100.4") for i in range(12)]
    inside = triage(fails + [ev(4624, 10, TargetUserName="CORP\\svc_sql", IpAddress="198.51.100.4")])
    f = inside.findings[0]
    assert f.kind == "brute_force_success" and f.severity == "critical"
    assert f.detail["compromised_account"] == "svc_sql"
    # Same success two hours later, or for an account that was not attacked: no escalation.
    late = triage(fails + [ev(4624, 120, TargetUserName="svc_sql", IpAddress="198.51.100.4")])
    other = triage(fails + [ev(4624, 5, TargetUserName="bob", IpAddress="198.51.100.4")])
    assert _kinds(late) == ["brute_force"] and _kinds(other) == ["brute_force"]


def test_group_changes_by_privilege_and_allowlist(ev):
    events = [
        ev(4732, 0, TargetUserName="Administrators", MemberName="CN=eve,OU=X", SubjectUserName="eve"),
        ev(4728, 1, TargetUserName="Remote Desktop Users", MemberName="CN=bob,OU=X", SubjectUserName="eve"),
        ev(4732, 2, TargetUserName="Finance Readers", MemberName="CN=amy,OU=X", SubjectUserName="eve"),
        ev(4756, 3, TargetUserName="Domain Admins", MemberName="CN=ops,OU=X", SubjectUserName="CORP\\it-admin"),
    ]
    result = triage(events, Config(allow_group_changers={"it-admin"}))
    sev = {f.detail["group"]: f.severity for f in result.findings}
    assert sev == {"Administrators": "high", "Remote Desktop Users": "medium"}
    assert result.suppressed["group_changes"] == 1
    assert result.findings[0].detail["member"] == "eve"


def test_service_rules():
    assert "encoded command" in service_reasons("x", "powershell.exe -nop -enc SQBFAFgA")
    assert "binary in a user-writable folder" in service_reasons("upd", r"C:\Users\Public\upd.exe")
    assert service_reasons("PSEXESVC", r"%SystemRoot%\PSEXESVC.exe") == ["remote execution tool service"]
    assert service_reasons("Backup", r'"C:\Program Files\Backup\agent.exe"') == []


def test_service_severity_and_allowlist(ev):
    events = [
        ev(7045, 0, channel="System", ServiceName="evil", ImagePath="cmd.exe /c certutil -urlcache x"),
        ev(7045, 1, channel="System", ServiceName="PSEXESVC", ImagePath=r"%SystemRoot%\PSEXESVC.exe"),
        ev(4697, 2, ServiceName="Agent", ServiceFileName=r"C:\Program Files\Agent\a.exe"),
        ev(7045, 3, channel="System", ServiceName="KnownTool", ImagePath=r"C:\Temp\tool.exe"),
    ]
    result = triage(events, Config(allow_services={"knowntool"}))
    assert [(f.detail["service"], f.severity) for f in result.findings] == [
        ("evil", "high"), ("PSEXESVC", "medium"), ("Agent", "low")]
    assert result.suppressed["services"] == 1


def test_log_clears(ev):
    result = triage([
        ev(1102, 0, SubjectUserName="mallory"),
        ev(104, 1, channel="System", Channel="Application"),
        ev(104, 2, channel="Application"),  # 104 only counts on the System channel
    ])
    assert [(f.kind, f.severity, f.detail["log"]) for f in result.findings] == [
        ("log_cleared", "critical", "Security"), ("log_cleared", "critical", "Application")]


def test_chain_links_compromised_account_and_respects_gap(ev):
    events = [ev(4625, i * 0.2, TargetUserName="svc_backup", IpAddress="198.51.100.23") for i in range(12)]
    events += [
        ev(4624, 5, TargetUserName="svc_backup", IpAddress="198.51.100.23"),
        ev(4732, 20, TargetUserName="Administrators", MemberName="CN=svc_backup,OU=S", SubjectUserName="svc_backup"),
        ev(7045, 30, channel="System", ServiceName="Upd", ImagePath="powershell -enc AAAA"),
        # Same host, but a day later: its own group, and a single finding is not a chain.
        ev(1102, 24 * 60, SubjectUserName="admin"),
        # Different host at the same time: not part of the chain.
        ev(7045, 25, host="srv09", channel="System", ServiceName="Other", ImagePath="mshta http://x"),
    ]
    result = triage(events, Config(chain_gap=timedelta(minutes=60)))
    assert len(result.chains) == 1
    chain = result.chains[0]
    assert chain.host == "srv01" and chain.severity == "critical" and chain.linked_account == "svc_backup"
    assert [f.kind for f in chain.steps] == ["brute_force_success", "admin_group_add", "new_service"]
    assert chain.title.endswith("brute force succeeded -> added to admin group -> new service")


def test_two_low_findings_do_not_make_a_chain(ev):
    events = [
        ev(7045, 0, channel="System", ServiceName="A", ImagePath=r"C:\Program Files\A\a.exe"),
        ev(4720, 5, TargetUserName="newhire", SubjectUserName="hr-bot"),
    ]
    assert triage(events).chains == []
