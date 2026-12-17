"""Detections over normalised Windows events.

Each detector looks at a small set of event IDs and returns ``Finding``
objects that carry the evidence (record ids and times) behind them.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .events import Event

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

PRIVILEGED_GROUPS = {
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "backup operators", "account operators", "server operators", "dnsadmins",
    "group policy creator owners",
}
SEMI_PRIVILEGED_GROUPS = {"remote desktop users", "remote management users", "hyper-v administrators"}

GROUP_ADD_IDS = {4728: "global", 4732: "local", 4756: "universal"}


@dataclass
class Config:
    fail_threshold: int = 10
    fail_window: timedelta = timedelta(minutes=10)
    success_window: timedelta = timedelta(minutes=30)
    spray_min_users: int = 5
    chain_gap: timedelta = timedelta(minutes=90)
    allow_group_changers: set[str] = field(default_factory=set)
    allow_services: set[str] = field(default_factory=set)
    allow_ips: set[str] = field(default_factory=set)


@dataclass
class Finding:
    kind: str
    severity: str
    host: str
    start: datetime
    end: datetime
    title: str
    detail: dict = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "host": self.host,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def _ref(e: Event) -> str:
    return f"{e.channel or 'log'}#{e.record_id or '?'}@{e.time.isoformat()}"


def _norm_user(name: str) -> str:
    name = (name or "").strip().lower()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if name.startswith("cn="):  # CN=svc_backup,OU=...
        name = name[3:].split(",", 1)[0]
    return name


def _max_in_window(times: list[datetime], window: timedelta) -> int:
    best = 0
    lo = 0
    for hi, t in enumerate(times):
        while t - times[lo] > window:
            lo += 1
        best = max(best, hi - lo + 1)
    return best


# --------------------------------------------------------------- failed logons
def detect_logon_attacks(events: list[Event], cfg: Config) -> list[Finding]:
    failures: dict[tuple[str, str], list[Event]] = defaultdict(list)
    successes: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.event_id not in (4624, 4625):
            continue
        ip = e.get("IpAddress").strip()
        if ip in ("", "-", "::1", "127.0.0.1") or ip in cfg.allow_ips:
            continue
        key = (e.host, ip)
        (failures if e.event_id == 4625 else successes)[key].append(e)

    findings = []
    for (host, ip), fails in failures.items():
        # Cluster failures that are no more than one window apart.
        clusters: list[list[Event]] = [[fails[0]]]
        for e in fails[1:]:
            if e.time - clusters[-1][-1].time <= cfg.fail_window:
                clusters[-1].append(e)
            else:
                clusters.append([e])
        for cl in clusters:
            peak = _max_in_window([e.time for e in cl], cfg.fail_window)
            if peak < cfg.fail_threshold:
                continue
            users = sorted({_norm_user(e.get("TargetUserName")) for e in cl} - {""})
            spray = len(users) >= cfg.spray_min_users
            kind = "password_spray" if spray else "brute_force"
            start, end = cl[0].time, cl[-1].time
            logon_types = sorted({e.get("LogonType") for e in cl} - {""})
            detail = {
                "source_ip": ip,
                "failures": len(cl),
                "peak_in_window": peak,
                "accounts": users[:20],
                "account_count": len(users),
                "logon_types": logon_types,
            }
            severity = "high" if spray else "medium"
            title = (f"Password spray from {ip}: {len(cl)} failures over {len(users)} accounts"
                     if spray else f"Brute force from {ip}: {len(cl)} failures on {', '.join(users) or 'unknown'}")
            evidence = [_ref(e) for e in cl[:3]] + ([_ref(cl[-1])] if len(cl) > 3 else [])
            targeted = set(users)
            hit = [s for s in successes.get((host, ip), [])
                   if start <= s.time <= end + cfg.success_window
                   and _norm_user(s.get("TargetUserName")) in targeted]
            if hit:
                first = hit[0]
                severity = "critical"
                kind = kind + "_success"
                compromised = _norm_user(first.get("TargetUserName"))
                detail["compromised_account"] = compromised
                detail["success_time"] = first.time.isoformat()
                title += f", then a successful logon as {compromised}"
                evidence.append(_ref(first))
                end = max(end, first.time)
            findings.append(Finding(kind, severity, host, start, end, title, detail, evidence))
    return findings


# --------------------------------------------------------- privileged groups
def detect_group_changes(events: list[Event], cfg: Config) -> tuple[list[Finding], int]:
    findings, suppressed = [], 0
    allowed = {_norm_user(u) for u in cfg.allow_group_changers}
    for e in events:
        if e.event_id not in GROUP_ADD_IDS:
            continue
        group = e.get("TargetUserName").strip()
        g = group.lower()
        if g in PRIVILEGED_GROUPS:
            severity = "high"
        elif g in SEMI_PRIVILEGED_GROUPS:
            severity = "medium"
        else:
            continue
        actor = _norm_user(e.get("SubjectUserName"))
        if actor in allowed:
            suppressed += 1
            continue
        member = _norm_user(e.get("MemberName")) or e.get("MemberSid")
        findings.append(Finding(
            "admin_group_add", severity, e.host, e.time, e.time,
            f"{member} added to {group} by {actor or 'unknown'}",
            {"group": group, "scope": GROUP_ADD_IDS[e.event_id], "member": member,
             "member_sid": e.get("MemberSid"), "changed_by": actor},
            [_ref(e)],
        ))
    return findings, suppressed


# ---------------------------------------------------------------- log clears
def detect_log_clears(events: list[Event], cfg: Config) -> list[Finding]:
    out = []
    for e in events:
        if e.event_id == 1102 or (e.event_id == 104 and "system" in e.channel.lower()):
            which = "Security" if e.event_id == 1102 else (e.get("Channel") or "an event log")
            actor = _norm_user(e.get("SubjectUserName"))
            out.append(Finding(
                "log_cleared", "critical", e.host, e.time, e.time,
                f"{which} log cleared by {actor or 'unknown'}",
                {"log": which, "cleared_by": actor}, [_ref(e)],
            ))
    return out


# ------------------------------------------------------------------ services
_SUSPICIOUS_IMAGE = [
    (re.compile(r"\b(powershell|pwsh)(\.exe)?\b", re.I), "runs PowerShell"),
    (re.compile(r"(\bcmd(\.exe)?|%comspec%)\s+/[ck]\b", re.I), "runs a cmd.exe one-liner"),
    (re.compile(r"\s-(e|ec|enc|encodedcommand)\s|frombase64string", re.I), "encoded command"),
    (re.compile(r"\b(mshta|rundll32|regsvr32|certutil|bitsadmin)(\.exe)?\b", re.I), "uses a living-off-the-land binary"),
    (re.compile(r"\\(temp|tmp|appdata|users\\public|perflogs)\\", re.I), "binary in a user-writable folder"),
    (re.compile(r"^\"?\\\\", re.I), "binary on a network share"),
]
_REMOTE_EXEC = re.compile(r"^(psexesvc|paexec|remcomsvc|csexec)", re.I)


def service_reasons(name: str, image: str) -> list[str]:
    reasons = [why for rx, why in _SUSPICIOUS_IMAGE if rx.search(image or "")]
    if _REMOTE_EXEC.match(name or "") or _REMOTE_EXEC.search((image or "").rsplit("\\", 1)[-1]):
        reasons.append("remote execution tool service")
    return reasons


def detect_new_services(events: list[Event], cfg: Config) -> tuple[list[Finding], int]:
    out, suppressed = [], 0
    allowed = {s.lower() for s in cfg.allow_services}
    for e in events:
        if e.event_id == 7045:
            name, image = e.get("ServiceName"), e.get("ImagePath")
        elif e.event_id == 4697:
            name, image = e.get("ServiceName"), e.get("ServiceFileName")
        else:
            continue
        if name.lower() in allowed:
            suppressed += 1
            continue
        reasons = service_reasons(name, image)
        if any(r != "remote execution tool service" for r in reasons):
            severity = "high"
        elif reasons:
            severity = "medium"
        else:
            severity = "low"
        out.append(Finding(
            "new_service", severity, e.host, e.time, e.time,
            f"Service '{name}' installed" + (f" ({'; '.join(reasons)})" if reasons else ""),
            {"service": name, "image_path": image, "account": e.get("AccountName") or e.get("ServiceAccount"),
             "start_type": e.get("StartType"), "reasons": reasons},
            [_ref(e)],
        ))
    return out, suppressed


def detect_new_accounts(events: list[Event], cfg: Config) -> list[Finding]:
    return [
        Finding("account_created", "info", e.host, e.time, e.time,
                f"Account {_norm_user(e.get('TargetUserName'))} created by {_norm_user(e.get('SubjectUserName')) or 'unknown'}",
                {"account": _norm_user(e.get("TargetUserName")), "created_by": _norm_user(e.get("SubjectUserName"))},
                [_ref(e)])
        for e in events if e.event_id == 4720
    ]


# -------------------------------------------------------------------- chains
@dataclass
class Chain:
    host: str
    start: datetime
    end: datetime
    severity: str
    steps: list[Finding]
    linked_account: str = ""

    @property
    def title(self) -> str:
        names = []
        for f in self.steps:
            label = KIND_LABELS.get(f.kind, f.kind)
            if not names or names[-1] != label:
                names.append(label)
        return f"Possible intrusion on {self.host}: " + " -> ".join(names)

    def to_dict(self) -> dict:
        return {
            "host": self.host, "start": self.start.isoformat(), "end": self.end.isoformat(),
            "severity": self.severity, "title": self.title, "linked_account": self.linked_account,
            "steps": [f.title for f in self.steps],
        }


KIND_LABELS = {
    "password_spray": "password spray", "password_spray_success": "spray succeeded",
    "brute_force": "brute force", "brute_force_success": "brute force succeeded",
    "admin_group_add": "added to admin group", "new_service": "new service",
    "log_cleared": "log cleared", "account_created": "account created",
}


def build_chains(findings: list[Finding], cfg: Config) -> list[Chain]:
    by_host: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.severity != "info" or f.kind == "account_created":
            by_host[f.host].append(f)
    chains = []
    for host, items in by_host.items():
        items.sort(key=lambda f: f.start)
        groups: list[list[Finding]] = [[items[0]]]
        for f in items[1:]:
            if f.start - max(g.end for g in groups[-1]) <= cfg.chain_gap:
                groups[-1].append(f)
            else:
                groups.append([f])
        for g in groups:
            kinds = {f.kind for f in g}
            serious = [f for f in g if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["high"]]
            if len(kinds) < 2 or not serious:
                continue
            compromised = {f.detail.get("compromised_account") for f in g} - {None}
            members = {f.detail.get("member") for f in g if f.kind == "admin_group_add"}
            linked = sorted(compromised & members)
            critical = any(f.kind == "log_cleared" or f.kind.endswith("_success") for f in g) or bool(linked)
            chains.append(Chain(host, g[0].start, max(f.end for f in g),
                                "critical" if critical else "high", g, linked[0] if linked else ""))
    chains.sort(key=lambda c: c.start)
    return chains


@dataclass
class Result:
    findings: list[Finding]
    chains: list[Chain]
    suppressed: dict[str, int]
    event_count: int
    hosts: list[str]


def triage(events: list[Event], cfg: Config | None = None) -> Result:
    cfg = cfg or Config()
    findings = detect_logon_attacks(events, cfg)
    groups, sup_groups = detect_group_changes(events, cfg)
    services, sup_services = detect_new_services(events, cfg)
    findings += groups + detect_log_clears(events, cfg) + services + detect_new_accounts(events, cfg)
    findings.sort(key=lambda f: (f.start, f.host, f.kind))
    return Result(
        findings=findings,
        chains=build_chains(findings, cfg),
        suppressed={"group_changes": sup_groups, "services": sup_services},
        event_count=len(events),
        hosts=sorted({e.host for e in events}),
    )
