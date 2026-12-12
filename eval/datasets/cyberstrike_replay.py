"""Replay of a real AI-assisted AWS intrusion, rebuilt from a public report.

Elastic Security Labs described one server running the CyberStrikeAI tooling that used stolen
credentials for eight AWS identities in four accounts between 30 September and 16 October
2026. The report gives the order of the calls, the gaps between them and the identities. It
does not publish raw CloudTrail records.
https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion

This file rebuilds that sequence as CloudTrail records and runs the detectors on it. What comes
from the report: which identity made which call, in what order, on which day, the gaps inside
each phase, one external source address for everything, and the calls the report says were a
first for the identity. What is invented here, because the report does not give it: account
IDs, key IDs, clock times of day, the address (a documentation range), and two weeks of
ordinary activity for each identity so the role-history rules have something to compare with.

Two readings of "what was normal" are scored. `stated` treats a call as new for an identity
only where the report says so. `likely` also treats as new the calls a service account or an
instance role has no ordinary reason to make.
"""

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from credwatch import ROOT
from credwatch.detect.engine import config
from credwatch.ingest.loader import DAY, History
from credwatch.ingest.normalize import normalize
from credwatch.report.packet import packet

SOURCE = "203.0.113.11"  # stands in for the single external address in the report
ACCOUNTS = {"A": "111111111111", "B": "222222222222", "C": "333333333333", "D": "444444444444"}
START = datetime(2026, 9, 30, tzinfo=timezone.utc)

# name: (account, kind, ordinary calls, ordinary source address)
IDENTITIES = {
    "email-svc-user": (
        "A",
        "user",
        [("ses", "SendRawEmail"), ("ses", "GetSendQuota")],
        "198.51.100.20",
    ),
    "cert-renew-user": (
        "A",
        "user",
        [
            ("acm", "DescribeCertificate"),
            ("acm", "ImportCertificate"),
            ("route53", "ChangeResourceRecordSets"),
        ],
        "198.51.100.21",
    ),
    "logship-user-1": (
        "C",
        "user",
        [("logs", "PutLogEvents"), ("logs", "DescribeLogStreams")],
        "198.51.100.30",
    ),
    "logship-user-2": (
        "B",
        "user",
        [("logs", "PutLogEvents"), ("logs", "DescribeLogStreams")],
        "198.51.100.31",
    ),
    "named-user": (
        "D",
        "user",
        [("s3", "ListBuckets"), ("s3", "GetObject"), ("ec2", "DescribeInstances")],
        "198.51.100.40",
    ),
    "app-role": (
        "A",
        "role",
        [("s3", "GetObject"), ("logs", "PutLogEvents"), ("ec2", "DescribeTags")],
        "10.0.1.15",
    ),
    "nonprod-role": (
        "A",
        "role",
        [("s3", "GetObject"), ("logs", "PutLogEvents"), ("secretsmanager", "GetSecretValue")],
        "10.0.2.15",
    ),
    "container-role": (
        "A",
        "role",
        [("ecr", "GetAuthorizationToken"), ("logs", "PutLogEvents"), ("ssm", "GetParameter")],
        "10.0.3.15",
    ),
}
# Calls the report itself describes as a first or as rare for the identity.
STATED_NEW = {
    ("sts", "GetCallerIdentity"),
    ("secretsmanager", "GetSecretValue"),
    ("ssm", "SendCommand"),
}


def minutes(*parts):
    return timedelta(minutes=parts[0], seconds=parts[1] if len(parts) > 1 else 0)


def timeline():
    """(day offset, time of day, identity, service, call, repeat, gap between repeats)."""
    steps = []

    def add(day, base, offset, who, service, call, repeat=1, gap=timedelta(0)):
        steps.append((day, timedelta(hours=base) + offset, who, service, call, repeat, gap))

    # 30 September, phase 1: checking which stolen keys work.
    add(0, 2, minutes(0), "email-svc-user", "sts", "GetCallerIdentity")
    add(0, 2, minutes(22), "email-svc-user", "sts", "GetSessionToken")
    add(0, 2, minutes(26), "cert-renew-user", "sts", "GetCallerIdentity")
    add(0, 2, minutes(27), "email-svc-user", "sts", "GetSessionToken")
    # Three checks inside one second. The report lists the two log-shipping users.
    add(
        0,
        2,
        minutes(51),
        "logship-user-1",
        "sts",
        "GetCallerIdentity",
        2,
        timedelta(milliseconds=400),
    )
    add(0, 2, minutes(51), "logship-user-2", "sts", "GetCallerIdentity")
    # 30 September, phase 2: an instance role's stolen session.
    add(0, 9, minutes(0), "app-role", "secretsmanager", "GetSecretValue")
    add(0, 9, minutes(198), "app-role", "ec2", "DescribeInstanceAttribute")
    add(
        0,
        9,
        minutes(370),
        "app-role",
        "ec2",
        "DescribeInstanceAttribute",
        56,
        timedelta(microseconds=2518),
    )
    # 1 October.
    for who in ("email-svc-user", "cert-renew-user", "logship-user-1", "logship-user-2"):
        add(1, 3, minutes(0), who, "sts", "GetCallerIdentity")
    add(1, 3, minutes(0, 1), "app-role", "secretsmanager", "GetSecretValue")
    add(1, 3, minutes(0, 14), "app-role", "ec2", "DescribeInstanceAttribute")
    add(1, 3, minutes(250), "nonprod-role", "secretsmanager", "GetSecretValue")
    add(1, 3, minutes(254), "nonprod-role", "secretsmanager", "GetSecretValue")
    # 2 October.
    add(2, 5, minutes(0), "container-role", "ssm", "GetParameter")
    add(2, 5, minutes(0, 29), "container-role", "ssm", "SendCommand")
    # 16 October, after a 14-day gap.
    add(16, 4, minutes(0), "named-user", "sts", "GetSessionToken")
    add(16, 4, minutes(117), "logship-user-1", "sts", "GetCallerIdentity")
    add(16, 4, minutes(187), "logship-user-2", "sts", "GetCallerIdentity")
    return steps


def identity(name, when):
    account, kind, _, _ = IDENTITIES[name]
    number = ACCOUNTS[account]
    if kind == "user":
        return {
            "type": "IAMUser",
            "arn": f"arn:aws:iam::{number}:user/{name}",
            "principalId": "AIDAEXAMPLE" + name[:6].upper().replace("-", ""),
            "accountId": number,
            "accessKeyId": "AKIAEXAMPLE" + name.upper().replace("-", "")[:9],
        }
    # Instance credentials rotate about every six hours. The intruder holds whichever session
    # key the instance is using at that moment, so both appear under one key ID.
    window = int(when.timestamp() // (6 * 3600))
    session = "i-0" + name.replace("-", "")[:8] + "0example"
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{number}:assumed-role/{name}/{session}",
        "principalId": f"AROAEXAMPLE{name[:4].upper()}:{session}",
        "accountId": number,
        "accessKeyId": f"ASIA{name[:4].upper()}{window:012d}",
        "sessionContext": {
            "sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{number}:role/{name}"}
        },
    }


def record(index, when, name, service, call, address, tag):
    return {
        "eventVersion": "1.09",
        "eventID": f"{tag}-{index:05}",
        # Whole seconds, as CloudTrail records them. The burst therefore shares one second.
        "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": f"{service}.amazonaws.com",
        "eventName": call,
        "sourceIPAddress": address,
        "userAgent": "Boto3/1.35.0" if tag == "intruder" else "aws-sdk/normal",
        "userIdentity": identity(name, when),
        "recipientAccountId": ACCOUNTS[IDENTITIES[name][0]],
        "requestParameters": {"n": index} if call == "DescribeInstanceAttribute" else None,
    }


def ordinary(day):
    """Each identity's own work on one day: its usual calls from its usual place."""
    out = []
    for n, (name, (_, _, calls, address)) in enumerate(IDENTITIES.items()):
        for i in range(12):
            service, call = calls[i % len(calls)]
            when = day + timedelta(hours=1 + 2 * i, minutes=7 * n)
            out.append(record(len(out), when, name, service, call, address, f"own{day:%m%d}"))
    return out


def load(raw):
    """Normalize one record. Delivery delay is left out: this replay asks what the rules see,
    not how soon."""
    when = datetime.fromisoformat(raw["eventTime"].replace("Z", "+00:00"))
    return normalize(raw, int(when.timestamp() * 1000))


def replay(reading):
    history = History()
    events = []
    for back in range(14, 0, -1):
        for raw in ordinary(START - timedelta(days=back)):
            events.append(load(raw))
    for e in events:
        history.observe(e)
    if reading == "stated":
        # Anything the report does not call new is taken as already familiar.
        roles = {e.role_arn for e in events}
        calls = {(s, c) for _, _, _, s, c, _, _ in timeline()} - STATED_NEW
        first = min(e.event_time for e in events)
        for role in roles:
            for service, call in calls:
                for day in (first // DAY, first // DAY + 1):
                    history.mark(role, ("api", f"{service}.amazonaws.com", call), day)

    steps = timeline()
    days = []
    for offset in sorted({s[0] for s in steps}):
        day = START + timedelta(days=offset)
        raws, ours = ordinary(day), []
        for _, at, who, service, call, repeat, gap in (s for s in steps if s[0] == offset):
            for k in range(repeat):
                ours.append(
                    record(len(ours), day + at + k * gap, who, service, call, SOURCE, "intruder")
                )
        batch = []
        for raw in raws + ours:
            e = load(raw)
            history.enrich(e, int(day.timestamp() * 1000))
            batch.append(e)
        report = packet(batch)
        ids = {r["eventID"] for r in ours}
        mine = defaultdict(set)
        for e in batch:
            if e.event_id in ids:
                mine[e.actor].add(e.event_id)
        pages = [
            {
                "credential": a["actor"],
                "view": a["view"],
                "signals": a["signals"],
                "severity": a["severity"],
            }
            for a in report["alerts"]
            if set(a["evidence_ids"]) & ids
        ]
        false_pages = [a["actor"] for a in report["alerts"] if not set(a["evidence_ids"]) & ids]
        leads = defaultdict(set)
        with_rows = _signal_rows(batch)
        for signal, rows in with_rows.items():
            for actor, evidence in rows:
                if set(evidence.split(",")) & ids:
                    leads[_role(batch, actor)].add(signal)
        rate = _rate(batch, ids)
        touched = sorted({e.role_arn.rsplit("/", 1)[1] for e in batch if e.event_id in ids})
        days.append(
            {
                "date": f"{day:%Y-%m-%d}",
                "intruder_calls": len(ours),
                "identities_used": touched,
                "pages": pages,
                "pages_on_normal_work": false_pages,
                "single_signals": {k: sorted(v) for k, v in sorted(leads.items())},
                "most_calls_in_one_minute_by_one_credential": rate,
                "identities_seen_from_the_one_new_address": len(touched),
            }
        )
        for e in batch:
            history.observe(e)
    return days


def _signal_rows(batch):
    import duckdb

    from credwatch.detect.engine import detector_names, query_rows, store_events

    with duckdb.connect() as db:
        store_events(db, batch)
        return {
            name: query_rows(db, name)
            for name in detector_names()
            if name not in ("correlation", "slow_correlation", "shared_new_source")
        }


def _role(batch, actor):
    return next(e.role_arn.rsplit("/", 1)[1] for e in batch if e.actor == actor)


def _rate(batch, ids):
    best = 0
    by = defaultdict(list)
    for e in batch:
        if e.event_id in ids:
            by[e.actor].append(e.event_time)
    for times in by.values():
        times.sort()
        for i, t in enumerate(times):
            best = max(best, sum(1 for u in times[i:] if u - t < 60000))
    return best


def run():
    cfg = config()
    result = {
        "source": "https://www.elastic.co/security-labs/threat-command/cyberstrikeai-aws-cloudtrail-intrusion",
        "kind": "reconstruction from a published report, not the original logs",
        "rate_rule_thresholds": {
            "tuned": cfg["rate_count"],
            "reference": cfg["reference_rate_count"],
        },
        "readings": {name: replay(name) for name in ("stated", "likely")},
    }
    return result


if __name__ == "__main__":
    out = ROOT / "eval/results/real-case-cyberstrikeai.json"
    out.write_text(json.dumps(run(), indent=2) + "\n", encoding="utf-8")
    print(Path(out).name)
