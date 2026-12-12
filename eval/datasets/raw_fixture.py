"""A small raw CloudTrail trail with twelve days of history and one day to review.

It exists to check that the Splunk search over raw CloudTrail records and the Python
importer reach the same alerts. Every identifier is made up. Account 111122223333 and the
address ranges are the documentation values AWS and RFC 5737 reserve for examples.
"""

import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from credwatch.ingest.loader import import_trace, review

ACCOUNT = "111122223333"
DAY0 = datetime(2024, 3, 10, tzinfo=timezone.utc)
DANA = f"arn:aws:iam::{ACCOUNT}:user/dana"
DANA_KEY = "AKIAEXAMPLEDANA00001"
CANARY_KEY = "AKIAEXAMPLECANARY001"
INVENTORY = {"canary_ids": [CANARY_KEY], "change_roles": [f"arn:aws:iam::{ACCOUNT}:role/release"]}


class Trail:
    def __init__(self):
        self.records = []

    def add(self, when, identity, source, name, ip, agent="aws-cli/2.15.30", **extra):
        self.records.append(
            {
                "eventVersion": "1.09",
                "eventID": f"ev-{len(self.records):05}",
                "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "eventSource": f"{source}.amazonaws.com",
                "eventName": name,
                "awsRegion": "us-east-1",
                "sourceIPAddress": ip,
                "userAgent": agent,
                "userIdentity": identity,
                "recipientAccountId": ACCOUNT,
                **extra,
            }
        )


def user(arn, key):
    return {
        "type": "IAMUser",
        "arn": arn,
        "principalId": "AIDAEXAMPLE" + arn[-4:].upper(),
        "accountId": ACCOUNT,
        "accessKeyId": key,
    }


def session(role, name, key, issuer=True):
    identity = {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{name}",
        "principalId": f"AROAEXAMPLE{role.upper()}:{name}",
        "accountId": ACCOUNT,
        "accessKeyId": key,
    }
    if issuer:
        identity["sessionContext"] = {
            "sessionIssuer": {
                "type": "Role",
                "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}",
                "accountId": ACCOUNT,
                "userName": role,
            }
        }
    return identity


def daily_work(trail, day, n):
    """What the account does on an ordinary day."""
    dana = user(DANA, DANA_KEY)
    at = day + timedelta(hours=9, minutes=n)
    for i, (source, name, params) in enumerate(
        [
            ("sts", "GetCallerIdentity", None),
            ("s3", "ListBuckets", None),
            ("s3", "GetObject", {"bucketName": "team-reports", "key": f"daily/{n}.csv"}),
            ("ec2", "DescribeInstances", {"maxResults": 50}),
        ]
    ):
        trail.add(
            at + timedelta(seconds=40 * i),
            dana,
            source,
            name,
            f"198.51.100.{10 + n % 3}",
            requestParameters=params,
            readOnly=True,
        )
    # A deploy run: many quick calls on a fresh session credential.
    deploy = session("deploy", f"run-{n}", f"ASIAEXAMPLEDEPLOY{n:03}")
    at = day + timedelta(hours=11)
    for i in range(24):
        write = i % 6 == 5
        trail.add(
            at + timedelta(seconds=i),
            deploy,
            "cloudformation" if not write else "s3",
            "DescribeStacks" if not write else "PutObject",
            "203.0.113.5",
            "aws-sdk-go-v2/1.30",
            requestParameters={"stackName": f"app-{i % 4}"}
            if not write
            else {"bucketName": "artifacts", "key": f"b/{n}/{i}"},
            readOnly=not write,
        )
    # An operations role whose records carry no session issuer.
    ops = session("ops", "oncall", f"ASIAEXAMPLEOPS{n:06}", issuer=False)
    at = day + timedelta(hours=14)
    for i, name in enumerate(["DescribeAlarms", "ListMetrics", "GetMetricData"]):
        trail.add(
            at + timedelta(seconds=50 * i), ops, "monitoring", name, "198.51.100.40", readOnly=True
        )


def build():
    """Returns (history records, records to review, inventory)."""
    past = Trail()
    for n in range(12, 0, -1):
        daily_work(past, DAY0 - timedelta(days=n), n)
    today = Trail()
    today.records = []
    today.add(DAY0, user(DANA, DANA_KEY), "sts", "GetCallerIdentity", "198.51.100.10")
    today.records.clear()
    daily_work(today, DAY0, 0)
    for record in today.records:
        record["eventID"] = "now-" + record["eventID"]
    dana = user(DANA, DANA_KEY)
    # Dana's key in someone else's hands that evening: new places, new operations, a burst of
    # denials on secrets with a changed argument each time, then a write.
    at = DAY0 + timedelta(hours=19)
    steps = [
        ("sts", "GetCallerIdentity", None, None),
        ("iam", "ListUsers", None, None),
        ("iam", "ListRoles", None, None),
        ("iam", "ListAttachedUserPolicies", {"userName": "dana"}, None),
        ("iam", "GetAccountAuthorizationDetails", None, None),
        ("ec2", "DescribeSecurityGroups", None, None),
        ("ec2", "DescribeKeyPairs", None, None),
        ("lambda", "ListFunctions20150331", None, None),
        ("secretsmanager", "ListSecrets", None, None),
        ("secretsmanager", "GetSecretValue", {"secretId": "prod/db"}, "AccessDenied"),
        ("secretsmanager", "GetSecretValue", {"secretId": "prod/api"}, "AccessDenied"),
        ("secretsmanager", "GetSecretValue", {"secretId": "prod/signing"}, "AccessDenied"),
        ("ssm", "GetParametersByPath", {"path": "/prod"}, "AccessDenied"),
        ("ec2", "RunInstances", {"instanceType": "t3.micro"}, "Client.UnauthorizedOperation"),
        ("iam", "CreateAccessKey", {"userName": "dana"}, None),
        ("iam", "CreateUser", {"userName": "svc-backup"}, None),
    ]
    for i, (source, name, params, error) in enumerate(steps):
        extra = {"requestParameters": params}
        if error:
            extra["errorCode"] = error
        if name.startswith(("Create", "Run")):
            extra["readOnly"] = False
        trail_ip = "192.0.2.77" if i < 9 else "198.18.5.9"
        today.add(
            at + timedelta(seconds=2 * i + (30 if i >= 9 else 0)),
            dana,
            source,
            name,
            trail_ip,
            "Boto3/1.34.69",
            **extra,
        )
    today.records[-1]["eventID"] = "now-attack-last"
    # The same record delivered twice.
    today.records.append(dict(today.records[-1]))
    # The same source also tries two more credentials once each. Neither does enough to page
    # on its own. Together with Dana's key that is one new network on three roles.
    deploy = session("deploy", "run-0", "ASIAEXAMPLEDEPLOY000")
    ops = session("ops", "oncall", "ASIAEXAMPLEOPS000000", issuer=False)
    today.add(at + timedelta(minutes=3), deploy, "sts", "GetCallerIdentity", "192.0.2.80")
    today.add(at + timedelta(minutes=4), ops, "sts", "GetCallerIdentity", "192.0.2.81")
    # A registered canary key used once.
    stranger = user(f"arn:aws:iam::{ACCOUNT}:user/backup-reader", CANARY_KEY)
    today.add(DAY0 + timedelta(hours=20), stranger, "sts", "GetCallerIdentity", "192.0.2.99")
    # A session that names itself the way published agent tooling does.
    labelled = session("ops", "probe-i7", "ASIAEXAMPLEOPSLABEL1", issuer=False)
    today.add(
        DAY0 + timedelta(hours=21),
        labelled,
        "monitoring",
        "DescribeAlarms",
        "198.51.100.40",
        readOnly=True,
    )
    # A planned release by a role the owner registered as change.
    release = session("release", "ship-1", "ASIAEXAMPLERELEASE01")
    today.add(
        DAY0 + timedelta(hours=22),
        release,
        "sts",
        "AssumeRole",
        "203.0.113.5",
        requestParameters={
            "roleSessionName": "ship-1",
            "roleArn": f"arn:aws:iam::{ACCOUNT}:role/deploy",
        },
        resources=[
            {
                "ARN": f"arn:aws:iam::{ACCOUNT}:role/deploy",
                "accountId": ACCOUNT,
                "type": "AWS::IAM::Role",
            }
        ],
    )
    for n, record in enumerate(today.records):
        if not record["eventID"].startswith("now-"):
            record["eventID"] = f"now-{n:05}"
    return past.records, today.records, INVENTORY


def reference():
    """The Python importer's view of the trail: (records to review, enriched events, history, as-of)."""
    past, today, inventory = build()
    with tempfile.TemporaryDirectory() as tmp:
        before, now = Path(tmp) / "history.json", Path(tmp) / "today.json"
        before.write_text(json.dumps(past), encoding="utf-8")
        now.write_text(json.dumps(today), encoding="utf-8")
        events = import_trace(now, inventory["canary_ids"])
        history = review(events, import_trace(before), inventory)
    return today, events, history, min(e.event_time for e in events)
