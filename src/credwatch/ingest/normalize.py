"""Normalize raw CloudTrail records without treating a changing session as a new role."""

import hashlib
import ipaddress
import json
import re
from datetime import datetime

from .models import Event

WRITE_PREFIXES = (
    "Create", "Put", "Update", "Delete", "Attach", "Run", "Modify", "Authorize", "Register",
    "Send", "Start", "Stop", "Change", "Add", "Invoke", "Publish",
)  # fmt: skip


def _sensitive_operations():
    from credwatch import ROOT

    data = json.loads((ROOT / "detections/sensitive_operations.json").read_text())
    return frozenset(data["operations"])


SENSITIVE = _sensitive_operations()


def sensitive_for(service, api):
    """1 when the operation is on the versioned high-impact list. Shared by every generator."""
    return int(f"{service.split('.')[0]}.{api}" in SENSITIVE)


def network_for(source_ip):
    """Default network label for a raw trail: an IPv4 caller's /24, an IPv6 caller's /64.

    Anything else, such as a service name, is kept as it is. A home or mobile connection hands a
    device a new IPv6 address often, and only the first half (the /64) names the network. Real
    CloudTrail showed one home connection on four different IPv6 addresses in four days.

    A site with an address plan should replace this with its own office, VPN and runner ranges.
    """
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", source_ip):
        return source_ip.rsplit(".", 1)[0] + ".0/24"
    if ":" in source_ip:
        try:
            return str(ipaddress.ip_network(f"{source_ip}/64", strict=False))
        except ValueError:
            return source_ip
    return source_ip


class Places:
    """Named address ranges. A caller inside one gets its name as the network label.

    The /24 default breaks for anything that runs inside a cloud provider. A Lambda function
    leaves from a different address on almost every run, so its role appears to arrive from a
    new network each time. Real CloudTrail from a small lab showed one hourly job on 190
    addresses in 189 different /24s in six days. Naming the provider's own ranges, by region,
    turns that into one place per region.
    """

    def __init__(self, ranges=()):
        self.tables = {}
        for cidr, label in ranges:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version == 4:
                self.tables.setdefault(net.prefixlen, {})[int(net.network_address)] = label
        self.lengths = sorted(self.tables, reverse=True)

    @classmethod
    def load(cls, aws_ranges=None, named=None, github_meta=None):
        """aws_ranges: AWS's ip-ranges.json. github_meta: GitHub's /meta. named: {cidr: label}."""
        ranges = [
            (p["ip_prefix"], f"aws:{p['region']}") for p in (aws_ranges or {}).get("prefixes", [])
        ]
        # GitHub-hosted runners sit outside AWS and change address on most runs.
        ranges += [(c, "github:actions") for c in (github_meta or {}).get("actions", [])]
        # A site's own names win over the provider list when both cover an address.
        mine = cls(list((named or {}).items()))
        table = cls(ranges)
        table.mine = mine
        return table

    mine = None

    def label(self, source_ip):
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", source_ip or ""):
            return None
        if self.mine and (hit := self.mine.label(source_ip)):
            return hit
        value = int(ipaddress.ip_address(source_ip))
        for length in self.lengths:
            hit = self.tables[length].get(value >> (32 - length) << (32 - length))
            if hit:
                return hit
        return None

    def apply(self, events):
        for e in events:
            if hit := self.label(e.source_ip):
                e.network = hit
        return events


def stage_for(api, read_only=None):
    """One stage mapping for imported trails and for every evaluation generator."""
    if api == "GetCallerIdentity":
        return "identity"
    if api.startswith("Describe"):
        return "discovery"
    if api.startswith(("List", "Get")):
        return "enumeration"
    if read_only is False or read_only == "false":
        return "write"
    if read_only is None and api.startswith(WRITE_PREFIXES):
        return "write"
    return "other"


def normalize(record, ingest_time):
    identity = record.get("userIdentity") or {}
    issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
    arn = identity.get("arn") or ""
    event_id = record["eventID"]
    account = identity.get("accountId") or record.get("recipientAccountId") or "unknown"
    role = issuer or arn
    if not issuer and ":assumed-role/" in arn:
        base = arn.rsplit("/", 1)[0]
        role = base.replace(":sts:", ":iam:").replace(":assumed-role/", ":role/")
    principal = identity.get("principalId")
    if identity.get("type") == "AssumedRole" or issuer:
        fallback = (
            arn
            if ":assumed-role/" in arn
            else (f"{role}/{principal}" if principal and ":" in principal else None)
        )
    else:
        fallback = arn or principal
    actor = identity.get("accessKeyId") or fallback or f"unattributed/{event_id}"
    if not role:
        role = f"{account}/{principal or event_id}"
    ts = int(datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00")).timestamp() * 1000)
    code = record.get("errorCode") or ""
    api = record["eventName"]
    stage = stage_for(api, record.get("readOnly"))
    args = json.dumps(record.get("requestParameters"), sort_keys=True, separators=(",", ":"))
    resources = record.get("resources") or []
    names = [
        r.get(k) or "" for k in ("ARN", "resourceName") for r in resources if isinstance(r, dict)
    ]
    params = record.get("requestParameters") or {}
    if isinstance(params, dict):
        names.extend(
            params.get(k, "")
            for k in (
                "roleSessionName",
                "roleName",
                "userName",
                "bucketName",
                "functionName",
                "policyName",
                "groupName",
            )
            if isinstance(params.get(k), str)
        )
    return Event(
        event_id=event_id,
        event_time=ts,
        ingest_time=ingest_time,
        actor=f"{account}/{actor}",
        role_arn=role,
        service=record["eventSource"],
        api=api,
        source_ip=record.get("sourceIPAddress") or "",
        network=network_for(record.get("sourceIPAddress") or ""),
        user_agent=record.get("userAgent") or "",
        subject_name=" ".join(x for x in [arn, *names] if x),
        stage=stage,
        sensitive=sensitive_for(record["eventSource"], api),
        denied=int("AccessDenied" in code or "Unauthorized" in code),
        arg_hash=hashlib.sha256(args.encode()).hexdigest()[:20],
    )
