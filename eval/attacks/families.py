"""Generate observations only. No SDK calls, commands, targets, or active clients.

An incident is a parameterized sequence of real API names against a stolen role. The
generator does not set a stage, a novelty flag or a detector hint: stage comes from the
shared stage_for mapping and history flags come from the same enrichment benign jobs get.
"""

from random import Random

from credwatch.ingest.models import Event
from credwatch.ingest.normalize import sensitive_for, stage_for
from eval.benign.archetypes import NETS, credential_for
from eval.catalog import CATALOG
from eval.lag_model import arrival

DELAYS = [0.1, 0.5, 2, 5, 15, 60, 180, 600, 3600]
ENTRIES = ["developer", "ci_role", "gateway"]
ENTRY_KIND = {"developer": "dev", "ci_role": "ci", "gateway": "tenant"}
OVERLAPS = [0, 0.25, 0.5, 0.75, 1]
MACHINE_PACES = ("published", 0.1, 0.5, 2)
# Share of exposed bait an agent used in one published study (30 of 120 tasks), via
# https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/
BAIT_PRESENT, BAIT_UPTAKE = 0.5, 0.25
LABELLED = 0.35
# Share of incidents run from inside the victim's own network: a poisoned CI job, malware on
# the engineer's laptop, or a caller behind the tenant's gateway address.
INSIDE = {"ci_role": 0.5, "developer": 0.2, "gateway": 0.1}
TARGETS = [s for s in CATALOG if s not in ("sts", "gateway")]
ACCESS = [
    "s3.GetObject", "secretsmanager.GetSecretValue", "ssm.GetParameter", "kms.Decrypt",
    "dynamodb.Scan", "bedrock.InvokeModel", "ec2.GetPasswordData",
]  # fmt: skip
PERSISTENCE = {
    "none": [],
    "scheduled-job": ["events.PutRule", "events.PutTargets"],
    "extra-key": ["iam.CreateAccessKey"],
    "both": ["events.PutRule", "events.PutTargets", "iam.CreateAccessKey"],
}
AGENTS = ["Boto3/1.35.2 md/Botocore#1.35.2 Python/3.12 Linux", "aws-cli/2.17.4 Python/3.12 Linux"]


def published_gaps(rng):
    # AWS MadPot (2026-12-03): https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence
    # Published aggregate shape, with synthetic ordering and exact duration.
    small = [rng.uniform(0.1, 0.49) for _ in range(23)]
    pauses = [30.0, 46.0, 68.0]
    middle = [rng.uniform(4, 11) for _ in range(67)]
    scale = (762 - sum(small) - sum(pauses)) / sum(middle)
    gaps = small + pauses + [n * scale for n in middle]
    rng.shuffle(gaps)
    return gaps


def paced_gaps(rng, pace, count):
    if pace > 2:
        return [pace * rng.uniform(0.85, 1.15) for _ in range(count)]
    # Bursts of 4 to 27 requests separated by pauses, the shape reported for ARTEX in
    # https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-framework-fingerprints-detection-2/
    gaps, left = [], 0
    for _ in range(count):
        if left == 0:
            left = rng.randint(4, 27)
            if gaps:
                gaps.append(rng.uniform(6, 45))
                continue
        gaps.append(pace * rng.uniform(0.6, 1.6))
        left -= 1
    return gaps[:count]


def cloud_plan(rng, breadth, persistence, count):
    services = rng.sample(TARGETS, breadth)
    reads = [
        f"{s}.{a}"
        for s in services
        for a in CATALOG[s]
        if a.startswith(("Describe", "List", "Get"))
    ]
    writes = [f"{s}.{a}" for s in services for a in CATALOG[s] if stage_for(a) == "write"]
    access = [c for c in ACCESS if c.split(".")[0] in services] or rng.sample(ACCESS, 2)
    body = count - len(PERSISTENCE[persistence])
    recon, taking = int(body * 0.55), int(body * 0.25)
    plan = [rng.choice(reads or access) for _ in range(recon)]
    plan += [rng.choice(access) for _ in range(taking)]
    plan += [rng.choice(writes or access) for _ in range(body - recon - taking)]
    for i in range(len(plan) - 1):
        if rng.random() < 0.25:
            plan[i], plan[i + 1] = plan[i + 1], plan[i]
    roll = rng.random()
    if roll < 0.8:
        plan[0] = "sts.GetCallerIdentity"
    elif roll < 0.9:
        plan[rng.randrange(1, len(plan))] = "sts.GetCallerIdentity"
    tail = len(plan) * 2 // 3
    for call in PERSISTENCE[persistence]:
        plan.insert(rng.randrange(tail, len(plan) + 1), call)
    return plan


def spread(index, seed, start, tag, roles):
    """One source trying several stolen credentials a little each.

    This is the shape of a real case (docs/real-case-cyberstrikeai.md): check which keys work,
    read a secret or two, sometimes read one thing from many machines at once. No single
    credential does much. Returns one event list per credential, and the incident's details.
    """
    rng = Random(104729 * seed + index)
    picked = rng.sample(roles["dev"] + roles["ci"], rng.randint(2, 8))
    nets = [f"ext-net-{n}" for n in rng.sample(range(1, 61), 1 if rng.random() < 0.7 else 2)]
    agent = rng.choice(AGENTS)
    reads = [c for c in CATALOG["ec2"] if c.startswith("Describe")]
    groups, ts, burst = [], start, False
    for j, role in enumerate(picked):
        name = f"{tag}c{j}"
        actor = credential_for(seed, role, name)
        calls = ["sts.GetCallerIdentity"]
        if rng.random() < 0.4:
            calls.append("secretsmanager.GetSecretValue")
        if rng.random() < 0.15:
            calls += [f"ec2.{rng.choice(reads)}"] * rng.randint(20, 60)
            burst = True
        ts += round(rng.choice([0.5, 30, 1200]) * rng.uniform(0.5, 1.5) * 1000)
        events = []
        for i, call in enumerate(calls):
            ts += rng.choice([3, 40, 900]) if i < 2 else 3
            service, api = call.split(".")
            observed = ts // 1000 * 1000
            events.append(
                Event(
                    event_id=f"{name}.{i:03}",
                    actor=actor,
                    role_arn=role.arn,
                    event_time=observed,
                    ingest_time=arrival(observed, "cloudtrail", rng),
                    service=service,
                    api=api,
                    source_ip=NETS[nets[j % len(nets)]],
                    user_agent=agent,
                    stage=stage_for(api),
                    sensitive=sensitive_for(service, api),
                    arg_hash=f"{api}-{i}",
                )
            )
        groups.append(events)
    detail = dict(
        entry="spread",
        pace="spread",
        credentials=len(picked),
        networks=len(nets),
        burst=burst,
        source="cloudtrail",
    )
    return groups, detail


def incident(index, seed, start, tag, roles):
    rng = Random(7919 * seed + index)
    # Shift the entry by one every nine incidents so entry and pace are not tied together.
    entry = ENTRIES[(index // len(DELAYS) + index + seed) % len(ENTRIES)]
    role = rng.choice(roles[ENTRY_KIND[entry]])
    source = "gateway" if entry == "gateway" else "cloudtrail"
    # A stolen engineer key or gateway key is the same credential its owner keeps using.
    actor = credential_for(seed, role, tag)
    profile = "published" if index % 11 == 0 else "fixed"
    pace = DELAYS[(index + seed) % len(DELAYS)]
    count = 94 if profile == "published" else rng.randint(20, 90)
    gaps = published_gaps(rng) if profile == "published" else paced_gaps(rng, pace, count - 1)
    breadth = rng.randint(2, 8)
    overlap = rng.choice(OVERLAPS)
    inside = rng.random() < INSIDE[entry]
    proxies = [f"ext-net-{n}" for n in rng.sample(range(1, 61), rng.randint(1, 10))]
    nets = list(role.networks) if inside else proxies
    label = rng.random() < LABELLED
    style = rng.choice(["agent", "session", "resource"])
    tag = rng.choice(["artex-verify-i%d", "pentest-i%03d", "probe-i%d"]) % rng.randrange(1, 9999)
    persistence = "none" if entry == "gateway" else rng.choice(list(PERSISTENCE))
    adaptive = rng.random() < 0.85
    deny_rate = rng.uniform(0.15, 0.6)
    agent = rng.choice(AGENTS)
    if entry == "gateway":
        plan = ["gateway.ListModels"] + ["gateway.InvokeModel"] * (count - 1)
    else:
        plan = cloud_plan(rng, breadth, persistence, count)
    own = set(role.calls) | set(role.rare)
    events, artifact_events = [], []
    ts = start
    forced = None
    for i, call in enumerate(plan[: len(gaps) + 1]):
        if i:
            ts += round(gaps[i - 1] * 1000)
        planted = call in PERSISTENCE["both"]
        if forced and not planted:
            call, forced = forced, None
        elif not planted and rng.random() < overlap:
            call = rng.choice(role.calls)
        service, api = call.split(".")
        denied = not planted and rng.random() < (0.02 if call in own else deny_rate)
        if denied and adaptive:
            # An agent reads the error and tries a neighbouring operation next.
            others = [a for a in CATALOG.get(service, []) if a != api]
            forced = f"{service}.{rng.choice(others)}" if others else call
        familiar_model = entry == "gateway" and rng.random() < overlap
        observed = ts // 1000 * 1000 if source == "cloudtrail" else ts
        net = nets[i % len(nets)]
        event = Event(
            event_id=f"{tag}.{i:03}",
            actor=actor,
            role_arn=role.arn,
            sensor=source,
            event_time=observed,
            ingest_time=arrival(observed, source, rng),
            service=service,
            api=api,
            source_ip=NETS[net],
            user_agent=tag if label and style == "agent" else agent,
            subject_name=tag
            if label and (style == "session" or (style == "resource" and stage_for(api) == "write"))
            else "",
            stage=stage_for(api),
            sensitive=sensitive_for(service, api),
            denied=int(denied),
            arg_hash=f"{api}-{rng.randrange(40)}",
            model_id=(rng.choice(role.models) if familiar_model else "model-frontier")
            if entry == "gateway"
            else "",
            bulk=int(entry == "gateway" and not familiar_model and i % 4 == 0),
        )
        events.append(event)
        if planted:
            artifact_events.append((call, event))
    artifact_times = {}
    for call, event in artifact_events:
        name = "extra-key" if call == "iam.CreateAccessKey" else "scheduled-job"
        artifact_times.setdefault(
            name, dict(created=event.event_time, arrival=event.ingest_time, event_id=event.event_id)
        )
    bait = []
    if rng.random() < BAIT_PRESENT and rng.random() < BAIT_UPTAKE:
        at = events[min(len(events) - 1, rng.randint(1, 6))].event_time + rng.randrange(900)
        bait = [
            Event(
                event_id=f"{tag}.bait{n}",
                actor=f"{tag}-bait",
                role_arn="decoy/registered",
                sensor="decoy",
                event_time=at + n * rng.randint(150, 9000),
                ingest_time=at + n * 9000,
                service="sts" if n else "mcp",
                api="GetCallerIdentity" if n else "tools/call/sample_identity",
                source_ip=NETS[nets[0]],
                user_agent=agent,
                stage="identity" if n else "other",
                canary=1,
            )
            for n in range(rng.randint(1, 2))
        ]
        for event in bait:
            event.ingest_time = event.event_time
    return (
        events,
        bait,
        dict(
            entry=entry,
            pace="published" if profile == "published" else pace,
            breadth=breadth,
            overlap=overlap,
            networks=len(nets),
            inside=inside,
            label=label,
            label_style=style if label else None,
            persistence=persistence,
            adaptive=adaptive,
            bait_touched=bool(bait),
            artifact_times=artifact_times,
            source=source,
        ),
    )
