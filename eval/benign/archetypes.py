"""Benign cloud jobs built from real API names, several roles per kind and per-role history.

Every event's stage comes from the shared stage_for mapping. Sizes and paces are synthetic
choices, documented in eval/README.md. They are not fitted to any production account.
"""

from dataclasses import dataclass, field
from random import Random

from credwatch.ingest.models import Event
from credwatch.ingest.normalize import sensitive_for, stage_for
from eval.catalog import ALL, READS, calls
from eval.lag_model import arrival

ACCOUNT = "arn:aws:iam::000000000000:role/"


@dataclass(frozen=True)
class Workload:
    name: str
    role_kind: str
    size: tuple[int, int]
    gap_ms: tuple[int, int]
    denied_rate: float
    per_day: float  # declared sessions per day in the reference account mix
    human: bool = False
    sensor: str = "cloudtrail"


@dataclass
class Role:
    arn: str
    kind: str
    calls: list[str]
    rare: list[str]
    networks: list[str]
    agent: str
    models: list[str] = field(default_factory=list)
    blocked: frozenset = frozenset()


WORKLOADS = [
    Workload("terraform", "terraform", (150, 600), (120, 400), 0.01, 8),
    Workload("ci_oidc", "ci", (30, 120), (300, 900), 0.01, 30),
    Workload("controller", "controller", (60, 200), (400, 600), 0.002, 24),
    Workload("posture_scanner", "scanner", (300, 900), (90, 220), 0.0, 1),
    Workload("new_pipeline", "ci", (30, 120), (300, 900), 0.06, 0.2),
    Workload("terraform_new_module", "terraform", (150, 600), (120, 400), 0.03, 0.5),
    Workload("debug_permissions", "dev", (15, 50), (3000, 40000), 0.6, 3, human=True),
    Workload("sdk_retry", "app", (50, 300), (150, 600), 0.85, 1),
    Workload("incident_responder", "responder", (30, 120), (2000, 20000), 0.1, 0.1, human=True),
    Workload("region_failover", "ci", (30, 120), (300, 900), 0.04, 0.05),
    Workload("developer", "dev", (10, 40), (4000, 60000), 0.03, 20, human=True),
    Workload("gateway_tenant", "tenant", (20, 200), (500, 5000), 0.01, 20, sensor="gateway"),
    # An application team ships a feature that uses services the role never used. Nobody
    # registers it as a change. This is the honest hard case for the history-based signals.
    Workload("feature_rollout", "app", (50, 300), (150, 600), 0.02, 0.3),
]

KINDS = {
    # kind: (roles per environment, call pool, calls per role, user agent)
    "terraform": (
        4,
        calls("ec2", "iam", "s3", "rds", "kms", "logs", "route53", "elasticloadbalancing",
              "cloudformation", "autoscaling", "sts"),
        30,
        "APN/1.0 HashiCorp/1.0 Terraform/1.9.8",
    ),
    "ci": (6, calls("sts", "ecr", "ecs", "s3", "lambda", "cloudformation", "logs"), 14,
           "aws-cli/2.17.4 Python/3.12 Linux exec-env/github-actions"),
    "controller": (3, calls("ec2", "elasticloadbalancing", "autoscaling", "eks"), 8,
                   "aws-sdk-go-v2/1.30 os/linux controller"),
    "scanner": (1, READS, len(READS), "posture-audit/5.1 Boto3/1.35 Python/3.12"),
    "dev": (5, calls("s3", "logs", "cloudwatch", "lambda", "dynamodb", "sqs", "sts", "ssm"), 12,
            "aws-cli/2.17.4 Python/3.12 Darwin"),
    "app": (3, calls("s3", "dynamodb", "sqs", "sns", "kms"), 6, "aws-sdk-java/2.26 Linux app"),
    "responder": (1, calls("cloudtrail", "guardduty", "iam", "config", "sts"), 10,
                  "aws-cli/2.17.4 Python/3.12 Windows"),
    "tenant": (6, ["gateway.InvokeModel", "gateway.ListModels"], 2, "openai-python/1.51"),
}  # fmt: skip

# Static IP-to-network table for the synthetic addresses. A network stands for an ASN-level
# label: office egress, hosted CI runner ranges, home and mobile providers, tenant NAT pools
# and unrelated external networks. eval/benign/networks.json is written from this table.
NETS = {f"corp-{i}": f"192.0.2.{10 + i}" for i in range(8)}
NETS.update({f"runner-{i}": f"203.0.113.{10 + i}" for i in range(4)})
NETS.update({f"isp-{i}": f"198.18.0.{10 + i}" for i in range(30)})
NETS.update({f"nat-{i}": f"198.18.1.{10 + i}" for i in range(10)})
NETS.update({f"ext-net-{i}": f"198.51.100.{i}" for i in range(1, 61)})
NETS.update({f"office-{i}": f"198.18.2.{10 + i}" for i in range(10)})
CORP = [NETS[f"corp-{i}"] for i in range(8)]
# Engineers and gateway tenants hold long-lived keys, so every session of one of these roles,
# and anyone who steals the key, shows up under the same credential ID. CI, Terraform,
# application and responder roles get fresh session credentials on each run.
SHARED_KINDS = {"dev", "tenant"}


def credential_for(seed, role, tag):
    """The credential a session presents: the role's standing key, or a per-run session."""
    if role.kind in SHARED_KINDS:
        return f"s{seed}-key-{role.arn.rsplit('/', 1)[1]}"
    return tag


LOOKALIKE_NAMES = ["i18n-assets-deploy", "build-i386", "k8s-liveness-probe", "pentest-team-ro"]


def environment(seed):
    """Stable roles for one synthetic account."""
    rng = Random(9001 + seed)
    roles = {}
    for kind, (count, pool, own, agent) in KINDS.items():
        for n in range(count):
            picked = rng.sample(pool, min(own, len(pool)))
            cut = max(1, len(picked) // 8) if kind != "tenant" else 0
            role = Role(
                arn=f"{ACCOUNT}{kind}-{n}",
                kind=kind,
                calls=picked[cut:] if cut else picked,
                rare=picked[:cut],
                networks=[f"corp-{rng.randrange(6)}"],
                agent=agent,
            )
            if kind == "ci" and n % 2 == 0:
                role.networks = [f"runner-{i}" for i in range(4)]  # hosted runners
            if kind == "dev":
                role.networks.append(f"isp-{rng.randrange(10)}")  # the engineer's home provider
            if kind == "tenant":
                role.models = rng.sample(["model-a", "model-b", "model-c", "model-d"], 2)
            if kind == "scanner":
                role.blocked = frozenset(rng.sample(READS, len(READS) // 4))
            roles.setdefault(kind, []).append(role)
    return roles


def warm_history(history, roles, start, day_ms, rng):
    """Thirty earlier days of each role's own calls, with realistic gaps for rare ones."""
    automated = {w.role_kind for w in WORKLOADS if not w.human and w.gap_ms[1] <= 2000}
    for day in range(-30, 0):
        for group in roles.values():
            for role in group:
                at = start + day * day_ms + rng.randrange(day_ms)
                if role.kind in automated and rng.random() < 0.7:
                    # The same summary observe() would reach from that day's rapid calls.
                    history.mark(role.arn, ("paced",), at // day_ms)
                for call, chance in [(c, 0.7) for c in role.calls] + [(c, 0.06) for c in role.rare]:
                    if rng.random() < chance:
                        service, api = call.split(".")
                        history.observe(
                            Event(
                                event_id="h", event_time=at, ingest_time=at, actor="history",
                                role_arn=role.arn, service=service, api=api,
                                network=rng.choice(role.networks),
                                model_id=rng.choice(role.models) if role.models else "",
                            )
                        )  # fmt: skip


def benign_events(workload, role, start, actor, rng: Random, tag=None):
    tag = tag or actor
    name = workload.name
    count = rng.randint(*workload.size)
    mean_gap = rng.uniform(*workload.gap_ms)
    # Where the session comes from. Most sessions use one familiar network. The rest are the
    # ordinary reasons a role shows up somewhere new.
    places = [rng.choice(role.networks)]
    roll = rng.random()
    if name == "region_failover":
        places = ["corp-7"] + rng.sample([f"nat-{i}" for i in range(10)], rng.randint(1, 2))
    elif role.kind == "dev" and roll < 0.10:
        places.append(f"isp-{rng.randrange(10, 30)}")  # hotspot or cafe alongside the usual one
    elif role.kind == "dev" and roll < 0.15:
        places = rng.sample([f"isp-{i}" for i in range(10, 30)], rng.randint(2, 3))  # travelling
    elif role.kind == "tenant" and roll < 0.03:
        places = [f"nat-{rng.randrange(10)}"]  # NAT address change
    elif role.kind == "tenant" and roll < 0.05:
        places = rng.sample([f"nat-{i}" for i in range(10)], rng.randint(2, 3))  # NAT pool move
    session = f"{role.kind}-run-{rng.randrange(10**6)}"
    if rng.random() < 0.08:
        session = rng.choice(LOOKALIKE_NAMES)
    if name == "posture_scanner" and rng.random() < 0.02:
        session = f"pentest-i{rng.randrange(2, 40)}-audit"
    module = []
    if name in ("terraform_new_module", "feature_rollout"):
        outside = sorted({c.split(".")[0] for c in ALL} - {c.split(".")[0] for c in role.calls})
        module = calls(*rng.sample(outside, 2))
    wide = rng.sample(READS, 25) if name == "incident_responder" else []
    if name == "debug_permissions":
        # Someone working out why a new call is refused: a few operations outside their history.
        wide = rng.sample([c for c in ALL if c not in role.calls], 3)
    # Most planned infrastructure changes are registered before they run.
    registered = int(name == "terraform_new_module" and rng.random() < 0.8)
    retry = rng.choice(role.calls)
    scan = sorted(READS)
    tenant_model = rng.random() < 0.03
    batch = rng.random() < 0.1
    instant = start
    for index in range(count):
        if workload.human:
            instant += int(rng.lognormvariate(0, 0.7) * mean_gap)
        elif name == "controller":
            instant += int(mean_gap * rng.uniform(0.95, 1.05))
        else:
            instant += max(1, int(rng.expovariate(1 / mean_gap)))
        if name == "posture_scanner":
            call = scan[index % len(scan)]
        elif name == "sdk_retry":
            call = retry
        elif name in ("ci_oidc", "new_pipeline", "region_failover") and index == 0:
            call = "sts.GetCallerIdentity"
        elif module and rng.random() < 0.25:
            call = rng.choice(module)
        elif wide and rng.random() < 0.5:
            call = rng.choice(wide)
        elif role.rare and rng.random() < 0.02:
            call = rng.choice(role.rare)
        else:
            call = rng.choice(role.calls)
        service, api = call.split(".")
        if name == "posture_scanner":
            denied = call in role.blocked
        else:
            denied = rng.random() < workload.denied_rate
        if name == "sdk_retry":
            arg = "same"
        elif name == "debug_permissions":
            arg = str(rng.randrange(6))
        else:
            arg = f"{api}-{rng.randrange(3)}"
        observed = instant // 1000 * 1000 if workload.sensor == "cloudtrail" else instant
        yield Event(
            event_id=f"{tag}.{index}",
            event_time=observed,
            ingest_time=arrival(observed, workload.sensor, rng),
            actor=actor,
            role_arn=role.arn,
            sensor=workload.sensor,
            service=service,
            api=api,
            source_ip=NETS[places[index // 8 % len(places)]],
            user_agent=role.agent,
            subject_name=session,
            denied=int(denied),
            arg_hash=arg,
            stage=stage_for(api),
            sensitive=sensitive_for(service, api),
            model_id=("model-new" if tenant_model else rng.choice(role.models))
            if role.models
            else "",
            bulk=int(batch and role.kind == "tenant" and index % 5 == 0),
            change_window=registered,
        )


# Several roles start working from one new place on the same day: a new office, a new VPN
# exit, a new runner range. It is generated on one day in five so there are enough samples,
# and weighted back to about once every three weeks. Half are registered as planned change.
MOVE = Workload("network_move", "dev", (10, 40), (4000, 60000), 0.03, 0.225, human=True)
MOVE_CHANCE = 0.2
MOVE_REGISTERED = 0.5


def move_sessions(roles, start, tag, seed, rng: Random):
    """One network move: (role, events) for three to six engineer and CI roles."""
    place = NETS[f"office-{rng.randrange(10)}"]
    registered = int(rng.random() < MOVE_REGISTERED)
    jobs = {w.name: w for w in WORKLOADS}
    picked = rng.sample(roles["dev"] + roles["ci"], rng.randint(3, 6))
    for n, role in enumerate(picked):
        job = jobs["developer" if role.kind == "dev" else "ci_oidc"]
        name = f"{tag}m{n}"
        begin = start + n * rng.randrange(60000, 3600000)
        events = list(benign_events(job, role, begin, credential_for(seed, role, name), rng, name))
        for e in events:
            e.source_ip = place
            e.change_window = registered
        yield events
