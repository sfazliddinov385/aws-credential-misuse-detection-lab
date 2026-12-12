"""Run the detectors on public CloudTrail records. Nothing is committed to this repository.

Two sources, both pinned:
- Splunk attack_data (Apache-2.0): three small single-technique traces, checksum-pinned.
- Invictus IR aws_dataset (MIT): one hour of a real account in which Terraform builds
  infrastructure and Stratus Red Team then runs attack techniques. Pinned by git commit.

Neither source has 30 days of role history, original arrival times, a gateway or a canary
registry, so the history-based signals cannot fire. The counts show coverage, not recall.
"""

import hashlib
import json
import subprocess
import tempfile
import urllib.request
from collections import Counter
from pathlib import Path

import duckdb
import yaml

from credwatch import ROOT
from credwatch.detect.engine import detector_names, query_rows, store_events
from credwatch.ingest.loader import import_trace

REV = "282ddc739c551822584515f10fc7849d1f736bba"
FILES = {
    "T1530/aws_exfil_high_no_getobject/cloudtrail.json": "c71e5bf5d092955415d3a94f446681a1bc55a66f0d765b2cf9b3718edbf7461b",
    "T1087.004/aws_invoke_model_access_denied/cloudtrail.json": "8da5f22e842c0c8cad3213028beffb8893e1de186ae07012c5b262390b98c112",
    "T1078/aws_createaccesskey/aws_cloudtrail_events.json": "88c3aadd3cd9afc4db25fecd488b7eced3b1e0160f1f20592c043b327e853a8e",
}
INVICTUS = "https://github.com/invictus-ir/aws_dataset"
INVICTUS_REV = "4667aa9c26330bc3317ed8bd526f4b83cff13602"


def group_of(agent):
    text = agent.lower()
    if "terraform" in text:
        return "terraform"
    if "stratus-red-team" in text:
        return "stratus_red_team_detonation"
    return "other"


def rate_sessions(db):
    config = yaml.safe_load((ROOT / "detections/thresholds.yml").read_text())
    config["rate_count"] = config["reference_rate_count"]
    statement = (ROOT / "eval/rate.sql").read_text().format(**config)
    statement = statement.replace("SELECT count(*) FROM (", "").rsplit(")", 1)[0]
    return {row[0] for row in db.execute(statement).fetchall()}


def invictus(tmp):
    repo = Path(tmp) / "aws_dataset"
    subprocess.run(["git", "clone", "--quiet", INVICTUS, str(repo)], check=True, timeout=180)
    subprocess.run(["git", "-C", str(repo), "checkout", "--quiet", INVICTUS_REV], check=True)
    merged = Path(tmp) / "invictus.json"
    records = []
    for path in sorted((repo / "CloudTrail").glob("*.json")):
        records.extend(json.loads(path.read_text())["Records"])
    merged.write_text(json.dumps({"Records": records}))
    events = import_trace(merged)
    groups = {}
    for event in events:
        groups.setdefault(event.actor, Counter())[group_of(event.user_agent)] += 1
    with duckdb.connect() as db:
        store_events(db, events)
        hits = {name: {actor for actor, _ in query_rows(db, name)} for name in detector_names()}
        hits["rate_rule_55_per_minute"] = rate_sessions(db)
    busiest = sorted(groups, key=lambda a: -sum(groups[a].values()))[:6]
    return dict(
        source=INVICTUS,
        revision=INVICTUS_REV,
        license="MIT",
        events=len(events),
        credentials=len(groups),
        span="2023-07-10, about one hour",
        credentials_with_signal={name: len(found) for name, found in hits.items()},
        busiest_credentials=[
            dict(
                credential=hashlib.sha256(actor.encode()).hexdigest()[:12],
                events=sum(groups[actor].values()),
                events_by_user_agent=dict(groups[actor]),
                signals=sorted(name for name, found in hits.items() if actor in found),
            )
            for actor in busiest
        ],
    )


def evaluate():
    results = []
    with tempfile.TemporaryDirectory() as tmp, duckdb.connect() as db:
        for index, (name, digest) in enumerate(FILES.items()):
            url = f"https://media.githubusercontent.com/media/splunk/attack_data/{REV}/datasets/attack_techniques/{name}"
            with urllib.request.urlopen(url, timeout=45) as response:
                data = response.read()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"Public trace checksum changed: {name}")
            path = Path(tmp) / f"{index}.json"
            path.write_bytes(data)
            events = import_trace(path)
            store_events(db, events)
            results.append(
                dict(
                    file=name,
                    sha256=digest,
                    events=len(events),
                    actors=len({e.actor for e in events}),
                    hits={d: len(query_rows(db, d)) for d in detector_names()},
                )
            )
        hour = invictus(tmp)
    return dict(
        revision=REV,
        license="Apache-2.0",
        traces=results,
        account_hour=hour,
        limitations="No 30-day role history, original arrival times, gateway or canary registry. "
        "History-based signals cannot fire, so no session can reach two signals. "
        "Counts describe coverage on the supplied rows, not recall.",
    )


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
