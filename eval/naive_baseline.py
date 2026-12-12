"""A rolling rate rule. Each inferred credential session can page once."""

import json
from random import Random

import duckdb
import yaml

from credwatch import ROOT
from credwatch.detect.engine import store_events

from .benign.archetypes import WORKLOADS, benign_events, environment


def baseline(seed=19, days=30):
    config = yaml.safe_load((ROOT / "detections/thresholds.yml").read_text())
    config["rate_count"] = config["reference_rate_count"]
    rows = []
    rng = Random(seed)
    roles = environment(seed)
    for day in range(days):
        for job, workload in enumerate(WORKLOADS[:5]):
            start = 1704067200000 + day * 86400000 + job * 3600000
            role = rng.choice(roles[workload.role_kind])
            rows.extend(benign_events(workload, role, start, f"{day}-{job}", rng))
    with duckdb.connect() as db:
        store_events(db, rows)
        statement = (ROOT / "eval/rate.sql").read_text().format(**config)
        alarm_count = db.execute(statement).fetchone()[0]
    return dict(
        seed=seed,
        days=days,
        events=len(rows),
        benign_sessions=days * 5,
        alerts=alarm_count,
        false_alerts_per_day=alarm_count / days,
    )


if __name__ == "__main__":
    print(json.dumps(baseline(), indent=2))
