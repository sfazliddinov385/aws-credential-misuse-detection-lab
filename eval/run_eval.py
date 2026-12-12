"""Replay independent cohorts in arrival order. Ground truth is joined only after scoring."""

import argparse
import bisect
import json
import math
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
from random import Random
from statistics import median

import duckdb

from credwatch import ROOT
from credwatch.detect.engine import config, day_view, store_events
from credwatch.ingest.loader import DAY, History
from eval.attacks.families import MACHINE_PACES, incident, spread
from eval.benign.archetypes import (
    MOVE,
    MOVE_CHANCE,
    SHARED_KINDS,
    WORKLOADS,
    benign_events,
    credential_for,
    environment,
    move_sessions,
    warm_history,
)
from eval.response import response_outcome

START = 1706745600000
SIGNALS = {
    "canary_tripwire": "trip",
    "novel_service_fanout": "fanout",
    "error_pivot_cadence": "pivot_hit",
    "machine_cadence_session": "cadence",
    "pooled_key_egress_abuse": "pooled",
    "self_label_fingerprint": "fingerprint",
    "unfamiliar_model_use": "model_hit",
    "sensitive_first_use": "sensitive_hit",
}
VOTES = list(SIGNALS.values())[1:]
# The ninth signal looks across credentials, so it is not a per-session field.
CROSS = "shared_new_source"
ALL_SIGNALS = [*SIGNALS, CROSS]
# Signals that do not depend on speed. In the day view two of these on one credential page.
# Unfamiliar networks count there only when something else new came from those networks.
DAY_VOTES = ["fanout", "fingerprint", "model_hit", "sensitive_hit"]
LINKS = {
    "fanout": "far_apis>={novel_min}",
    "sensitive_hit": "far_sensitive>={min_sensitive}",
    "model_hit": "far_gateway=1",
    "fingerprint": "fingerprint=1",
}
TUNE_SEEDS = list(range(0, 10))
# Retired held-out sets, never reported as unseen:
# - 10-19 were inspected while designing the day view and the network, model and
#   sensitive-operation signals.
# - 20-29 showed 7 pages in 4,500 routine automation sessions, which led to the
#   machine-paced-role rule.
# - 30-39 were scored with every session on its own credential (518 of 600 incidents found
#   at 0.68 false pages a day). Shared long-lived keys were then added to the benchmark.
# - 50-59 were scored after those fixes: 522 of 600 incidents at 0.64 false pages a day. Then a
#   real case replayed from a public report showed the rules could not see one source using
#   several credentials a little each. A cross-credential signal, a matching attack family
#   and a matching benign job (several roles moving to a new network) were added.
# - 40-49 were the first shared-key run: 492 of 600 incidents at 1.04 false pages a day, over
#   the 1.0 gate. Two causes were fixed afterwards. Jobs on shared keys were generated five a
#   day and then reweighted, which overcounted day-view pages, so they now run at their real
#   daily count. And thresholds were tuned right up to the gate, so tuning now stops at 0.8.
RETIRED_SEEDS = list(range(10, 60))
HELD_SEEDS = list(range(60, 70))
NETWORKS = json.loads((ROOT / "eval/benign/networks.json").read_text())


def cohorts(seed, days, repeats):
    rng = Random(141 + seed)
    roles = environment(seed)
    history = History()
    warm_history(history, roles, START, DAY, rng)
    pending = []
    for day in range(days):
        cutoff = START + day * DAY
        future = []
        for event in pending:
            if event.ingest_time < cutoff:
                history.observe(event)
            else:
                future.append(event)
        pending = future
        events, truth = [], []

        def collect(group, metadata):
            for e in group:
                e.network = NETWORKS.get(e.source_ip, "")
                history.enrich(e, cutoff)
            events.extend(group)
            times = sorted(e.event_time for e in group)
            if metadata["kind"] == "incident":
                ordered = sorted(group, key=lambda e: (e.event_time, e.event_id))
                metadata["observed_context"] = [
                    (e.network, bool(e.warm and not e.novel)) for e in ordered
                ]
            truth.append(
                dict(
                    actor=group[0].actor,
                    seed=seed,
                    day=day,
                    start=times[0],
                    times=times,
                    # Networks this record used that its role had not used before. The scorer
                    # needs them to tell which sessions a cross-credential alert points at.
                    new_nets=sorted(
                        {
                            (e.network, e.event_time // DAY)
                            for e in group
                            if e.warm and e.new_network
                        }
                    ),
                    **metadata,
                )
            )

        for j, job in enumerate(WORKLOADS):
            # Jobs on long-lived keys run at their declared daily count, so each key has a
            # realistic day and a day-view page is counted once, with no reweighting.
            count = round(job.per_day) if job.role_kind in SHARED_KINDS else repeats
            for rep in range(count):
                tag = f"s{seed}d{day}w{j}r{rep}"
                start = (
                    cutoff
                    + int((rep + 0.15) * DAY / (count + 1))
                    + j * 60000
                    + rng.randrange(20000)
                )
                role = rng.choice(roles[job.role_kind])
                if job.name == "new_pipeline":
                    role = replace(role, arn=f"{role.arn}-new-{day}-{rep}")
                actor = credential_for(seed, role, tag)
                group = list(benign_events(job, role, start, actor, rng, tag))
                collect(group, dict(kind="benign", family=job.name, source=job.sensor))
        for k in range(2):
            index = day * 2 + k
            actor = f"s{seed}d{day}i{k}"
            # Any time of day, so an intruder on a shared key can overlap its owner's work.
            start = cutoff + rng.randrange(DAY - 2 * 3600000)
            group, bait, detail = incident(index, seed, start, actor, roles)
            collect(group, dict(kind="incident", family=detail["entry"], incident=actor, **detail))
            if bait:
                collect(
                    bait,
                    dict(
                        kind="incident",
                        family="bait",
                        incident=actor,
                        bait_record=True,
                        **{**detail, "source": "decoy"},
                    ),
                )
        if day % 3 == seed % 3:
            # One source trying several stolen credentials a little each.
            tag = f"s{seed}d{day}x"
            groups, detail = spread(day, seed, cutoff + rng.randrange(DAY - 2 * HOUR), tag, roles)
            for group in groups:
                collect(group, dict(kind="incident", family="spread", incident=tag, **detail))
        if rng.random() < MOVE_CHANCE:
            # Several roles start working from one new place the same day.
            tag = f"s{seed}d{day}n"
            for group in move_sessions(roles, cutoff + rng.randrange(DAY // 2), tag, seed, rng):
                collect(group, dict(kind="benign", family=MOVE.name, source="cloudtrail"))
        pending.extend(events)
        yield events, truth


def prepare_snapshots(db, events, cfg, first, seed=0):
    store_events(db, events)
    # Cross-credential view: for each network and day, the order in which roles first showed
    # up there as a network new to them, and the hourly run at which each one was visible.
    db.execute(
        ("CREATE TABLE campaign AS " if first else "INSERT INTO campaign ")
        + f"""WITH hits AS (
          SELECT network, event_time // {DAY} AS day, role_arn, min(ingest_time) AS seen,
            min(change_window) AS registered
          FROM events WHERE warm=1 AND new_network=1 AND network<>'' GROUP BY 1,2,3
        )
        SELECT {seed} AS seed, network, day,
          row_number() OVER (PARTITION BY network, day ORDER BY seen, role_arn) AS roles,
          ((seen + {HOUR} - 1) // {HOUR}) * {HOUR} AS tick,
          min(registered) OVER (PARTITION BY network, day) AS change_all
        FROM hits"""
    )
    # Session view: replay each credential session at every polling instant at which one of its
    # events arrived, using only what had arrived by then. Sessions are found on the full
    # stream first so a long-lived key is not replayed in full at every poll.
    db.execute(f"""CREATE OR REPLACE TEMP TABLE observations AS
        WITH ordered AS (
          SELECT *, lag(event_time) OVER (PARTITION BY actor, role_arn ORDER BY event_time, event_id) AS prior
          FROM events
        ), arrivals AS (
          SELECT * EXCLUDE(prior),
            CASE WHEN sensor='cloudtrail' THEN {cfg["poll_ms"]} ELSE {cfg["owned_poll_ms"]} END AS step,
            sum(CASE WHEN prior IS NULL OR event_time-prior > {cfg["idle_ms"]} THEN 1 ELSE 0 END)
              OVER (PARTITION BY actor, role_arn ORDER BY event_time, event_id ROWS UNBOUNDED PRECEDING) AS run
          FROM ordered
        ), ticks AS (
          SELECT DISTINCT actor, role_arn, run, ((ingest_time+step-1)//step)*step AS tick FROM arrivals
        )
        SELECT a.* EXCLUDE(actor, step, run), a.actor || '@' || t.run || '@' || t.tick AS actor
        FROM arrivals a JOIN ticks t
          ON a.actor=t.actor AND a.role_arn=t.role_arn AND a.run=t.run AND a.ingest_time<=t.tick""")
    template = (ROOT / "detections/sessions.sql").read_text().split(", signals AS (")[0]
    # Exclude presentation strings and calculate a rolling rate over the same visible prefix.
    anchor = "SELECT *, CASE WHEN stage IN"
    if anchor not in template:
        raise ValueError("sessions.sql changed; update the rate anchor")
    template = template.replace(
        anchor,
        """SELECT *,
      count(*) OVER (PARTITION BY actor,role_arn,sid ORDER BY event_time
        RANGE BETWEEN {rate_window_ms} PRECEDING AND CURRENT ROW) AS rate,
      CASE WHEN stage IN""",
    )
    template = template.replace(
        "string_agg(event_id,',' ORDER BY event_id) AS evidence",
        "max(rate) AS max_rate, max(ingest_time) AS last_arrival",
    )
    # Fit time cutoffs on the same visible prefix without rescanning the raw stream for each trial.
    aggregates = []
    for value in cfg["tuning_grid"]["owned_fast_ms"]:
        aggregates.append(
            f"count_if(gap BETWEEN 0 AND CASE WHEN sensor='cloudtrail' THEN {cfg['cloud_fast_ms']} ELSE {value} END) AS fast_{value}"
        )
    for value in cfg["tuning_grid"]["pause_ms"]:
        aggregates.append(f"count_if(gap BETWEEN {value} AND {cfg['idle_ms']}) AS pauses_{value}")
    for value in cfg["tuning_grid"]["pivot_ms"]:
        aggregates.append(
            f"count_if(previous_denied=1 AND previous_novel=1 AND gap BETWEEN 1 AND {value} AND (operation<>previous_operation OR arg_hash<>previous_args)) AS pivots_{value}"
        )
    template = template.replace(
        "max(rate) AS max_rate", ", ".join(["max(rate) AS max_rate", *aggregates])
    )
    session = template.replace("FROM events WINDOW", "FROM observations WINDOW").format_map(cfg)
    db.execute(
        ("CREATE TABLE features_all AS " if first else "INSERT INTO features_all ")
        + session
        + """ SELECT * EXCLUDE(actor), split_part(actor,'@',1) AS actor,
          split_part(actor,'@',3)::BIGINT AS tick FROM features"""
    )
    # Day view: each credential's calendar day so far, re-judged at every hour in which one of
    # its events arrived. This is a search over "today" that runs once an hour.
    db.execute(f"""CREATE OR REPLACE TEMP TABLE day_observations AS
        WITH arrivals AS (
          SELECT *, event_time // {DAY} AS bucket,
            ((ingest_time + {HOUR} - 1) // {HOUR}) * {HOUR} AS tick
          FROM events
        ), ticks AS (SELECT DISTINCT actor, role_arn, bucket, tick FROM arrivals)
        SELECT a.* EXCLUDE(actor, bucket, tick), a.actor || '@' || t.bucket || '@' || t.tick AS actor
        FROM arrivals a JOIN ticks t
          ON a.actor=t.actor AND a.role_arn=t.role_arn AND a.bucket=t.bucket AND a.ingest_time<=t.tick""")
    day = day_view(template, "sql").replace("FROM events WINDOW", "FROM day_observations WINDOW")
    db.execute(
        ("CREATE TABLE features_day AS " if first else "INSERT INTO features_day ")
        + day.format_map(cfg)
        + """ SELECT * EXCLUDE(actor), split_part(actor,'@',1) AS actor, sid AS day,
          split_part(actor,'@',3)::BIGINT AS tick FROM features"""
    )


def truth_sessions(records, idle_ms):
    """Ground truth per credential session, the unit an alert is raised on.

    Events from every job and incident on one credential are merged in time order and split
    on the idle gap. A session is an incident session when it holds any incident event, even
    if most of it is the owner's own work.
    """
    by_actor = defaultdict(list)
    for index, record in enumerate(records):
        for moment in record["times"]:
            by_actor[record["actor"]].append((moment, index))
    sessions = []
    for actor, points in by_actor.items():
        points.sort()
        begin = 0
        for i in range(1, len(points) + 1):
            if i < len(points) and points[i][0] - points[i - 1][0] <= idle_ms:
                continue
            chunk, begin = points[begin:i], i
            members = [records[ix] for ix in dict.fromkeys(ix for _, ix in chunk)]
            attacks = [r for r in members if r["kind"] == "incident"]
            lead = attacks[0] if attacks else members[0]
            sessions.append(
                {
                    **{k: v for k, v in lead.items() if k not in ("observed_context", "times")},
                    "kind": "incident" if attacks else "benign",
                    "incident_ids": [r.get("incident", r["actor"]) for r in attacks],
                    # First moment the intruder acted in this session. Only the scorer uses it.
                    "attack_start": min(
                        (m for m, ix in chunk if records[ix]["kind"] == "incident"), default=None
                    ),
                    "shared_with_owner": bool(attacks) and len(attacks) < len(members),
                    "start": chunk[0][0],
                    "end": chunk[-1][0],
                    "times": [moment for moment, _ in chunk],
                    "session_key": (actor, chunk[0][0]),
                    "new_nets": sorted({n for r in members for n in r.get("new_nets", ())}),
                }
            )
    return sessions


HOUR = 3600000
TRUTH = {}
ATTACK = {}
PLACES = {}


def attach_truth(db, truth):
    # Only the scorer sees these intervals. first_event identifies which complete session
    # contains a visible fragment even when delayed events later renumber its SQL sid.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "windows.ndjson"
        with path.open("w", encoding="utf-8") as stream:
            for row in truth:
                stream.write(
                    json.dumps({key: row[key] for key in ("actor", "start", "end", "seed")}) + "\n"
                )
        db.execute(
            """CREATE TEMP TABLE truth_windows AS SELECT actor,start AS start_ms,"end" AS end_ms,seed
                   FROM read_json(?,format='newline_delimited',columns={actor:'VARCHAR',start:'BIGINT','end':'BIGINT',seed:'INTEGER'})""",
            [str(path)],
        )
    db.execute("""CREATE TABLE scored_features AS
        SELECT f.*,t.start_ms,t.seed FROM features_all f JOIN truth_windows t
        ON f.actor=t.actor AND f.first_event BETWEEN t.start_ms AND t.end_ms""")
    counts = db.execute(
        "SELECT (SELECT count(*) FROM features_all),(SELECT count(*) FROM scored_features)"
    ).fetchone()
    if counts[0] != counts[1]:
        raise ValueError("A visible session failed unique ground-truth attribution")
    db.execute("""CREATE TABLE scored_day AS
        SELECT f.*, s.seed FROM features_day f
        JOIN (SELECT DISTINCT actor, seed FROM truth_windows) s ON f.actor=s.actor""")
    TRUTH.clear()
    ATTACK.clear()
    PLACES.clear()
    for row in sorted(truth, key=lambda r: r["start"]):
        TRUTH.setdefault(row["actor"], []).append(
            (row["start"], row["end"], row["session_key"], row["attack_start"])
        )
        if row["attack_start"] is not None:
            ATTACK[row["session_key"]] = row["attack_start"]
        for network, day in row["new_nets"]:
            PLACES.setdefault((row["seed"], network, day), []).append(
                (row["start"], row["end"], row["session_key"], row["attack_start"])
            )


def earliest(*ticks):
    seen = [t for t in ticks if t is not None]
    return min(seen) if seen else None


def score(db, cfg, seeds, all_rules=True):
    """First poll at which each rule fires, per truth session."""
    chosen = ",".join(str(seed) for seed in seeds)

    def signals(table):
        tail = (ROOT / "detections/sessions.sql").read_text().split(", signals AS (")[1]
        tail = tail.replace("FROM features", f"FROM {table}").format_map(cfg)
        for field, setting in [
            ("fast", "owned_fast_ms"),
            ("pauses", "pause_ms"),
            ("pivots", "pivot_ms"),
        ]:
            tail = re.sub(r"\b" + field + r"\b", f"{field}_{cfg[setting]}", tail)
        return tail.rsplit(")", 1)[0] + f" WHERE seed IN ({chosen}))"

    def votes(fields):
        return "+".join(fields) + f">={cfg['agreement']}"

    def page(fields, trip=True):
        # Same severity rule as report/packet.py: a cold role or a session wholly inside a
        # registered change window is a medium-severity lead and does not page.
        behavior = f"({votes(fields)} AND warm=1 AND change_all=0)"
        return ("trip=1 OR " if trip else "") + behavior

    def first_hits(table, expressions):
        cols = ", ".join(
            f'min(tick) FILTER (WHERE {expr}) AS "{name}"' for name, expr in expressions.items()
        )
        sql = (
            "WITH signals AS ("
            + signals(table)
            + " SELECT actor,start_ms,"
            + cols
            + " FROM signals GROUP BY actor,start_ms"
        )
        return {
            (row[0], row[1]): dict(zip(expressions, row[2:])) for row in db.execute(sql).fetchall()
        }

    def day_votes(drop=None):
        fields = [v for v in DAY_VOTES if v != drop]
        if drop == "pooled":
            return votes(fields)
        link = " OR ".join(e.format_map(cfg) for v, e in LINKS.items() if v != drop)
        return f"({votes(fields)} OR (pooled=1 AND ({link})))"

    def day_page(drop=None):
        return f"({day_votes(drop)} AND warm=1 AND change_all=0)"

    session = {"session_only": page(VOTES), "naive": f"max_rate>={cfg['rate_count']}"}
    day = {"day_only": day_page()}
    if all_rules:
        session.update(SIGNALS)
        session["any_session"] = "trip=1 OR " + votes(VOTES)
        day["any_day"] = day_votes()
        session["naive_reference"] = f"max_rate>={cfg['reference_rate_count']}"
        for signal, field in SIGNALS.items():
            session["s_without_" + signal] = page(
                [v for v in VOTES if v != field], trip=field != "trip"
            )
            day["d_without_" + signal] = day_page(field)
    by_session = first_hits("scored_features", session)
    # A page that was already up before the intruder's first action did not find the intruder.
    for key, began in ATTACK.items():
        row = by_session.get(key)
        for name in row or ():
            if row[name] is not None and row[name] <= began:
                row[name] = None
    # Day view, per credential and calendar day: the first hourly run at which the rule holds.
    # If the intruder had already acted by then, the page is credited to the intruder's
    # sessions that had started. Otherwise it is a false page on the day's first normal session.
    cols = ", ".join(f'min(tick) FILTER (WHERE {expr}) AS "{name}"' for name, expr in day.items())
    sql = (
        "WITH signals AS ("
        + signals("scored_day")
        + " SELECT actor,day,"
        + cols
        + " FROM signals GROUP BY actor,day"
    )
    by_day = defaultdict(dict)
    for actor, bucket, *ticks in db.execute(sql).fetchall():
        lo, hi = bucket * DAY, (bucket + 1) * DAY
        touching = [t for t in TRUTH.get(actor, ()) if t[0] < hi and t[1] >= lo]
        attacks = [t for t in touching if t[3] is not None]
        normal = [t for t in touching if t[3] is None][:1]
        for name, tick in zip(day, ticks):
            if tick is None:
                continue
            found = [t for t in attacks if t[3] < tick]
            for _, _, key, _ in found or normal:
                by_day[key][name] = earliest(by_day[key].get(name), tick)
    # Cross-credential view: one network new to several roles on one day. Credit goes to the
    # intruder's sessions on that network if the intruder had acted by then, else it is a
    # false page on the first normal session there.
    by_place = defaultdict(dict)
    rows = db.execute(
        f"SELECT seed, network, day, tick, change_all FROM campaign "
        f"WHERE roles={cfg['campaign_roles']} AND seed IN ({chosen})"
    ).fetchall()
    for seed, network, bucket, tick, change_all in rows:
        there = sorted(PLACES.get((seed, network, bucket), ()))
        found = [t for t in there if t[3] is not None and t[3] < tick]
        normal = [t for t in there if t[3] is None][:1]
        for _, _, key, _ in found or normal:
            names = ["any_place"] if change_all else ["any_place", "place"]
            for name in names:
                by_place[key][name] = earliest(by_place[key].get(name), tick)
    result = {}
    for key, row in by_session.items():
        wide = by_day.get(key, {})
        place = by_place.get(key, {})
        merged = {
            "combined": earliest(row["session_only"], wide.get("day_only"), place.get("place")),
            "naive": row["naive"],
        }
        if all_rules:
            merged.update({name: row[name] for name in SIGNALS})
            merged[CROSS] = place.get("place")
            merged["session_only"] = row["session_only"]
            merged["naive_reference"] = row["naive_reference"]
            merged["any_severity"] = earliest(
                row["any_session"], wide.get("any_day"), place.get("any_place")
            )
            for signal in SIGNALS:
                merged["without_" + signal] = earliest(
                    row["s_without_" + signal], wide.get("d_without_" + signal), place.get("place")
                )
            merged["without_" + CROSS] = earliest(row["session_only"], wide.get("day_only"))
        result[key] = merged
    return result


def fit(db, cfg, train, seeds):
    grid = cfg["tuning_grid"]
    selected = {key: values[0] for key, values in grid.items()}
    trials = []

    def trial(params, rule):
        scores = score(db, cfg | params, seeds, all_rules=False)
        incidents = defaultdict(bool)
        for r in train:
            for incident_id in r["incident_ids"]:
                incidents[incident_id] |= scores[r["session_key"]][rule] is not None
        rate, fired, _ = daily_false_alerts(
            [r for r in train if r["kind"] == "benign"], scores, rule
        )
        return dict(
            thresholds=params.copy(),
            rule=rule,
            recall=sum(incidents.values()) / len(incidents),
            false_alerts=sum(fired.values()),
            rate=rate,
            protected_pages=sum(fired[name] for name in PROTECTED),
        )

    def rank(row):
        # Predeclared order: no pages on routine automation, then the false-page budget,
        # then incident recall, then fewer false pages. The tuning budget sits below the
        # gate so ordinary differences between accounts do not push unseen accounts over it.
        inside = row["rate"] <= cfg["tuning_false_alerts_per_day"]
        return (
            row["protected_pages"] == 0,
            inside,
            # Over budget, the only goal is to get back under it.
            row["recall"] if inside else -row["rate"],
            -row["rate"],
        )

    # Two passes: the first gets under the budget, the second wins back detection inside it.
    for _ in range(2):
        for key, values in grid.items():
            tested = [trial(selected | {key: value}, "combined") for value in values]
            trials.extend(tested)
            selected[key] = max(tested, key=rank)["thresholds"][key]
    rates = [trial({"rate_count": value}, "naive") for value in cfg["rate_candidates"]]
    trials.extend(rates)
    # The plain rate rule cannot get under the budget at any setting, so it is compared at the
    # setting that catches the most attacks.
    budget = cfg["tuning_false_alerts_per_day"]
    best = max(rates, key=lambda row: (row["rate"] <= budget, row["recall"], -row["rate"]))
    selected["rate_count"] = best["thresholds"]["rate_count"]
    return selected, trials


def wilson(hits, n, z=1.96):
    if not n:
        return [0.0, 1.0]
    p = hits / n
    width = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    center = (p + z * z / (2 * n)) / (1 + z * z / n)
    return [max(0, center - width), min(1, center + width)]


FAMILIES = [*WORKLOADS, MOVE]
MIX = {w.name: w.per_day for w in FAMILIES}
PROTECTED = ["terraform", "ci_oidc", "controller"]


def daily_false_alerts(benign, scores, rule):
    """Expected false alerts per day under the declared session mix in archetypes.py."""
    total = Counter(r["family"] for r in benign)
    fired = Counter(r["family"] for r in benign if scores[r["session_key"]][rule] is not None)
    # fsum gives the same correctly rounded total on every Python version. Plain sum() changed
    # its float behavior in Python 3.12, which made results differ in the last digit.
    rate = math.fsum(MIX[name] * fired[name] / total[name] for name in total)
    return rate, fired, total


def metrics(truth, scores, rule, exposure):
    inc = [r for r in truth if r["kind"] == "incident"]
    ben = [r for r in truth if r["kind"] == "benign"]
    hits = sum(scores[r["session_key"]][rule] is not None for r in inc)
    weighted, fp, sessions_by_family = daily_false_alerts(ben, scores, rule)
    n = len(inc)
    p = hits / n
    z = 1.96
    width = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    center = (p + z * z / (2 * n)) / (1 + z * z / n)
    delay = defaultdict(list)
    completed = []
    for r in inc:
        at = scores[r["session_key"]][rule]
        if at is not None:
            delay[r["source"]].append((at - r["start"]) / 1000)
            completed.append(bisect.bisect_right(r["times"], at))

    def stats(values):
        s = sorted(values)
        return (
            dict(n=len(s), median=median(s), p95=s[math.ceil(0.95 * len(s)) - 1])
            if s
            else dict(n=0, median=None, p95=None)
        )

    return dict(
        hits=hits,
        total=n,
        recall=p,
        ci95=[max(0, center - width), min(1, center + width)],
        false_alerts=sum(fp.values()),
        false_alerts_per_day=weighted,
        false_alerts_per_oversampled_day=sum(fp.values()) / exposure,
        false_by_family={w.name: fp[w.name] for w in FAMILIES},
        benign_sessions_by_family={w.name: sessions_by_family[w.name] for w in FAMILIES},
        detection_seconds={
            source: stats(delay[source]) for source in ["cloudtrail", "decoy", "gateway"]
        },
        actions_before_detection=stats(completed),
    )


def run(out, quick=False, scale=None):
    out.mkdir(parents=True, exist_ok=True)
    cfg = config()
    tune_seeds, held_seeds, days, repeats = scale or (
        (TUNE_SEEDS[:2], HELD_SEEDS[:2], 3, 1) if quick else (TUNE_SEEDS, HELD_SEEDS, 30, 5)
    )
    all_seeds = [*tune_seeds, *held_seeds]
    truth = []
    with (
        tempfile.TemporaryDirectory() as tmp,
        duckdb.connect(str(Path(tmp) / "replay.duckdb")) as db,
    ):
        db.execute("SET threads=3")
        count = 0
        first = True
        for position, seed in enumerate(all_seeds):
            batch = []
            for day, (events, records) in enumerate(cohorts(seed, days, repeats)):
                count += len(events)
                truth.extend(records)
                batch.extend(events)
                if (day + 1) % 5 == 0 or day == days - 1:
                    prepare_snapshots(db, batch, cfg, first=first, seed=seed)
                    first = False
                    batch = []
            print(f"Prepared account {position + 1}/{len(all_seeds)}: {count:,} events", flush=True)
        split_truth = truth_sessions(truth, cfg["idle_ms"])
        attach_truth(db, split_truth)
        tune = [r for r in split_truth if r["seed"] in tune_seeds]
        held = [r for r in split_truth if r["seed"] in held_seeds]
        chosen, trials = fit(db, cfg, tune, tune_seeds)
        selected = cfg | chosen
        scores = score(db, selected, held_seeds)
    by_rule = {
        name: metrics(held, scores, name, len(held_seeds) * days)
        for name in next(iter(scores.values()))
    }
    sessions = []
    incident_ticks = defaultdict(list)
    for r in held:
        if r["kind"] != "incident":
            continue
        ticks = scores[r["session_key"]]
        for incident_id in r["incident_ids"]:
            incident_ticks[incident_id].append(ticks)
        sessions.append(
            {
                **{k: v for k, v in r.items() if k not in ("times", "session_key")},
                "actions": len(r["times"]),
                "detected": {k: v for k, v in ticks.items() if not k.startswith("without_")},
            }
        )
    # Spread incidents use several credentials, so they have several truth records each. They
    # are reported on their own and are not part of the 600 single-credential incidents.
    spread_rows = {}
    for r in truth:
        if r["seed"] in held_seeds and r.get("entry") == "spread":
            ticks = [t for t in incident_ticks[r["incident"]]]
            row = spread_rows.setdefault(
                r["incident"],
                dict(
                    incident=r["incident"],
                    seed=r["seed"],
                    credentials=r["credentials"],
                    networks=r["networks"],
                    burst=r["burst"],
                    start=r["start"],
                    detected={
                        k: min((t[k] for t in ticks if t[k] is not None), default=None)
                        for k in ("combined", CROSS, "session_only", "naive", "without_" + CROSS)
                    },
                ),
            )
            row["start"] = min(row["start"], r["start"])
    spread_list = list(spread_rows.values())

    def spread_share(rows, rule="combined"):
        hits = sum(r["detected"][rule] is not None for r in rows)
        return dict(hits=hits, total=len(rows), ci95=wilson(hits, len(rows)))

    spread_report = dict(
        all={k: spread_share(spread_list, k) for k in ("combined", "without_" + CROSS, "naive")},
        by_credentials={
            str(n): spread_share([r for r in spread_list if r["credentials"] == n])
            for n in sorted({r["credentials"] for r in spread_list})
        },
        three_or_more=spread_share([r for r in spread_list if r["credentials"] >= 3]),
    )
    incidents = []
    for r in truth:
        if r["seed"] not in held_seeds or r["kind"] != "incident" or r.get("bait_record"):
            continue
        if r.get("entry") == "spread":
            continue
        rows = incident_ticks[r["incident"]]
        ticks = {
            key: min((row[key] for row in rows if row[key] is not None), default=None)
            for key in rows[0]
        }
        at = ticks["combined"]
        outcome = response_outcome(r, at, cfg)
        context = r["observed_context"]
        incidents.append(
            {
                **{k: v for k, v in r.items() if k not in ("times", "observed_context")},
                "actions": len(r["times"]),
                "sessions": len(rows),
                "shared_key": r["entry"] in ("developer", "gateway"),
                "observed_networks": len({n for n, _ in context if n}),
                "observed_baseline_overlap": sum(f for _, f in context) / len(context),
                "detected": ticks,
                "delay_seconds": (at - r["start"]) / 1000 if at is not None else None,
                "actions_before_detection": bisect.bisect_right(r["times"], at)
                if at is not None
                else len(r["times"]),
                **outcome,
            }
        )
    rules = [k for k in incidents[0]["detected"]]
    machine = [r for r in incidents if r["pace"] in MACHINE_PACES]
    medium = [r for r in incidents if r["pace"] in (5, 15)]
    slow = [r for r in incidents if r["pace"] not in MACHINE_PACES and r["pace"] >= 60]

    def share(rows, rule):
        hits = sum(r["detected"][rule] is not None for r in rows)
        return dict(
            hits=hits,
            total=len(rows),
            recall=hits / len(rows) if rows else None,
            ci95=wilson(hits, len(rows)),
        )

    def split_by(field, rows=None):
        rows = incidents if rows is None else rows
        return {
            str(value): share([r for r in rows if r[field] == value], "combined")
            for value in sorted({r[field] for r in rows}, key=str)
        }

    def time_to_page(rows):
        """Seconds from the intruder's first action to the first page, for found incidents."""
        values = sorted(r["delay_seconds"] for r in rows if r["delay_seconds"] is not None)
        if not values:
            return dict(n=0, median=None, p90=None)
        return dict(
            n=len(values), median=median(values), p90=values[math.ceil(0.9 * len(values)) - 1]
        )

    hidden = [r for r in incidents if not r["label"] and not r["bait_touched"]]
    by_incident = dict(
        all={rule: share(incidents, rule) for rule in rules},
        machine_pace={rule: share(machine, rule) for rule in rules},
        medium_pace={rule: share(medium, rule) for rule in rules},
        slow_pace={rule: share(slow, rule) for rule in rules},
        by_pace=split_by("pace"),
        by_entry=split_by("entry"),
        by_adaptive=split_by("adaptive"),
        by_inside=split_by("inside"),
        by_shared=split_by("shared_key"),
        time_to_page=dict(
            machine_pace=time_to_page(machine),
            medium_pace=time_to_page(medium),
            slow_pace=time_to_page(slow),
        ),
        no_label_no_bait=share(hidden, "combined") if hidden else None,
        machine_no_label_no_bait=share(
            [r for r in hidden if r["pace"] in MACHINE_PACES], "combined"
        ),
        bait_touched=sum(r["bait_touched"] for r in incidents),
        labelled=sum(r["label"] for r in incidents),
    )
    machine_recall = by_incident["machine_pace"]["combined"]["recall"] if machine else None
    result = dict(
        mode="quick" if quick else "full",
        events=count,
        benign_events=sum(len(r["times"]) for r in truth if r["kind"] == "benign"),
        tune_seeds=list(tune_seeds),
        held_seeds=list(held_seeds),
        days_per_seed=days,
        held_benign_sessions=sum(r["kind"] == "benign" for r in held),
        held_incidents=len(incidents),
        threshold_trials=trials,
        selected=chosen,
        held_sessions=len(sessions),
        held_incident_hits=sum(r["detected"]["combined"] is not None for r in incidents),
        response_status=dict(Counter(r["response_status"] for r in incidents)),
        metrics=by_rule,
        incidents=by_incident,
        spread=spread_report,
        machine_recall=machine_recall,
        machine_incidents=len(machine),
        gates=dict(
            machine=machine_recall is not None and machine_recall >= cfg["gate_machine_recall"],
            benign_rate=by_rule["combined"]["false_alerts_per_day"]
            <= cfg["gate_false_alerts_per_day"],
            protected_jobs=sum(by_rule["combined"]["false_by_family"][w] for w in PROTECTED)
            <= cfg["gate_protected_page_rate"]
            * sum(by_rule["combined"]["benign_sessions_by_family"][w] for w in PROTECTED),
        ),
    )
    for name, obj in [
        ("evaluation.json", result),
        ("held-incidents.json", incidents),
        ("held-spread.json", spread_list),
        ("held-sessions.json", sessions),
    ]:
        (out / name).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true")
    p.add_argument("--out", type=Path, default=ROOT / "eval/results")
    args = p.parse_args()
    print(run(args.out, args.quick)["gates"])
