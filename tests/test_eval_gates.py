import json

import duckdb

from credwatch import ROOT
from credwatch.detect.engine import cases, config
from eval.run_eval import prepare_snapshots


def test_late_evidence_is_invisible_until_delivery():
    events, _ = cases("correlation")
    events = [e for e in events if e.actor == "combined"]
    for e in events:
        e.ingest_time = e.event_time
    events[-1].ingest_time += 600000
    with duckdb.connect() as db:
        prepare_snapshots(db, events, config(), True)
        before = db.execute(
            "SELECT max(services) FROM features_all WHERE tick<?", [events[-1].ingest_time]
        ).fetchone()[0]
        assert before == 2
        assert db.execute("SELECT max(services) FROM features_all").fetchone()[0] == 3


def test_standalone_rate_baseline_runs_and_matches_the_saved_record():
    from eval.naive_baseline import baseline

    saved = json.loads((ROOT / "eval/results/phase1-baseline.json").read_text())
    assert baseline() == saved


def test_full_results_meet_declared_gates():
    report = json.loads((ROOT / "eval/results/evaluation.json").read_text())
    assert report["mode"] == "full" and not set(report["held_seeds"]) & set(report["tune_seeds"])
    assert report["held_incidents"] >= 200
    assert report["benign_events"] >= 2_000_000
    assert all(report["gates"].values()), report["gates"]


def test_alerts_credit_one_session_despite_late_renumbering():
    from eval.run_eval import attach_truth, metrics, score, truth_sessions

    cfg = config()
    base = cases("canary_tripwire")[0][0]
    start = base.event_time
    actor = "shared-credential"
    observations = []
    for suffix, at, arrived, trip in [("early", 0, 500000, 0), ("late", 400000, 400000, 1)]:
        observations.append(
            base.model_copy(
                update=dict(
                    actor=actor,
                    event_id=suffix,
                    event_time=start + at,
                    ingest_time=start + arrived,
                    canary=trip,
                )
            )
        )
    truth = truth_sessions(
        [
            dict(
                actor=actor,
                kind="incident",
                family="canary",
                source="decoy",
                seed=0,
                times=[start, start + 400000],
            )
        ],
        cfg["idle_ms"],
    )
    assert len(truth) == 2
    with duckdb.connect() as db:
        prepare_snapshots(db, observations, cfg, True)
        attach_truth(db, truth)
        scores = score(db, cfg, [0])
    assert scores[(actor, start)]["combined"] is None
    assert scores[(actor, start + 400000)]["combined"] >= start + 400000
    assert metrics(truth, scores, "combined", 1)["recall"] == 0.5


def test_day_view_finds_a_slow_incident_the_session_view_misses():
    from eval.run_eval import attach_truth, score, truth_sessions

    cfg = config()
    events = [e for e in cases("slow_correlation")[0] if e.actor == "slowattack"]
    truth = truth_sessions(
        [
            dict(
                actor="slowattack",
                kind="incident",
                family="developer",
                source="cloudtrail",
                seed=0,
                times=sorted(e.event_time for e in events),
            )
        ],
        cfg["idle_ms"],
    )
    assert len(truth) == len(events)  # every step is its own five-minute session
    with duckdb.connect() as db:
        prepare_snapshots(db, events, cfg, True)
        attach_truth(db, truth)
        scores = score(db, cfg, [0])
    assert all(row["session_only"] is None for row in scores.values())
    assert all(row["combined"] is not None for row in scores.values())


def test_held_out_accounts_are_separate_and_fresh():
    from eval.run_eval import HELD_SEEDS, RETIRED_SEEDS, TUNE_SEEDS

    report = json.loads((ROOT / "eval/results/evaluation.json").read_text())
    assert report["tune_seeds"] == TUNE_SEEDS and report["held_seeds"] == HELD_SEEDS
    assert not set(TUNE_SEEDS) & set(HELD_SEEDS)
    assert not set(HELD_SEEDS) & set(RETIRED_SEEDS)


def test_report_matches_deployed_thresholds_and_session_units():
    cfg = config()
    report = json.loads((ROOT / "eval/results/evaluation.json").read_text())
    assert (
        report["held_sessions"] == report["metrics"]["combined"]["total"] > report["held_incidents"]
    )
    assert all(cfg[k] == v for k, v in report["selected"].items())
    for k, values in cfg["tuning_grid"].items():
        assert set(values) == {
            t["thresholds"][k] for t in report["threshold_trials"] if k in t["thresholds"]
        }
    for item in json.loads((ROOT / "eval/results/held-incidents.json").read_text()):
        assert (
            0
            <= item["actions_before_detection"]
            <= item["actions_before_containment"]
            <= item["actions"]
        )
        assert item["right_censored"] == (item["simulated_containment_time"] is None)
