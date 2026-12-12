import duckdb
import pytest

from credwatch.detect.engine import cases, detector_names, query_rows, sql_fixture, store_events
from credwatch.ingest.loader import DAY, History


@pytest.mark.parametrize("name", detector_names())
def test_named_fixtures(name):
    assert sql_fixture(name)


def test_two_signals_must_share_session():
    events, _ = cases("correlation")
    events = [e for e in events if e.actor == "combined"]
    for e in events:
        e.subject_name = ""
    label = events[-1].model_copy(
        update={
            "event_id": "later",
            "event_time": events[-1].event_time + 300001,
            "ingest_time": events[-1].ingest_time + 300001,
            "subject_name": "probe-i392",
            "novel": 0,
        }
    )
    with duckdb.connect() as db:
        store_events(db, events + [label])
        assert query_rows(db, "correlation") == []


def test_baseline_needs_two_days_expires_and_new_role_is_cold():
    events, _ = cases("canary_tripwire")
    event = events[0]
    history = History()
    assert history.enrich(event, event.event_time).warm == 0
    history.observe(event)
    # One busy day does not make an operation familiar.
    assert history.enrich(event, event.event_time + 8 * DAY).novel == 1
    history.observe(event.model_copy(update={"event_time": event.event_time + 2 * DAY}))
    assert history.enrich(event, event.event_time + 8 * DAY).novel == 0
    assert history.enrich(event, event.event_time + 40 * DAY).novel == 1


def test_cadence_does_not_need_describe_before_identity():
    events, expected = cases("machine_cadence_session")
    assert {"identity-first", "ordered-stages"} <= expected and "recon-only" not in expected


def test_generators_take_stage_from_the_shared_mapping():
    from random import Random

    from credwatch.ingest.normalize import sensitive_for, stage_for
    from eval.attacks.families import incident
    from eval.benign.archetypes import WORKLOADS, benign_events, environment

    roles = environment(3)
    attack, _, detail = incident(5, 3, 1706745600000, "x", roles)
    job = WORKLOADS[0]
    benign = list(benign_events(job, roles[job.role_kind][0], 1706745600000, "b", Random(1)))
    for event in attack + benign:
        assert event.stage == stage_for(event.api)
        assert event.sensitive == sensitive_for(event.service, event.api)
        assert event.novel == 0 and event.warm == 0  # set later by shared enrichment only
    assert "stage" not in detail


def test_all_query_templates_render_and_return_evidence():
    from credwatch.detect.engine import expand

    for name in detector_names():
        for lang in ("sql", "spl"):
            query = expand(name, lang)
            assert "@sessions@" not in query and "evidence" in query
