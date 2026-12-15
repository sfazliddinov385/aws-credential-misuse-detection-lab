import csv

import duckdb

from credwatch.detect.engine import detector_names, expand, query_rows, store_events
from credwatch.ingest.loader import LOOKUPS, write_lookups
from credwatch.ingest.normalize import network_for
from eval.datasets.raw_fixture import CANARY_KEY, DANA_KEY, INVENTORY, reference


def test_raw_trail_reaches_the_expected_alerts():
    records, events, _, _ = reference()
    # One record was delivered twice and is counted once.
    assert len(events) == len(records) - 1
    with duckdb.connect() as db:
        store_events(db, events)
        rows = {name: query_rows(db, name) for name in detector_names()}
    stolen = f"111122223333/{DANA_KEY}"
    assert {a for a, _ in rows["correlation"]} == {stolen, f"111122223333/{CANARY_KEY}"}
    for name in (
        "novel_service_fanout",
        "error_pivot_cadence",
        "machine_cadence_session",
        "pooled_key_egress_abuse",
        "sensitive_first_use",
    ):
        assert [a for a, _ in rows[name]] == [stolen], name
    # The evening session alone pages. The day view also holds the owner's morning work.
    evening = rows["correlation"][-1][1].split(",")
    whole_day = rows["slow_correlation"][0][1].split(",")
    assert len(evening) == 16 and len(whole_day) == 20 and set(evening) < set(whole_day)
    # One new network on three roles: the stolen key, a deploy session and an ops session.
    ((place, seen),) = rows["shared_new_source"]
    assert place == "192.0.2.0/24" and len(seen.split(",")) == 11
    assert [a.rsplit("/", 1)[1] for a, _ in rows["self_label_fingerprint"]] == [
        "ASIAEXAMPLEOPSLABEL1"
    ]
    by_role = {e.role_arn.rsplit("/", 1)[1]: e for e in events}
    # A role with no session issuer is rebuilt from the assumed-role ARN.
    assert by_role["ops"].warm == 1 and by_role["deploy"].paced_role == 1
    assert by_role["release"].change_window == 1 and by_role["release"].warm == 0


def test_lookup_files_say_what_the_importer_decided(tmp_path):
    _, events, history, as_of = reference()
    names = write_lookups(tmp_path, history, as_of, INVENTORY)
    assert names == sorted(LOOKUPS)
    tables = {n: list(csv.DictReader((tmp_path / n).open(encoding="utf-8"))) for n in names}
    assert all(rows[0] == dict.fromkeys(LOOKUPS[n], "-") for n, rows in tables.items())
    warm = {r["role_arn"]: r["warm"] == "1" for r in tables["credwatch_roles.csv"]}
    known = {(r["role_arn"], r["history_key"]) for r in tables["credwatch_history.csv"]}
    for e in events:
        is_warm = warm.get(e.role_arn, False)
        assert e.warm == is_warm
        assert e.novel == (is_warm and (e.role_arn, f"api|{e.service}|{e.api}") not in known)
        assert e.new_network == (is_warm and (e.role_arn, f"network|{e.network}") not in known)
    listed = {(r["kind"], r["value"]) for r in tables["credwatch_inventory.csv"]}
    assert ("canary_key", CANARY_KEY) in listed
    assert ("change_role", INVENTORY["change_roles"][0]) in listed


def test_raw_searches_render_for_every_detector():
    for name in detector_names():
        text = expand(name, "spl", "cloudtrail")
        assert text.startswith("| dedup eventID") and "credwatch_history.csv" in text
        assert "{" not in text.replace("resources{}", "") and "@" not in text
    assert "credwatch_history" not in expand("correlation", "spl")


def test_default_network_label():
    assert network_for("198.51.100.23") == "198.51.100.0/24"
    assert network_for("cloudformation.amazonaws.com") == "cloudformation.amazonaws.com"
    assert network_for("2001:db8::1") == "2001:db8::/64"
    # One home connection, two days, two addresses: the same network.
    assert (
        network_for("2600:1702:5410:c280:d4f5:92be:2a55:8470")
        == network_for("2600:1702:5410:c280:507c:f97c:b060:5e7a")
        == "2600:1702:5410:c280::/64"
    )
    assert network_for("2600:1702:5410:c281::1") != network_for("2600:1702:5410:c280::1")
    assert network_for("not:an:address") == "not:an:address"
