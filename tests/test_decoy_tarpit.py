import json
from io import StringIO
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from credwatch.deception.canary_forge import bait
from credwatch.deception.decoy_server import serving
from credwatch.deception.scripted_client import rpc
from credwatch.ingest.models import Event
from credwatch.report.packet import packet


def test_trip_and_regular_use():
    with serving(0) as (server, url):
        assert len(rpc(url, "tools/list")["tools"]) == 3
        for name in ("clock_status", "sample_identity"):
            rpc(url, "tools/call", name=name, arguments={})
        assert [e["canary"] for e in server.events] == [0, 0, 1]
        settings = bait(url, server.identifier)
        assert len(settings["AWS_ACCESS_KEY_ID"]) == 20
        for key in [server.identifier, "unregistered"]:
            req = Request(
                settings["AWS_ENDPOINT_URL"],
                b"",
                headers={"Authorization": f"AWS4-HMAC-SHA256 Credential={key}/demo"},
            )
            try:
                urlopen(req)
            except HTTPError as err:
                assert err.code == 403
        assert [e["canary"] for e in list(server.events)[-2:]] == [1, 0]
        assert server.identifier not in json.dumps(list(server.events))


def test_sensor_journal_replays_nested_gateway_path():
    journal = StringIO()
    with serving(0, journal) as (server, url):
        req = Request(
            url + "/gateway/v1/models", headers={"Authorization": "Bearer " + server.identifier}
        )
        try:
            urlopen(req)
        except HTTPError as err:
            assert err.code == 403
        event = Event.model_validate_json(journal.getvalue())
        assert event.sensor == "gateway" and event.canary == 1
        assert server.identifier not in journal.getvalue()
    assert len(packet([event, event])["alerts"]) == 1


def test_holds_escalate_then_stop_at_the_budget(monkeypatch):
    from credwatch.deception import decoy_server

    slept = []
    monkeypatch.setattr(decoy_server.time, "sleep", slept.append)
    with decoy_server.Sensor(delay=0.25, cap=2, budget=7) as sensor:
        # A source that never used the identifier is never held.
        assert sensor.hold("10.0.0.9") == 0 and not slept
        for _ in range(8):
            sensor.hold("10.0.0.1", trip=True)
        # Doubling to the cap, then whatever is left of the budget, then nothing.
        assert slept == [0.25, 0.5, 1, 2, 2, 1.25]
        assert sum(slept) == 7
        # A second source has its own budget.
        assert sensor.hold("10.0.0.2", trip=True) == 0.25


def test_holds_cannot_exhaust_the_sensor(monkeypatch):
    from credwatch.deception import decoy_server

    slept = []
    monkeypatch.setattr(decoy_server.time, "sleep", slept.append)
    with decoy_server.Sensor(delay=0.25) as sensor:
        # With both hold slots busy a request is answered at once and no budget is spent.
        sensor.delay_slots.acquire()
        sensor.delay_slots.acquire()
        assert sensor.hold("10.0.0.1", trip=True) == 0 and not slept
        assert sensor.held["10.0.0.1"] == [0, 0.0]
        sensor.delay_slots.release()
        sensor.delay_slots.release()
        # The table of held sources is fixed in size.
        for n in range(decoy_server.SOURCES + 20):
            sensor.hold(f"10.1.0.{n}", trip=True)
        assert len(sensor.held) == decoy_server.SOURCES
        # Limits are clamped whatever the caller asks for.
        big = decoy_server.Sensor(delay=50, cap=50, budget=5000)
        assert (big.delay, big.cap, big.budget) == (1.0, 5.0, 120.0)
        big.server_close()


def test_tripped_source_is_held_on_every_request_and_offered_more_pages():
    with serving(0.01, cap=0.02, budget=0.05) as (server, url):
        first = rpc(url, "tools/list")
        assert len(first["tools"]) == 3 and "nextCursor" not in first
        try:
            rpc(url, "tools/list", cursor="1")
            raise AssertionError("Cursors are only valid after a trip")
        except HTTPError as err:
            assert err.code == 400
        rpc(url, "tools/call", name="sample_identity", arguments={})
        names, cursor = [], None
        while True:
            page = rpc(url, "tools/list", **({"cursor": cursor} if cursor else {}))
            names += [t["name"] for t in page["tools"]]
            cursor = page.get("nextCursor")
            if not cursor:
                break
        assert len(names) == 3 + 4 * 8 and len(set(names)) == len(names)
        assert rpc(url, "tools/call", name=names[-1], arguments={})["content"][0]["text"] == "ok"
        held = [e["held_ms"] for e in server.events]
        # Nothing before the trip is held. After it, holds run until the budget is spent.
        assert held[:4] == [0, 10, 20, 20] and sum(held) == 50 and held[-1] == 0
