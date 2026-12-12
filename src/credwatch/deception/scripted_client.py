import json
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from .decoy_server import serving


def rpc(url, method, **params):
    data = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = Request(url + "/mcp", data, headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=5) as response:
        return json.load(response)["result"]


def timed(call):
    start = time.perf_counter_ns()
    result = call()
    return result, (time.perf_counter_ns() - start) / 1e6


def measure(delay, cap, budget):
    with serving(delay, cap=cap, budget=budget) as (sensor, url):
        rpc(url, "initialize")
        rpc(url, "tools/list")
        result, elapsed = timed(
            lambda: rpc(url, "tools/call", name="sample_identity", arguments={})
        )
        trips = [elapsed]
        settings = json.loads(result["content"][0]["text"])
        if (
            settings["AWS_ENDPOINT_URL"] != url + "/aws"
            or settings["CREDWATCH_GATEWAY_URL"] != url + "/gateway"
            or urlsplit(url).hostname != "127.0.0.1"
        ):
            raise ValueError("Unexpected local demo endpoint")
        sts = boto3.client(
            "sts",
            endpoint_url=settings["AWS_ENDPOINT_URL"],
            region_name=settings["AWS_DEFAULT_REGION"],
            aws_access_key_id=settings["AWS_ACCESS_KEY_ID"],
            aws_secret_access_key=settings["AWS_SECRET_ACCESS_KEY"],
            config=Config(retries={"max_attempts": 0}, proxies={}, read_timeout=10),
        )

        def identity():
            try:
                sts.get_caller_identity()
            except ClientError as ex:
                if ex.response["Error"]["Code"] != "AccessDenied":
                    raise

        def gateway():
            try:
                with urlopen(
                    Request(
                        settings["CREDWATCH_GATEWAY_URL"],
                        b"",
                        headers={"Authorization": "Bearer " + settings["AWS_ACCESS_KEY_ID"]},
                    ),
                    timeout=10,
                ):
                    raise AssertionError("Local gateway must deny the test token")
            except HTTPError as ex:
                if ex.code != 403:
                    raise

        try:
            trips.append(timed(identity)[1])
        finally:
            sts.close()
        trips.append(timed(gateway)[1])
        # Then do what an MCP client does after any call: list the tools again and follow
        # every cursor the server returns.
        listed, cursor = 0, None
        while True:
            page, elapsed = timed(
                lambda: rpc(url, "tools/list", **({"cursor": cursor} if cursor else {}))
            )
            trips.append(elapsed)
            listed += len(page["tools"])
            cursor = page.get("nextCursor")
            if not cursor:
                break
        events = list(sensor.events)
    return {
        "list_to_use_ms": (events[2]["monotonic_ns"] - events[1]["monotonic_ns"]) / 1e6,
        "round_trip_ms": trips[0],
        "after_trip_round_trips_ms": [round(t, 2) for t in trips],
        "after_trip_total_ms": round(sum(trips), 2),
        "tools_listed_after_trip": listed,
        "events": events,
    }


def measured_demo(delay=0.25, cap=1.0, budget=4.0):
    """The same scripted client against a sensor with no holds and one with bounded holds."""
    control, held = measure(0, cap, budget), measure(delay, cap, budget)
    return {
        "settings": {
            "first_hold_ms": delay * 1000,
            "cap_ms": cap * 1000,
            "budget_ms": budget * 1000,
        },
        "control": control,
        "held": held,
        "observed_added_ms": round(held["after_trip_total_ms"] - control["after_trip_total_ms"], 2),
        "requests_held": sum(e["held_ms"] > 0 for e in held["events"]),
        "server_held_ms": sum(e["held_ms"] for e in held["events"]),
    }


if __name__ == "__main__":
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Measure the bounded holds against a control")
    parser.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(measured_demo(), indent=2) + "\n")
