"""Run real SPL in a disposable, loopback-only Splunk. Compare exact evidence rows."""

import argparse
import base64
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import duckdb

from credwatch import ROOT
from credwatch.detect.engine import (
    cases,
    detector_names,
    expand,
    query_rows,
    sql_fixture,
    store_events,
)
from credwatch.ingest.loader import write_lookups

# The eval folder is not an installed package. Make it importable when this file is run as
# `python scripts/parity.py` from any folder.
sys.path.insert(0, str(ROOT))
from eval.datasets.raw_fixture import INVENTORY, reference  # noqa: E402

LOOKUP_DIR = "/opt/splunk/etc/apps/search/lookups"


class Lab:
    def __init__(self, project, password):
        self.project = project
        self.password = password
        self.env = dict(os.environ, SPLUNK_PASSWORD=password)
        self.ctx = (
            ssl._create_unverified_context()
        )  # Disposable loopback TLS with a self-signed cert.
        self.url = ""

    def compose(self, *args):
        return subprocess.check_output(
            [
                "docker",
                "compose",
                "-p",
                self.project,
                "-f",
                str(ROOT / "docker-compose.splunk.yml"),
                *args,
            ],
            env=self.env,
            text=True,
        ).strip()

    def request(self, path, fields=None):
        if os.environ.get("ACT") == "true":
            # A containerized Actions runner has its own loopback interface.
            # Send the same authenticated HTTPS request from the Splunk container.
            client = """import sys,json,urllib.request,urllib.parse,ssl,base64,os
path,fields=json.load(sys.stdin)
auth=base64.b64encode(('admin:'+os.environ['SPLUNK_PASSWORD']).encode()).decode()
data=urllib.parse.urlencode(fields).encode() if fields is not None else None
req=urllib.request.Request('https://127.0.0.1:8089'+path,data,headers={'Authorization':'Basic '+auth})
with urllib.request.urlopen(req,context=ssl._create_unverified_context(),timeout=40) as response:
    sys.stdout.write(response.read().decode())"""
            command = [
                "docker",
                "compose",
                "-p",
                self.project,
                "-f",
                str(ROOT / "docker-compose.splunk.yml"),
                "exec",
                "-T",
                "splunk",
                "/opt/splunk/bin/splunk",
                "cmd",
                "python3",
                "-c",
                client,
            ]
            return subprocess.check_output(
                command, env=self.env, input=json.dumps([path, fields]), text=True
            )
        data = urllib.parse.urlencode(fields).encode() if fields is not None else None
        auth = base64.b64encode(f"admin:{self.password}".encode()).decode()
        req = urllib.request.Request(
            self.url + path, data=data, headers={"Authorization": f"Basic {auth}"}
        )
        with urllib.request.urlopen(req, context=self.ctx, timeout=40) as resp:
            return resp.read().decode()

    def ready(self):
        self.compose("up", "-d")
        container = self.compose("ps", "-q", "splunk")
        for _ in range(120):
            status = subprocess.check_output(
                ["docker", "inspect", "--format", "{{.State.Health.Status}}", container], text=True
            ).strip()
            if status == "healthy":
                break
            time.sleep(3)
        else:
            raise TimeoutError("Splunk container health check failed")
        self.url = "https://" + self.compose("port", "splunk", "8089")
        for _ in range(120):
            try:
                self.request("/services/server/info?output_mode=json")
                return
            except (OSError, subprocess.CalledProcessError):
                time.sleep(3)
        raise TimeoutError("Splunk management API failed to become ready")

    def search(self, query):
        payload = self.request(
            "/services/search/v2/jobs/export",
            dict(
                search="search " + query,
                output_mode="json",
                earliest_time="0",
                latest_time="+10y",
                preview="false",
            ),
        )
        rows = []
        for line in payload.splitlines():
            obj = json.loads(line)
            for message in obj.get("messages", []):
                if message["type"] in ("ERROR", "FATAL"):
                    raise ValueError(message)
            if "result" in obj and not obj.get("preview"):
                rows.append(obj["result"])
        return rows

    def index(self, detector):
        events, _ = cases(detector)
        return self.index_lines([e.model_dump_json() for e in events], detector)

    def index_lines(self, lines, label):
        token = uuid.uuid4().hex
        remote = f"/tmp/credwatch-{token}.json"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
            self.compose("cp", str(path), "splunk:" + remote)
        self.compose(
            "exec",
            "-T",
            "-u",
            "splunk",
            "splunk",
            "/opt/splunk/bin/splunk",
            "add",
            "oneshot",
            remote,
            "-index",
            "main",
            "-sourcetype",
            "_json",
            "-auth",
            f"admin:{self.password}",
        )
        query = f'index=main source="{remote}"'
        for _ in range(50):
            count = self.search(query + " | stats count")
            if count and int(count[0]["count"]) == len(lines):
                return query
            time.sleep(1)
        raise TimeoutError(f"Fixture indexing incomplete: {label}")

    def check_raw(self, negative_control):
        """Raw CloudTrail records and lookup files in Splunk against the Python importer."""
        records, events, history, as_of = reference()
        with tempfile.TemporaryDirectory() as tmp:
            self.compose("exec", "-T", "-u", "splunk", "splunk", "mkdir", "-p", LOOKUP_DIR)
            for name in write_lookups(Path(tmp), history, as_of, INVENTORY):
                self.compose("cp", str(Path(tmp) / name), f"splunk:{LOOKUP_DIR}/{name}")
        base = self.index_lines([json.dumps(r) for r in records], "raw CloudTrail")
        out = {}
        with duckdb.connect() as db:
            store_events(db, events)
            for name in detector_names():
                expected = query_rows(db, name)
                if not expected and name != "unfamiliar_model_use":
                    raise AssertionError(f"Raw fixture has no positive case for {name}")
                search = base + " " + expand(name, "spl", "cloudtrail")
                actual = sorted((r["actor"], r["evidence"]) for r in self.search(search))
                if actual != expected:
                    raise AssertionError(
                        f"Raw CloudTrail SPL differs from the importer for {name}:\n"
                        f"  expected {expected}\n  actual   {actual}"
                    )
                if negative_control and expected:
                    mutated = sorted(
                        (r["actor"], r["evidence"]) for r in self.search(search + " | where 1=0")
                    )
                    if mutated == expected:
                        raise AssertionError("mutated raw SPL unexpectedly passed")
                print(f"raw cloudtrail / {name}: {len(actual)} matched rows", flush=True)
                out[name] = actual
        return {"rows": out, "negative_control_rejected": negative_control}

    def check(self, name, negative_control):
        expected = sql_fixture(name)
        base = self.index(name)
        search = base + " " + expand(name, "spl")

        def result(q):
            return sorted((r["actor"], r["evidence"]) for r in self.search(q))

        actual = result(search)
        compare(expected, actual)
        if negative_control:
            try:
                compare(expected, result(search + " | where 1=0"))
            except AssertionError:
                pass
            else:
                raise AssertionError("mutated SPL unexpectedly passed")
        print(
            f"{name}: {len(actual)} matched rows; negative control={negative_control}", flush=True
        )
        return {"rows": actual, "negative_control_rejected": negative_control}


def compare(expected, actual):
    if actual != expected:
        raise AssertionError("SPL evidence differs from SQL")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detector", action="append", choices=detector_names())
    parser.add_argument("--negative-control", action="store_true")
    parser.add_argument(
        "--raw", action="store_true", help="Also check the searches that read raw CloudTrail"
    )
    parser.add_argument("--out", type=Path)
    parser.add_argument("--reuse", help="Reuse a project you started; set SPLUNK_PASSWORD")
    args = parser.parse_args()
    lab = Lab(
        args.reuse or "credwatch-" + uuid.uuid4().hex[:10],
        os.environ.get("SPLUNK_PASSWORD") or "Cp!" + secrets.token_hex(20),
    )
    try:
        lab.ready()
        checks = {
            name: lab.check(name, args.negative_control)
            for name in args.detector or detector_names()
        }
        raw = lab.check_raw(args.negative_control) if args.raw else None
        if args.out:
            info = json.loads(lab.request("/services/server/info?output_mode=json"))
            args.out.write_text(
                json.dumps(
                    {
                        "splunk_version": info["entry"][0]["content"]["version"],
                        "checks": checks,
                        **({"cloudtrail_raw": raw} if raw else {}),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
    finally:
        if not args.reuse:
            lab.compose("down", "-v", "--remove-orphans")


if __name__ == "__main__":
    main()
