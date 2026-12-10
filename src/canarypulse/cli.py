"""Run from an editable checkout to access versioned queries and evaluation fixtures."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import ROOT
from .containment.playbook import plan
from .containment.policy import decide, example
from .containment.simulator import verify
from .deception.canary_forge import bait, write_bait
from .deception.decoy_server import serving
from .deception.scripted_client import measured_demo
from .detect.engine import cases, detector_names, expand
from .graph.lineage import load_graph, scenario
from .ingest.loader import DAY, History, import_trace, review, write_lookups
from .ingest.models import Event
from .ingest.normalize import Places
from .report.packet import packet, write_packet


def dump(value):
    print(json.dumps(value, indent=2))


def sensor_demo():
    metrics = measured_demo()
    events = [
        Event(
            event_id=r["event_id"],
            event_time=r["event_time"],
            ingest_time=r["ingest_time"],
            actor="registered-local-client",
            role_arn="local-decoy",
            sensor="gateway" if r["method"] == "gateway" else "decoy",
            service="mcp" if r["method"].startswith(("initialize", "tools/")) else r["method"],
            api=r["method"],
            canary=r["canary"],
        )
        for r in metrics["held"]["events"]
    ]
    return events, {
        "list_to_use_ms": metrics["held"]["list_to_use_ms"],
        "added_delay_ms": metrics["observed_added_ms"],
        "requests_held": metrics["requests_held"],
        "hold_budget_ms": metrics["settings"]["budget_ms"],
    }


def demo(which, out):
    if which == "canary":
        events, timing = sensor_demo()
        subject = example()
        entry = "decoy"
    else:
        lookup = {
            "ci": ("correlation", "combined", "prod_cicd", "ci_trust"),
            "developer": ("correlation", "combined", "standard", "developer_key"),
            "gateway": ("pooled_key_egress_abuse", "gateway", "unknown", "gateway"),
        }
        name, actor, tier, entry = lookup[which]
        events = [e for e in cases(name)[0] if e.actor == actor]
        if which == "gateway":
            for event in events:
                event.subject_name = "probe-i32"
        subject = example(
            subject="role" if which == "ci" else "user_key", tier=tier, registered=False
        )
        timing = {}
    report = packet(events)
    subject["evidence"] = [e.event_id for e in events]
    subject["incident_start"] = min(e.event_time for e in events)
    subject["incident_end"] = max(e.event_time for e in events)
    report.update(timing=timing, plan=plan(subject, entry))
    if which == "ci":
        report["hypothetical_owner_approved_impact"] = verify(
            scenario(), ["entry", "primary", "extra-key", "cron"], {"prod_cicd": 30}
        )
    if out:
        write_packet(report, out)
    return report


def places(a, inventory):
    """Named address ranges from --aws-ranges and the inventory's `networks` map, if any."""
    named = inventory.get("networks")
    if not a.aws_ranges and not a.github_meta and not named:
        return None
    published = json.loads(a.aws_ranges.read_text()) if a.aws_ranges else None
    github = json.loads(a.github_meta.read_text()) if a.github_meta else None
    return Places.load(published, named, github)


GITHUB_HELP = (
    "GitHub's address list. GitHub-hosted runners are then labelled github:actions. "
    "Get it from https://api.github.com/meta"
)


RANGES_HELP = (
    "AWS's ip-ranges.json. Callers inside AWS are then labelled by region, not by /24. "
    "Get it from https://ip-ranges.amazonaws.com/ip-ranges.json"
)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="canarypulse", description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    p = subs.add_parser("demo", help="Run a local sensor or a recorded case")
    p.add_argument("--case", choices=["canary", "ci", "developer", "gateway"], default="canary")
    p.add_argument("--out", type=Path)
    p = subs.add_parser(
        "detect", help="Review normalized NDJSON or CloudTrail JSON with evidence IDs"
    )
    p.add_argument("path", type=Path)
    p.add_argument("--format", choices=["cloudtrail", "normalized"], default="cloudtrail")
    p.add_argument("--history", type=Path, help="Prior, already-delivered CloudTrail observations")
    p.add_argument("--aws-ranges", type=Path, help=RANGES_HELP)
    p.add_argument("--github-meta", type=Path, help=GITHUB_HELP)
    p.add_argument("--inventory", type=Path, help="JSON arrays: canary_ids, change_roles")
    p.add_argument(
        "--as-of",
        type=int,
        help="Latest arrival to include (Unix milliseconds); normalized logs only",
    )
    p.add_argument("--out", type=Path)
    p = subs.add_parser("query", help="Render a runnable query over normalized records")
    p.add_argument("detector", choices=detector_names())
    p.add_argument("language", choices=["sql", "spl"])
    p.add_argument(
        "--source",
        choices=["normalized", "cloudtrail"],
        default="normalized",
        help="cloudtrail: SPL that reads raw CloudTrail events and the baseline lookups",
    )
    p = subs.add_parser(
        "baseline", help="Write role-history and inventory lookup files for the raw SPL"
    )
    p.add_argument("history", type=Path, help="CloudTrail JSON for the last 30 days")
    p.add_argument("--inventory", type=Path, help="JSON arrays: canary_ids, change_roles")
    p.add_argument("--as-of", type=int, help="Unix milliseconds; default is the next UTC midnight")
    p.add_argument("--aws-ranges", type=Path, help=RANGES_HELP)
    p.add_argument("--github-meta", type=Path, help=GITHUB_HELP)
    p.add_argument("--out", type=Path, default=Path("lookups"))
    p = subs.add_parser("policy", help="Evaluate a trusted dry-run policy input")
    p.add_argument("path", type=Path)
    p = subs.add_parser(
        "serve", help="Start a temporary local sensor and print endpoint-pinned bait settings"
    )
    p.add_argument("--delay", type=float, default=0.25, help="First hold in seconds")
    p.add_argument("--cap", type=float, default=2.0, help="Longest single hold in seconds")
    p.add_argument("--budget", type=float, default=30.0, help="Total hold per source in seconds")
    p.add_argument(
        "--bait-file", type=Path, help="Write endpoint-pinned settings to a new .env file"
    )
    p.add_argument("--events", type=Path, default=Path(".local/sensor.ndjson"))
    p = subs.add_parser(
        "verify", help="Simulate a proposed containment plan on an explicit inventory graph"
    )
    p.add_argument("graph", type=Path)
    p.add_argument("proposal", type=Path)
    p = subs.add_parser("reproduce", help="Regenerate the benchmark and README results table")
    p.add_argument("--quick", action="store_true")
    p.add_argument("--out", type=Path)
    a = parser.parse_args(argv)
    if a.command == "demo":
        dump(demo(a.case, a.out))
    elif a.command == "detect":
        inventory = json.loads(a.inventory.read_text()) if a.inventory else {}
        if a.format == "cloudtrail":
            if a.as_of is not None:
                parser.error(
                    "Historical CloudTrail files do not include arrival time; supply normalized records for an as-of query"
                )
            events = import_trace(
                a.path,
                inventory.get("canary_ids", []),
                registered_arns=inventory.get("canary_arns", []),
            )
        else:
            events = [
                Event.model_validate_json(line)
                for line in a.path.read_text(encoding="utf-8-sig").splitlines()
                if line.strip()
            ]
            if a.as_of is not None:
                events = [e for e in events if e.ingest_time <= a.as_of]
        review(
            events, import_trace(a.history) if a.history else (), inventory, places(a, inventory)
        )
        result = packet(events)
        if a.out:
            write_packet(result, a.out)
        dump(result)
    elif a.command == "query":
        if a.source == "cloudtrail" and a.language != "spl":
            parser.error("Raw CloudTrail searches are SPL only; use `detect` for files")
        q = expand(a.detector, a.language, a.source)
        scope = {
            "normalized": "index=main sourcetype=_json ",
            "cloudtrail": "index=<your index> sourcetype=aws:cloudtrail ",
        }
        print((scope[a.source] if a.language == "spl" else "") + q)
    elif a.command == "baseline":
        inventory = json.loads(a.inventory.read_text()) if a.inventory else {}
        hist, latest = History(), 0
        for e in (places(a, inventory) or Places()).apply(import_trace(a.history)):
            hist.observe(e)
            latest = max(latest, e.event_time)
        as_of = a.as_of if a.as_of is not None else (latest // DAY + 1) * DAY
        dump({"as_of": as_of, "written": write_lookups(a.out, hist, as_of, inventory)})
    elif a.command == "policy":
        dump(decide(json.loads(a.path.read_text())))
    elif a.command == "verify":
        graph = load_graph(json.loads(a.graph.read_text()))
        proposal = json.loads(a.proposal.read_text())
        dump(verify(graph, **proposal))
    elif a.command == "serve":
        a.events.parent.mkdir(parents=True, exist_ok=True)
        with (
            a.events.open("a", encoding="utf-8") as journal,
            serving(a.delay, journal, a.cap, a.budget) as (sensor, url),
        ):
            print("Loopback sensor listening at", url, flush=True)
            print("Normalized event journal:", a.events.resolve(), flush=True)
            settings = (
                write_bait(a.bait_file, url, sensor.identifier)
                if a.bait_file
                else bait(url, sensor.identifier)
            )
            for key, value in settings.items():
                print(f"{key}={value}", flush=True)
            print("Press Ctrl-C to stop.", flush=True)
            try:
                import threading

                threading.Event().wait()
            except KeyboardInterrupt:
                pass
    else:
        cmd = [sys.executable, "-m", "eval.reproduce"]
        if a.quick:
            cmd.append("--quick")
        if a.out:
            cmd.extend(["--out", str(a.out.resolve())])
        elif ROOT.name == "_assets":
            cmd.extend(["--out", str(Path.cwd() / "canarypulse-results")])
        subprocess.run(cmd, cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
