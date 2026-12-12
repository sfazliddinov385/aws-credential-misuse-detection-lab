"""Record a one-minute terminal walk-through as an asciicast v2 file."""

import argparse
import json
import time
from pathlib import Path

from credwatch import ROOT
from credwatch.cli import demo
from credwatch.containment.simulator import verify
from credwatch.graph.lineage import scenario


def record(path):
    start = time.perf_counter()
    chunks = []

    def show(at, title, lines):
        time.sleep(max(0, start + at - time.perf_counter()))
        content = (
            "\u001b[2J\u001b[HCredWatch  |  local terminal demo\r\n\r\n" + title + "\r\n\r\n"
        )
        content += "\r\n".join(lines) + "\r\n"
        chunks.append([round(time.perf_counter() - start, 3), "o", content])
        print(content, flush=True)

    show(
        0,
        "1. Observe a local canary",
        ["Starting the loopback MCP sensor and a read-only scripted client."],
    )
    case = demo("canary", None)
    a = case["alerts"][0]
    show(
        5,
        "1. Observe a local canary",
        [
            f"Sensor observations: {case['records']}",
            f"Correlated alerts: {len(case['alerts'])}",
            f"Signal: {', '.join(a['signals'])}",
            f"List to tool call: {case['timing']['list_to_use_ms']:.2f} ms",
            f"Added by bounded holds: {case['timing']['added_delay_ms']:.0f} ms over {case['timing']['requests_held']} requests",
            "Evidence:",
            *a["evidence_ids"],
        ],
    )
    ci = demo("ci", None)
    show(
        19,
        "2. Protect the shared CI role",
        [
            f"Signals: {', '.join(ci['alerts'][0]['signals'])}",
            f"Policy decision: {ci['plan']['decision']}",
            *ci["plan"]["reasons"],
            f"Jobs affected by owner-approved revocation: {ci['hypothetical_owner_approved_impact']['ci_jobs_interrupted']}",
        ],
    )
    incomplete = verify(scenario(), ["primary"])
    show(
        32,
        "3. Verify the proposed containment",
        [
            "Candidate action: disable the original key",
            f"Verified: {incomplete['verified']}",
            "One remaining graph path:",
            " -> ".join(incomplete["remaining_witness_paths"][0]),
            "All actions in this demonstration are simulated.",
        ],
    )
    result = json.loads((ROOT / "eval/results/evaluation.json").read_text())
    m = result["metrics"]["combined"]
    show(
        44,
        "4. Read the held-out benchmark",
        [
            f"Events across tuning and holdout: {result['events']:,}",
            f"Detected: {m['hits']} of {m['total']} held-out sessions",
            f"False alerts per cohort-day: {m['false_alerts_per_day']:.2f}",
            f"Median CloudTrail detection delay: {m['detection_seconds']['cloudtrail']['median']} s",
            "Reproduce from the checkout: python reproduce.py",
        ],
    )
    show(59.9, "End of demo", ["Queries: detections/", "Results and charts: eval/results/"])
    header = dict(
        version=2,
        width=88,
        height=22,
        duration=60,
        env={"TERM": "xterm-256color", "SHELL": "CredWatch"},
    )
    path.write_text(
        "\n".join(json.dumps(row) for row in [header, *chunks]) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, default=ROOT / "docs/demo.cast")
    args = p.parse_args()
    record(args.out)
