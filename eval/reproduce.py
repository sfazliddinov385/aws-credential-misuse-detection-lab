"""Recreate held-out results and figures from this checkout."""

import argparse
import json
import shutil
from pathlib import Path

from credwatch import ROOT
from eval.attacks.families import MACHINE_PACES
from eval.datasets.fetch_public import evaluate
from eval.figures import render
from eval.run_eval import ALL_SIGNALS, CROSS, run


def pct(cell):
    if not cell or not cell["total"]:
        return "—"
    lo, hi = cell["ci95"]
    return f"{cell['hits']}/{cell['total']} ({cell['recall']:.1%}, {lo:.1%}–{hi:.1%})"


def summary(report):
    found = report["incidents"]

    def row(name, rule):
        return (
            f"| {name} | {pct(found['machine_pace'][rule])} | {pct(found['slow_pace'][rule])} "
            f"| {pct(found['all'][rule])} "
            f"| {report['metrics'][rule]['false_alerts_per_day']:.2f} |"
        )

    return "\n".join(
        [
            "| Rule | Machine-pace incidents found (95% Wilson interval) | Slow incidents found "
            "| All incidents found | False pages/day |",
            "| --- | --- | --- | --- | ---: |",
            row("Combined", "combined"),
            row("Rate only (tuned)", "naive"),
            row("Rate only (55/min reference)", "naive_reference"),
        ]
    )


def speed_group(pace):
    if pace in MACHINE_PACES:
        return "fast"
    return "slow" if pace >= 60 else "medium"


def in_time(records):
    """Per speed group: attacks, found, found before the last action, contained before it."""
    groups = {
        name: dict(total=0, found=0, early=0, contained=0) for name in ("fast", "medium", "slow")
    }
    for r in records:
        g = groups[speed_group(r["pace"])]
        g["total"] += 1
        if r["detected"]["combined"] is not None:
            g["found"] += 1
            g["early"] += r["actions_before_detection"] < r["actions"]
            g["contained"] += r["actions_before_containment"] < r["actions"]
    return groups


def readme_block(report, records):
    """The plain-language results table and note that sit at the top of the README."""
    found = report["incidents"]

    def cell(c):
        return f"{c['hits']} of {c['total']} ({c['recall']:.0%})"

    def wait(pace):
        x = found["time_to_page"][pace]["median"]
        if x is None:
            return "n/a"
        return f"{x / 3600:.1f} hours" if x >= 5400 else f"{x / 60:.0f} minutes"

    rows = [
        ("CredWatch (all rules together)", "combined"),
        ("Simple rate limit, best setting", "naive"),
        ("Simple rate limit, 55 calls a minute", "naive_reference"),
    ]
    table = [
        "| Method | Fast attacks caught | Slow attacks caught | All attacks caught "
        "| False alarms per day |",
        "| --- | --- | --- | --- | ---: |",
    ]
    for name, rule in rows:
        table.append(
            f"| {name} | {cell(found['machine_pace'][rule])} | {cell(found['slow_pace'][rule])} "
            f"| {cell(found['all'][rule])} | {report['metrics'][rule]['false_alerts_per_day']:.1f} |"
        )
    note = (
        f"These numbers come from a test on {report['events'] / 1e6:.1f} million made-up log events "
        f"across 20 pretend cloud accounts, 30 days each. The rules were tuned on 10 accounts and "
        f"scored on 10 others that were never used for tuning, which held "
        f"{report['held_incidents']} planted attacks and {report['held_benign_sessions']:,} normal "
        f"sessions. In two of every three attacks the attacker uses a long-lived key that its "
        f"real owner also uses that day. A fast attack leaves 2 seconds or less between actions, "
        f"or copies the timing AWS published for a real case. A slow attack waits a minute or more "
        f"between actions. False alarms per day assumes the daily workload of a small company. "
        f"A fast attack that is caught is typically flagged {wait('machine_pace')} after it "
        f"starts, most of which is AWS delivering its logs. A slow one takes about "
        f"{wait('slow_pace')}, because its evidence builds up over the day."
    )
    spread = report["spread"]
    with_it, without = spread["all"]["combined"], spread["all"]["without_" + CROSS]
    note += (
        f"\n\nA second kind of attack is counted on its own: one attacker trying several stolen "
        f"keys a little each, the shape of a real break-in this project first missed. "
        f"CredWatch catches {with_it['hits']} of {with_it['total']} of those. Without the signal "
        f"that looks across keys it catches {without['hits']} of {without['total']}."
    )
    fast = in_time(records)["fast"]
    note += (
        f"\n\nCatching an attack is not the same as catching it in time. Of the {fast['total']} "
        f"fast attacks, {fast['found']} were caught, but only {fast['early']} were caught before "
        f"the attacker's last action. A fast attack can be over before AWS has delivered its "
        f"logs, and no rule that reads those logs can fix that. A trap key reports at once, but "
        f"only when the attacker touches it."
    )
    return "\n".join(table) + "\n\n" + note


def report_tables(report, out):
    result = report["metrics"]
    found = report["incidents"]
    lines = [
        "# Held-out operating results",
        "",
        "Recall counts injected incidents, each once. False pages per day apply the declared "
        "daily session mix in eval/benign/archetypes.py to each job type's measured page rate.",
        "",
        summary(report),
        "",
        "## Recall by pace",
        "",
        "| Gap between actions | Incidents found |",
        "| --- | --- |",
    ]
    order = sorted(
        found["by_pace"], key=lambda k: (k != "published", float(k) if k != "published" else 0)
    )
    for pace in order:
        label = "MadPot profile" if pace == "published" else f"{pace} s"
        lines.append(f"| {label} | {pct(found['by_pace'][pace])} |")
    lines += [
        "",
        "## Recall by entry and by visible giveaways",
        "",
        "| Slice | Incidents found |",
        "| --- | --- |",
    ]
    for entry, cell in found["by_entry"].items():
        lines.append(f"| Entry: {entry} | {pct(cell)} |")
    lines.append(f"| No self-label and no bait touched | {pct(found['no_label_no_bait'])} |")
    lines.append(
        f"| Machine pace, no self-label, no bait touched | {pct(found['machine_no_label_no_bait'])} |"
    )
    for flag, cell in found["by_adaptive"].items():
        lines.append(f"| Retries after a denial: {flag} | {pct(cell)} |")
    for flag, cell in found["by_inside"].items():
        lines.append(f"| Runs from inside the victim's own network: {flag} | {pct(cell)} |")
    for flag, cell in found["by_shared"].items():
        lines.append(
            f"| Stolen key is a long-lived key its owner also uses: {flag} | {pct(cell)} |"
        )
    lines.append(f"| Medium pace (5 to 15 s) | {pct(found['medium_pace']['combined'])} |")
    lines.append(f"| Slow pace (60 s or more) | {pct(found['slow_pace']['combined'])} |")
    spread = report["spread"]

    def cell(c):
        lo, hi = c["ci95"]
        rate = c["hits"] / c["total"] if c["total"] else 0
        return f"{c['hits']}/{c['total']} ({rate:.1%}, {lo:.1%}–{hi:.1%})"

    lines += [
        "",
        "## One source, several credentials",
        "",
        "These incidents use two to eight stolen credentials for one to three calls each, "
        "sometimes with one burst of reads. They are separate from the incidents above.",
        "",
        "| Slice | Incidents found |",
        "| --- | --- |",
        f"| All rules | {cell(spread['all']['combined'])} |",
        f"| Without the cross-credential signal | {cell(spread['all']['without_' + CROSS])} |",
        f"| Rate rule (tuned) | {cell(spread['all']['naive'])} |",
        f"| Three or more credentials | {cell(spread['three_or_more'])} |",
    ]
    for n, c in spread["by_credentials"].items():
        lines.append(f"| {n} credentials | {cell(c)} |")
    lines += [
        "",
        f"{found['labelled']} of {report['held_incidents']} incidents carried a self-label and "
        f"{found['bait_touched']} touched registered bait.",
        "",
        "## Removing one signal",
        "",
        "| Removed signal | Incidents found | Lost |",
        "| --- | ---: | ---: |",
    ]
    base = found["all"]["combined"]["hits"]
    for name in ALL_SIGNALS:
        cell = found["all"]["without_" + name]
        lines.append(f"| {name} | {cell['hits']} | {base - cell['hits']} |")
    records = json.loads((out / "held-incidents.json").read_text())
    kept = sum(
        r["detected"]["session_only"] is not None or r["detected"][CROSS] is not None
        for r in records
    )
    lines.append(f"| the daily view | {kept} | {base - kept} |")
    cell = found["all"]["session_only"]
    lines.append(
        f"| the daily view and {CROSS} together | {cell['hits']} | {base - cell['hits']} |"
    )
    lines += [
        "",
        "## Legitimate jobs that paged",
        "",
        "| Job type | Sessions/day in the mix | Paged | Lower-severity lead only | Rate rule (tuned) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    from eval.run_eval import MIX

    for family, count in result["combined"]["false_by_family"].items():
        n = result["combined"]["benign_sessions_by_family"][family]
        leads = result["any_severity"]["false_by_family"][family] - count
        lines.append(
            f"| {family} | {MIX[family]:g} | {count}/{n} | {leads}/{n} "
            f"| {result['naive']['false_by_family'][family]}/{n} |"
        )
    lines += [
        "",
        "## Individual detectors",
        "",
        "| Detector | Incidents with the signal | False signals/day |",
        "| --- | --- | ---: |",
    ]
    for name in ALL_SIGNALS:
        lines.append(
            f"| {name} | {pct(found['all'][name])} | {result[name]['false_alerts_per_day']:.2f} |"
        )
    lines += [
        "",
        "A single signal is a hunting lead. Only a registered canary or two agreeing signals page.",
        "",
        "## Caught in time",
        "",
        "An incident can be found after the intruder has already finished. This table counts "
        "incidents found before the intruder's last action, and incidents where the modeled "
        "response took effect before it. Before the last action is not the same as before any harm.",
        "",
        "| Pace | Incidents | Found | Found before the last action | Contained before the last action |",
        "| --- | ---: | ---: | ---: | ---: |",
        *[
            f"| {name} | {g['total']} | {g['found']} | {g['early']} | {g['contained']} |"
            for name, g in in_time(records).items()
        ],
        "",
        "## Detection and response",
        "",
        "Time from the intruder's first action to the first page, for incidents that were found. "
        "The daily view is re-run once an hour.",
        "",
        "| Pace | Incidents found | Median | 90th percentile |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name, values in found["time_to_page"].items():
        if values["n"]:
            lines.append(
                f"| {name.replace('_', ' ')} | {values['n']} | {values['median'] / 60:.0f} min "
                f"| {values['p90'] / 60:.0f} min |"
            )
    lines += [
        "",
        "Per sensor and per credential session:",
        "",
        "| Sensor | Detected sessions | Median detection | P95 detection |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name, values in result["combined"]["detection_seconds"].items():
        lines.append(f"| {name} | {values['n']} | {values['median']} s | {values['p95']} s |")
    from statistics import median

    records = json.loads((out / "held-incidents.json").read_text())
    lines += [
        "",
        "| Incident outcome | Incidents | Median actions before containment or censoring |",
        "| --- | ---: | ---: |",
    ]
    for status, n in report["response_status"].items():
        values = [
            r["actions_before_containment"] for r in records if r["response_status"] == status
        ]
        lines.append(f"| {status} | {n} | {median(values):g} |")
    lines += [
        "",
        "An undetected incident is censored at its last observed action. Owner review and propagation use declared simulation times.",
    ]
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true")
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    out = (args.out or (ROOT / ".local/quick" if args.quick else ROOT / "eval/results")).resolve()
    report = run(out, args.quick)
    report_tables(report, out)
    if not args.quick:
        from credwatch.detect.engine import config

        settings = config()
        if any(settings[key] != value for key, value in report["selected"].items()):
            raise ValueError(
                "Runtime thresholds differ from the tuning winner. Compare evaluation.json with detections/thresholds.yml."
            )
        original = ROOT / "eval/results/local-model.json"
        if (out / "local-model.json").resolve() != original.resolve():
            shutil.copyfile(original, out / "local-model.json")
        render(out)
        (out / "public.json").write_text(json.dumps(evaluate(), indent=2) + "\n")
        if out == (ROOT / "eval/results").resolve():
            readme = ROOT / "README.md"
            records = json.loads((out / "held-incidents.json").read_text())
            start, end = "<!-- results:start -->", "<!-- results:end -->"
            body = readme.read_text(encoding="utf-8")
            before, tail = body.split(start, 1)
            _, after = tail.split(end, 1)
            readme.write_text(
                before + start + "\n\n" + readme_block(report, records) + "\n\n" + end + after,
                encoding="utf-8",
            )
        if not all(report["gates"].values()):
            raise SystemExit(f"Failed predeclared quality gates: {report['gates']}")
    print(summary(report))


if __name__ == "__main__":
    main()
