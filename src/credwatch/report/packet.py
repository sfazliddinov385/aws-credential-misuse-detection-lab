import json
from pathlib import Path

import duckdb

from credwatch.detect.engine import detector_names, query_rows, store_events


def packet(events):
    evidence = {}
    for event in events:
        previous = evidence.get(event.event_id)
        if previous is not None:
            if previous.model_dump(exclude={"ingest_time"}) != event.model_dump(
                exclude={"ingest_time"}
            ):
                raise ValueError(f"Conflicting content for event ID {event.event_id}")
            if previous.ingest_time <= event.ingest_time:
                continue
        evidence[event.event_id] = event
    events = list(evidence.values())
    with duckdb.connect() as db:
        store_events(db, events)
        rules = {name: query_rows(db, name) for name in detector_names()}
    alerts = []
    views = (("session", "correlation"), ("day", "slow_correlation"))
    combined = {name for _, name in views} | {"shared_new_source"}
    for view, rule in views:
        for actor, ids in rules[rule]:
            keys = ids.split(",")
            keyset = set(keys)
            # A day-view alert that only repeats a session alert for the credential adds nothing.
            if any(a["actor"] == actor and set(a["evidence_ids"]) <= keyset for a in alerts):
                continue
            group = [evidence[key] for key in keys]
            signals = [
                name
                for name, rows in rules.items()
                if name not in combined
                and any(a == actor and set(s.split(",")) <= keyset for a, s in rows)
            ]
            cold = not any(e.warm for e in group)
            # A registered canary pages whatever the role's history. Behavior alone on a cold
            # role, or wholly inside registered change, is a lead.
            tripped = any(e.canary for e in group)
            reduced = (all(e.change_window for e in group) or cold) and not tripped
            alerts.append(
                dict(
                    actor=actor,
                    role=group[0].role_arn,
                    severity="medium" if reduced else "high",
                    view=view,
                    evidence_ids=keys,
                    session_id=f"{actor}/{min(e.event_time for e in group)}",
                    baseline_state="cold" if cold else "established",
                    distinct_source_ips=len({e.source_ip for e in group if e.source_ip}),
                    distinct_user_agents=len({e.user_agent for e in group if e.user_agent}),
                    signals=signals,
                    first_event=min(e.event_time for e in group),
                    last_event=max(e.event_time for e in group),
                    all_evidence_arrived=max(e.ingest_time for e in group),
                )
            )
    # Cross-credential view: one network that is new to several roles on the same day.
    for network, ids in rules.get("shared_new_source", []):
        keys = ids.split(",")
        group = [evidence[key] for key in keys]
        roles = sorted({e.role_arn for e in group})
        alerts.append(
            dict(
                actor=network,
                role=f"{len(roles)} roles",
                roles=roles,
                severity="medium" if all(e.change_window for e in group) else "high",
                view="source",
                evidence_ids=keys,
                session_id=f"{network}/{min(e.event_time for e in group)}",
                baseline_state="established",
                distinct_source_ips=len({e.source_ip for e in group if e.source_ip}),
                distinct_user_agents=len({e.user_agent for e in group if e.user_agent}),
                signals=["shared_new_source"],
                first_event=min(e.event_time for e in group),
                last_event=max(e.event_time for e in group),
                all_evidence_arrived=max(e.ingest_time for e in group),
            )
        )
    return dict(
        records=len(events),
        alerts=alerts,
        evidence={
            key: evidence[key].model_dump() for item in alerts for key in item["evidence_ids"]
        },
        signals={name: len(rows) for name, rows in rules.items()},
        mode="retrospective evidence review",
    )


def write_packet(report, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "case.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    text = [
        "# CredWatch case packet",
        "",
        f"Observations: {report['records']}  |  Correlated alerts: {len(report['alerts'])}",
        "",
    ]
    for item in report["alerts"]:
        text.extend(
            [
                f"## {item['actor']}",
                "",
                f"Role: {item['role']}",
                f"Severity: {item['severity']}",
                "Signals: " + ", ".join(item["signals"]),
                "",
                "Evidence IDs",
                "",
                *["- " + key for key in item["evidence_ids"]],
                "",
            ]
        )
    if "plan" in report:
        text.extend(
            [
                "## Response proposal",
                "",
                f"Decision: {report['plan']['decision']}",
                *["- " + action for action in report["plan"]["actions"]],
                "",
                "Entry closure: " + report["plan"]["close_entry"],
            ]
        )
    (directory / "case.md").write_text("\n".join(text) + "\n", encoding="utf-8")
