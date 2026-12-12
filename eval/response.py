"""Counterfactual response timing for recorded incidents. No cloud API calls."""

from bisect import bisect_right

from credwatch.containment.playbook import plan
from credwatch.containment.policy import example
from credwatch.containment.simulator import verify
from credwatch.graph.lineage import Graph, Node


def response_outcome(record, detected, cfg):
    times = record["times"]
    base = {
        "simulated_containment_time": None,
        "time_to_contain_seconds": None,
        "actions_before_containment": len(times),
        "ci_jobs_interrupted": 0,
        "owner_review_ms": None,
        "propagation_ms": None,
        "right_censored": True,
    }
    if detected is None:
        return {**base, "response_status": "undetected", "policy_rule": None}
    entry = record["entry"]
    tier = {"ci_role": "prod_cicd", "gateway": "unknown"}.get(entry, "standard")
    kind = {"canary": "canary", "ci_role": "role"}.get(entry, "user_key")
    is_preapproved = entry == "developer" and record["day"] % 2 == 0
    context = example(
        subject=kind,
        tier=tier,
        registered=entry == "canary",
        preapproved=is_preapproved,
        approved_by="fixture-owner" if is_preapproved else "",
        approved_at=times[0] - 1000 if is_preapproved else 0,
        incident_start=times[0],
        incident_end=detected,
        evidence=[record["actor"]],
    )
    vector = {
        "canary": "decoy",
        "developer": "developer_key",
        "ci_role": "ci_trust",
        "gateway": "gateway",
    }[entry]
    proposal = plan(context, vector)
    rule = proposal["rule_ids"][0]
    # The synthetic owner separately authorizes closing the entry vector and session cutoff.
    # A canary's only reachable target is the decoy, so its local block closes that path.
    wait = 0 if entry == "canary" else cfg["owner_review_ms"]
    cutoff = detected + wait
    effective = cutoff + cfg["propagation_ms"]
    # A persistence observation may reach the sensor after the original response.
    # Advance until every already-created artifact is observable and its removal has propagated.
    for _ in range(len(record.get("artifact_times", {}))):
        effective = max(
            [effective]
            + [
                event["arrival"] + cfg["propagation_ms"]
                for event in record.get("artifact_times", {}).values()
                if event["created"] <= effective and entry != "canary"
            ]
        )
    role = "prod_cicd" if entry == "ci_role" else record["actor"]
    nodes = [
        Node("external", "source"),
        Node("entry", "entry_vector"),
        Node("primary", "credential"),
        Node("again", "reentry"),
        Node("target", "resource"),
    ]
    edges = [
        ("external", "entry"),
        ("entry", "again"),
        ("again", "target"),
        ("external", "primary"),
        ("primary", "target"),
    ]
    disabled = ["primary", "entry"]
    if entry != "canary":
        nodes.append(Node("active", "session", times[0] - 1, times[0] + 12 * 3600000, role))
        edges.extend([("external", "active"), ("active", "target")])
    for artifact, observation in record.get("artifact_times", {}).items():
        created = observation["created"]
        if created <= effective and entry != "canary":
            artifact_plan = plan(
                example(
                    subject="artifact",
                    registered=False,
                    incident_actor=record["actor"],
                    artifact_creator=record["actor"],
                    created_at=created,
                    incident_start=times[0],
                    incident_end=effective,
                    evidence=[observation["event_id"]],
                ),
                vector,
            )
            if artifact_plan["rule_ids"] != ["artifact"]:
                raise ValueError("Unsupported artifact lineage in fixture")
            nodes.append(Node(artifact, "persistence_artifact"))
            edges.extend([("external", artifact), (artifact, "target")])
            disabled.append(artifact)
    if entry == "ci_role":
        for i in range(2):
            nodes.append(
                Node(
                    f"job-{i}",
                    "session",
                    times[0] - i - 1,
                    times[0] + 3600000,
                    role,
                    f"deployment-{i}",
                )
            )
    graph = Graph({n.id: n for n in nodes}, edges)
    immediate = verify(
        graph,
        ["primary", "entry"] if entry == "canary" else ["primary"] if rule == "preapproved" else [],
        {role: detected} if rule == "preapproved" else {},
        now=detected,
    )
    completed = verify(graph, disabled, {role: cutoff} if entry != "canary" else {}, now=effective)
    if not completed["verified"]:
        raise AssertionError(completed)
    return {
        **base,
        "policy_rule": rule,
        "response_status": "automatic" if not wait else "modeled_owner_approval",
        "simulated_containment_time": effective,
        "time_to_contain_seconds": (effective - times[0]) / 1000,
        "actions_before_containment": bisect_right(times, effective),
        "right_censored": False,
        "owner_review_ms": wait,
        "propagation_ms": cfg["propagation_ms"],
        "automatic_plan_closes_paths": immediate["verified"],
        "ci_jobs_interrupted": completed["ci_jobs_interrupted"],
    }
