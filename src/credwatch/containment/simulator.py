"""Read-only verification of a proposed action list against explicit graph assumptions."""

from credwatch.graph.lineage import reachable


def verify(graph, disabled=(), cutoffs=None, now=30):
    cutoffs = cutoffs or {}
    disabled = set(disabled)
    unknown = disabled - set(graph.nodes)
    if unknown:
        raise ValueError(f"Unknown graph node: {sorted(unknown)}")
    if any(
        graph.nodes[n].kind not in {"entry_vector", "credential", "network", "persistence_artifact"}
        for n in disabled
    ):
        raise ValueError(
            "Only entry vectors, credentials, network paths and artifacts may be disabled"
        )
    roles = {n.role for n in graph.nodes.values() if n.kind == "session"}
    if set(cutoffs) - roles or any(
        type(t) is not int or not 0 <= t <= now for t in cutoffs.values()
    ):
        raise ValueError("Token cutoffs must refer to a known role and an observed cutoff time")
    interrupted = set()
    for node in graph.nodes.values():
        if (
            node.kind == "session"
            and node.issued < cutoffs.get(node.role, 0)
            and node.issued <= now < node.expires
        ):
            disabled.add(node.id)
            if node.ci_job:
                interrupted.add(node.ci_job)
    paths = reachable(graph, disabled, now)
    return dict(
        verified=not paths,
        remaining_witness_paths=paths,
        ci_jobs_interrupted=len(interrupted),
        interrupted_jobs=sorted(interrupted),
        as_of=now,
        disabled=sorted(disabled),
    )
