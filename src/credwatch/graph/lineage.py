from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Node:
    id: str
    kind: str
    issued: int = 0
    expires: int = 0
    role: str = ""
    ci_job: str = ""


@dataclass
class Graph:
    nodes: dict[str, Node]
    edges: list[tuple[str, str]]


def load_graph(document):
    allowed = {
        "source",
        "network",
        "entry_vector",
        "reentry",
        "credential",
        "persistence_artifact",
        "session",
        "resource",
    }
    nodes = {}
    for record in document["nodes"]:
        node = Node(**record)
        if not node.id or node.id in nodes or node.kind not in allowed:
            raise ValueError("Invalid or duplicate graph node")
        if node.kind == "session" and (not node.role or not 0 <= node.issued < node.expires):
            raise ValueError("Session requires a role and valid lifetime")
        nodes[node.id] = node
    if not {"source", "resource"} <= {node.kind for node in nodes.values()}:
        raise ValueError("Graph requires a source and a protected resource")
    edges = [tuple(edge) for edge in document["edges"]]
    if any(len(edge) != 2 or any(endpoint not in nodes for endpoint in edge) for edge in edges):
        raise ValueError("Unknown edge endpoint")
    return Graph(nodes, edges)


def scenario():
    nodes = [
        Node("external", "source"),
        Node("proxy-a", "network"),
        Node("proxy-b", "network"),
        Node("entry", "entry_vector"),
        Node("reentry", "reentry"),
        Node("primary", "credential"),
        Node("extra-key", "persistence_artifact"),
        Node("cron", "persistence_artifact"),
        Node("live", "session", 12, 100, "prod_cicd"),
        Node("ci-01", "session", 13, 100, "prod_cicd", "deploy-one"),
        Node("ci-02", "session", 15, 120, "prod_cicd", "deploy-two"),
        Node("bucket", "resource"),
    ]
    edges = [("external", p) for p in ("proxy-a", "proxy-b")]
    edges.extend(
        (p, n)
        for p in ("proxy-a", "proxy-b")
        for n in ("entry", "primary", "live", "extra-key", "cron")
    )
    edges.extend(
        [
            ("entry", "reentry"),
            ("reentry", "bucket"),
            ("primary", "bucket"),
            ("live", "bucket"),
            ("extra-key", "bucket"),
            ("cron", "bucket"),
        ]
    )
    return Graph({n.id: n for n in nodes}, edges)


def reachable(graph, blocked, now):
    edges = defaultdict(list)
    for a, b in graph.edges:
        edges[a].append(b)
    queue = deque([(n.id, [n.id]) for n in graph.nodes.values() if n.kind == "source"])
    visited = set()
    paths = []
    while queue:
        name, path = queue.popleft()
        if name in blocked or name in visited:
            continue
        visited.add(name)
        node = graph.nodes[name]
        if node.kind == "session" and not node.issued <= now < node.expires:
            continue
        if node.kind == "resource":
            paths.append(path)
        for dest in edges[name]:
            queue.append((dest, [*path, dest]))
    return paths
