"""Attack path discovery, differential comparison, and fix ranking."""
from __future__ import annotations
import networkx as nx
from .model import SecurityGraph
from .attack import techniques_for_relations

def find_paths(graph: SecurityGraph, max_length: int = 8, max_paths: int = 500) -> list[dict]:
    g = nx.DiGraph()
    g.add_nodes_from(graph.nodes)
    g.add_edges_from((e.source, e.target, {"edge": e}) for e in graph.edges.values())
    entries = [n.id for n in graph.nodes.values() if n.entry]
    jewels = [n.id for n in graph.nodes.values() if n.crown_jewel]
    paths = []
    for start in entries:
        for end in jewels:
            if start == end or start not in g or end not in g: continue
            try:
                candidates = nx.all_simple_paths(g, start, end, cutoff=max_length)
                for nodes in candidates:
                    edges = [g[a][b]["edge"] for a, b in zip(nodes, nodes[1:])]
                    mitre = techniques_for_relations([e.relation for e in edges])
                    sens = graph.nodes[end].sensitivity
                    severity = "critical" if sens >= 3 and len(edges) <= 4 else "high" if sens >= 2 else "medium"
                    paths.append({"nodes": nodes, "edges": [e.key for e in edges], "reasons": [e.reason for e in edges],
                                  "asset": end, "asset_label": graph.nodes[end].label,
                                  "severity": severity, "mitre": mitre})
                    if len(paths) >= max_paths: return paths
            except nx.NetworkXNoPath:
                continue
    return paths

def compare_paths(base: list[dict], pull_request: list[dict]) -> list[dict]:
    key = lambda p: (tuple(p["nodes"]), tuple(p["edges"]))
    known = {key(p) for p in base}
    return [p for p in pull_request if key(p) not in known]

def rank_fixes(graph: SecurityGraph, paths: list[dict], limit: int = 5) -> list[dict]:
    """Find a minimum-cardinality set of graph edges separating path entries and assets."""
    if not paths:
        return []
    entries = {p["nodes"][0] for p in paths if p.get("nodes")}
    assets = {p["nodes"][-1] for p in paths if p.get("nodes")}
    network = nx.DiGraph()
    source, sink = "__pathguard_super_source__", "__pathguard_super_sink__"
    network.add_nodes_from(graph.nodes)
    candidate_keys = sorted({edge for p in paths for edge in p.get("edges", [])})
    infinity = len(candidate_keys) + len(entries) + len(assets) + 1
    for index, key in enumerate(candidate_keys):
        edge = graph.edges.get(key)
        if edge:
            edge_node = f"__pathguard_cut_edge_{index}__"
            network.add_edge(edge.source, edge_node, capacity=1, edge_key=key)
            network.add_edge(edge_node, edge.target, capacity=infinity)
    for entry in entries:
        network.add_edge(source, entry, capacity=len(graph.edges) + 1)
    for asset in assets:
        network.add_edge(asset, sink, capacity=len(graph.edges) + 1)
    try:
        _, partition = nx.minimum_cut(network, source, sink, capacity="capacity")
        left, right = partition
        cut_keys = {network[u][v]["edge_key"] for u in left for v in network.successors(u)
                    if v in right and "edge_key" in network[u][v]}
    except (nx.NetworkXError, nx.NetworkXUnbounded):
        cut_keys = set()
    counts: dict[str, int] = {}
    for path in paths:
        for edge_key in set(path["edges"]): counts[edge_key] = counts.get(edge_key, 0) + 1
    ranked = []
    selected = cut_keys or set(counts)
    for key in selected:
        count = counts.get(key, 0)
        edge = graph.edges.get(key)
        if not edge: continue
        ranked.append({"edge": key, "change": edge.permission or edge.relation,
                       "reason": edge.reason, "paths_broken": count, "minimum_cut": bool(cut_keys)})
    ranked.sort(key=lambda x: (-x["paths_broken"], 0 if x["change"] else 1, x["edge"]))
    return ranked if cut_keys else ranked[:limit]
