"""Small, serializable security graph model."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any

@dataclass
class Node:
    id: str
    kind: str
    label: str
    attributes: dict[str, Any] = field(default_factory=dict)
    entry: bool = False
    crown_jewel: bool = False
    sensitivity: int = 1

@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    relation: str
    reason: str = ""
    permission: str = ""
    @property
    def key(self) -> str:
        return "|".join((self.source, self.target, self.relation, self.permission))

@dataclass
class SecurityGraph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[str, Edge] = field(default_factory=dict)
    def add_node(self, node: Node) -> None:
        self.nodes[node.id] = node
    def add_edge(self, edge: Edge) -> None:
        if edge.source in self.nodes and edge.target in self.nodes:
            self.edges[edge.key] = edge
    def to_dict(self) -> dict[str, Any]:
        return {"nodes": [vars(n) for n in self.nodes.values()], "edges": [vars(e) for e in self.edges.values()]}
