"""Graph storage behind a small interface.

Analyses and the API only use GraphStore. The implementation shipped here keeps nodes and edges in SQLite
and serves traversals from an in-memory adjacency index, which suits graphs of up to some hundred thousand
edges. A server-based graph database could sit behind the same interface; none has been written.
"""

from __future__ import annotations

import json
import sqlite3
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Protocol


@dataclass(slots=True)
class Node:
    id: str
    kind: str
    label: str
    layer: str  # internet | network | compute | identity | data | control
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Edge:
    src: str
    dst: str
    kind: str
    # Chance that an attacker who holds src gets dst. 0 marks structure that is not an attack step.
    likelihood: float = 0.0
    attrs: dict[str, Any] = field(default_factory=dict)


class GraphStore(Protocol):
    def replace(self, graph_id: str, nodes: Iterable[Node], edges: Iterable[Edge]) -> None: ...
    def node(self, graph_id: str, node_id: str) -> Node | None: ...
    def nodes(self, graph_id: str) -> list[Node]: ...
    def edges(self, graph_id: str) -> list[Edge]: ...
    def neighbours(self, graph_id: str, node_id: str, direction: str = "out") -> list[Edge]: ...
    def subgraph(self, graph_id: str, roots: Iterable[str], depth: int, limit: int) -> tuple[list[Node], list[Edge]]: ...


SCHEMA = """
CREATE TABLE IF NOT EXISTS graph_nodes (
  graph_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL, layer TEXT NOT NULL, attrs TEXT NOT NULL,
  PRIMARY KEY (graph_id, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS graph_edges (
  graph_id TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL, likelihood REAL NOT NULL, attrs TEXT NOT NULL,
  PRIMARY KEY (graph_id, src, dst, kind)) WITHOUT ROWID;
"""


class _Index:
    def __init__(self, nodes: list[Node], edges: list[Edge]):
        self.nodes = {n.id: n for n in nodes}
        self.edges = edges
        self.out: dict[str, list[Edge]] = {}
        self.into: dict[str, list[Edge]] = {}
        for e in edges:
            self.out.setdefault(e.src, []).append(e)
            self.into.setdefault(e.dst, []).append(e)


class SqliteGraphStore:
    def __init__(self, connect: Callable[[], sqlite3.Connection], cached_graphs: int = 4):
        self._connect = connect
        self._cache: OrderedDict[str, _Index] = OrderedDict()
        self._cached_graphs = cached_graphs
        self._lock = Lock()
        with connect() as db:
            db.executescript(SCHEMA)

    def replace(self, graph_id: str, nodes: Iterable[Node], edges: Iterable[Edge]) -> None:
        nodes, edges = list(nodes), list(edges)
        with self._connect() as db:
            db.execute("DELETE FROM graph_nodes WHERE graph_id = ?", (graph_id,))
            db.execute("DELETE FROM graph_edges WHERE graph_id = ?", (graph_id,))
            db.executemany("INSERT INTO graph_nodes VALUES (?,?,?,?,?,?)", [(graph_id, n.id, n.kind, n.label, n.layer, json.dumps(n.attrs)) for n in nodes])
            db.executemany("INSERT OR REPLACE INTO graph_edges VALUES (?,?,?,?,?,?)", [(graph_id, e.src, e.dst, e.kind, e.likelihood, json.dumps(e.attrs)) for e in edges])
        with self._lock:
            self._cache.pop(graph_id, None)

    def _index(self, graph_id: str) -> _Index:
        with self._lock:
            if graph_id in self._cache:
                self._cache.move_to_end(graph_id)
                return self._cache[graph_id]
        db = self._connect()
        nodes = [Node(r[0], r[1], r[2], r[3], json.loads(r[4])) for r in db.execute("SELECT id, kind, label, layer, attrs FROM graph_nodes WHERE graph_id = ?", (graph_id,))]
        edges = [Edge(r[0], r[1], r[2], r[3], json.loads(r[4])) for r in db.execute("SELECT src, dst, kind, likelihood, attrs FROM graph_edges WHERE graph_id = ?", (graph_id,))]
        index = _Index(nodes, edges)
        with self._lock:
            self._cache[graph_id] = index
            while len(self._cache) > self._cached_graphs:
                self._cache.popitem(last=False)
        return index

    def node(self, graph_id: str, node_id: str) -> Node | None:
        return self._index(graph_id).nodes.get(node_id)

    def nodes(self, graph_id: str) -> list[Node]:
        return list(self._index(graph_id).nodes.values())

    def edges(self, graph_id: str) -> list[Edge]:
        return list(self._index(graph_id).edges)

    def neighbours(self, graph_id: str, node_id: str, direction: str = "out") -> list[Edge]:
        index = self._index(graph_id)
        out = index.out.get(node_id, []) if direction in ("out", "both") else []
        into = index.into.get(node_id, []) if direction in ("in", "both") else []
        return [*out, *into]

    def subgraph(self, graph_id: str, roots: Iterable[str], depth: int, limit: int) -> tuple[list[Node], list[Edge]]:
        index = self._index(graph_id)
        keep = {r for r in roots if r in index.nodes}
        queue = deque((r, 0) for r in keep)
        while queue and len(keep) < limit:
            node, level = queue.popleft()
            if level == depth:
                continue
            for edge in self.neighbours(graph_id, node, "both"):
                other = edge.dst if edge.src == node else edge.src
                if other not in keep and len(keep) < limit:
                    keep.add(other)
                    queue.append((other, level + 1))
        return [index.nodes[i] for i in keep], [e for e in index.edges if e.src in keep and e.dst in keep]
