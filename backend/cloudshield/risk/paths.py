"""Attack paths: internet -> compute -> identity -> sensitive data.

score = 100 x sensitivity(target) x product of likelihood(step)

For each sensitive store the most likely chain is found with Dijkstra on -log(likelihood). Showing only the
best chain per entry point keeps the list short enough to act on.
"""

from __future__ import annotations

import heapq
import math
from collections import defaultdict
from typing import Any

from ..analysis.sensitivity import SENSITIVE
from ..graph.store import Edge, Node

MIN_SCORE = 5
MAX_HOPS = 8
LEVELS = ((70, "critical"), (40, "high"), (20, "medium"), (0, "low"))


def level_of(score: float) -> str:
    return next(name for floor, name in LEVELS if score >= floor)


def find_attack_paths(nodes: list[Node], edges: list[Edge], source: str = "internet") -> list[dict[str, Any]]:
    by_id = {n.id: n for n in nodes}
    outgoing: dict[str, list[Edge]] = defaultdict(list)
    for e in edges:
        if e.likelihood > 0:
            outgoing[e.src].append(e)
    paths = []
    for first in outgoing.get(source, []):
        best = _most_likely(first, outgoing, source)
        for target, (probability, chain) in best.items():
            node = by_id[target]
            sensitivity = node.attrs.get("sensitivity", 0.0)
            if sensitivity < SENSITIVE:
                continue
            score = round(100 * sensitivity * probability, 1)
            if score < MIN_SCORE:
                continue
            paths.append({
                "id": f"{first.dst}->{target}",
                "score": score,
                "level": level_of(score),
                "entry": first.dst,
                "target": target,
                "target_label": node.label,
                "sensitivity": sensitivity,
                "sensitivity_reason": node.attrs.get("sensitivity_reason", ""),
                "nodes": [source, *(e.dst for e in chain)],
                "steps": [
                    {"src": e.src, "src_label": by_id[e.src].label, "dst": e.dst, "dst_label": by_id[e.dst].label, "dst_kind": by_id[e.dst].kind, "kind": e.kind, "likelihood": e.likelihood, "attrs": e.attrs}
                    for e in chain
                ],
            })
    return sorted(paths, key=lambda p: (-p["score"], len(p["steps"]), p["id"]))


def _most_likely(first: Edge, outgoing: dict[str, list[Edge]], source: str) -> dict[str, tuple[float, list[Edge]]]:
    """Best chain from one entry point to every node it can reach."""
    start = -math.log(first.likelihood)
    cost: dict[str, float] = {first.dst: start}
    via: dict[str, Edge] = {first.dst: first}
    hops = {first.dst: 1}
    heap = [(start, first.dst)]
    done = set()
    while heap:
        d, node = heapq.heappop(heap)
        if node in done:
            continue
        done.add(node)
        if hops[node] >= MAX_HOPS:
            continue
        for edge in outgoing.get(node, []):
            nd = d - math.log(edge.likelihood)
            if edge.dst != source and nd < cost.get(edge.dst, math.inf) - 1e-12:
                cost[edge.dst], via[edge.dst], hops[edge.dst] = nd, edge, hops[node] + 1
                heapq.heappush(heap, (nd, edge.dst))
    out = {}
    for node in done:
        chain, current = [], node
        while True:
            edge = via[current]
            chain.append(edge)
            if edge is first:
                break
            current = edge.src
        out[node] = (math.exp(-cost[node]), chain[::-1])
    return out


def choke_points(paths: list[dict[str, Any]], limit: int = 8) -> list[dict[str, Any]]:
    """Single steps whose removal breaks the most path score. This is what to fix first."""
    totals: dict[tuple[str, str, str], dict[str, Any]] = {}
    for path in paths:
        for step in path["steps"]:
            key = (step["src"], step["dst"], step["kind"])
            entry = totals.setdefault(key, {**{k: step[k] for k in ("src", "src_label", "dst", "dst_label", "kind")}, "paths": 0, "score": 0.0})
            entry["paths"] += 1
            entry["score"] = round(entry["score"] + path["score"], 1)
    return sorted(totals.values(), key=lambda t: (-t["score"], -t["paths"]))[:limit]
