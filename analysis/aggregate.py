"""Aggregated stability graph: N routes merged into nodes and edges with frequency and latency.

``analysis.stability`` answers "which route is the usual one?" and keeps only counts. The
front end needs more: for every edge **how often** it was used (line thickness) and **how slow**
it was (colour). This module builds that from routes expressed as *steps*, so the same code
serves the hop-level graph and the AS-level graph.

Design decisions
----------------
* **A route is a list of steps** ``(key, label, rtt)``. :func:`hop_steps` and :func:`as_steps`
  turn stored hops / AS blocks into steps; :func:`aggregate` knows nothing about IPs or ASes.
* **Frequency is per run**, not per traversal: ``count`` is the number of runs that used the node
  or edge, ``frequency`` is ``count / n_runs``. A node visited twice in one run still counts once.
* **Edge latency = median RTT of the edge's far end**, over the runs that used the edge. The
  difference of two RTTs would be more "per link" but is dominated by noise (a router's ICMP
  reply is slow-pathed), and a median of a level is robust and easy to explain. Runs where
  that RTT is missing are left out of the median; no data at all gives ``None`` (never 0).
* **Hop-level keys carry the TTL** (``"3|10.0.0.1"``) exactly like ``analysis.stability`` nodes, so
  the graph is a layered DAG and silent hops at different positions stay separate.
* **AS-level keys do not carry a position**, but a key that repeats inside one route (private ->
  public -> private) gets a ``#2`` suffix so a route can never create a cycle.
* Trailing silent hops are dropped, as in ``analysis.stability``.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from statistics import median
from typing import Any, Mapping, Sequence

from analysis.align import STAR

__all__ = ["Step", "SOURCE_ID", "aggregate", "as_steps", "hop_steps"]

Step = tuple[str, str, float | None]   # (node key, display label, RTT in ms or None)
SOURCE_ID = "src"


def hop_steps(hops: Sequence[Mapping[str, Any]]) -> list[Step]:
    """Steps for one stored run, one per hop, trailing silent hops removed."""
    steps = [(f"{h['ttl']}|{h.get('ip') or STAR}", h.get("ip") or STAR, h.get("rtt"))
             for h in sorted(hops, key=lambda x: x["ttl"])]
    while steps and steps[-1][1] == STAR:
        steps.pop()
    return steps


def as_steps(blocks: Sequence[Any]) -> list[Step]:
    """Steps for one run's :class:`intel.asn.AsBlock` list; the RTT of a step is the block's exit RTT."""
    seen: Counter[str] = Counter()
    steps = []
    for b in blocks:
        base = f"AS{b.asn}" if b.kind == "as" else (f"silent@{b.entry_ttl}" if b.kind == "silent" else b.kind)
        seen[base] += 1
        steps.append((base if seen[base] == 1 else f"{base}#{seen[base]}", b.label, b.exit_rtt))
    return steps


def _median(values: Sequence[float | None]) -> float | None:
    real = [v for v in values if v is not None]
    return round(median(real), 3) if real else None


def aggregate(routes: Sequence[Sequence[Step]]) -> dict[str, Any]:
    """Merge ``routes`` into ``{"n_runs", "nodes", "edges"}`` (JSON-friendly).

    Node: ``id, label, count, frequency, layer, median_rtt``. ``layer`` is the median position of
    the node over the runs that contain it (the source is layer 0), for left-to-right layout.
    Edge: ``source, target, count, frequency, median_rtt``. The source node has id ``"src"``.
    """
    n = len(routes)
    node_count: Counter[str] = Counter({SOURCE_ID: n})
    labels: dict[str, str] = {SOURCE_ID: "You"}
    positions: dict[str, list[int]] = defaultdict(list)
    node_rtts: dict[str, list[float | None]] = defaultdict(list)
    edge_count: Counter[tuple[str, str]] = Counter()
    edge_rtts: dict[tuple[str, str], list[float | None]] = defaultdict(list)

    for route in routes:
        prev = SOURCE_ID
        for pos, (key, label, rtt) in enumerate(route, start=1):
            labels.setdefault(key, label)
            node_count[key] += 1
            positions[key].append(pos)
            node_rtts[key].append(rtt)
            edge_count[(prev, key)] += 1
            edge_rtts[(prev, key)].append(rtt)
            prev = key

    def frac(c: int) -> float:
        return c / n if n else 0.0

    nodes = [{"id": k, "label": labels[k], "count": c, "frequency": frac(c),
              "layer": 0 if k == SOURCE_ID else median(positions[k]),
              "median_rtt": 0.0 if k == SOURCE_ID else _median(node_rtts[k])}
             for k, c in sorted(node_count.items(), key=lambda kv: (-kv[1], kv[0]))] if n else []
    edges = [{"source": a, "target": b, "count": c, "frequency": frac(c), "median_rtt": _median(edge_rtts[(a, b)])}
             for (a, b), c in sorted(edge_count.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"n_runs": n, "nodes": nodes, "edges": edges}
