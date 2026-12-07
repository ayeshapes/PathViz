"""Route stability: merge N routes of one target into a weighted graph and score how stable it is.

Each run is a list of hop IPs (``*`` / ``None`` = no reply). The runs are merged into a
**layered directed graph**: a node is ``(position, ip)``, an edge joins consecutive hops,
and a weight is the number of runs that used the node or edge. From it we get

* the **modal path** (the route most runs agree on),
* the **stability score** = fraction of runs that follow the modal path (1.0 = never changed),
* the **distinct paths** with their frequencies.

Design decisions
----------------
* **Nodes carry the hop position, not just the IP.** Keying by IP alone would merge a
  router seen at two positions into a cycle, and would fuse the unrelated ``*`` hops of a
  route into one node. ``(position, ip)`` keeps the graph a DAG, so the heaviest path is a
  simple dynamic programme over positions.
* **"Max-weight path" is judged by its weakest link, not the sum.** Summing weights favours
  long paths: 6 runs of ``A-B-C`` against 4 runs of ``A-B-C-D-E-F-G`` would pick the 4-run
  route because it has more edges. Instead each path is scored by ``(smallest edge weight
  on it, total weight)`` and the best wins. A final edge ``last hop -> END`` carries the
  number of runs that *stopped* there, so a prefix shared by everyone is not mistaken for a
  popular whole route. With consistent data the modal path is an observed route; with a
  very mixed history it can be a composite no single run took, and the score then honestly
  comes out low.
* **Silent hops are wildcards when scoring** (``star_wildcard=True``): a run that equals the
  modal path except that some hops did not answer still counts as following it, otherwise a
  rate-limited router would drag the score down with no route change at all. The graph and
  the distinct-path list stay exact; set ``star_wildcard=False`` for the literal "identical
  routes" definition.
* **Trailing ``*`` hops are dropped** before anything else. A target that ignores ICMP makes
  the tracer run to ``max_ttl``; the number of trailing stars is noise, not route.
* **Nothing to compute is ``None``**, not 0 (same convention as ``engine.stats``): no runs
  means no score.
* Ties are broken by the sorted order of the IPs, so the result is deterministic.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from analysis.align import STAR

__all__ = ["Node", "PathFreq", "RouteGraph", "Stability", "SOURCE", "analyze", "build_graph",
           "matches", "modal_path", "normalize"]

Node = tuple[int, str]            # (hop position starting at 1, ip); position 0 is the source
Route = tuple[str, ...]
SOURCE: Node = (0, "<src>")


def normalize(route: Iterable[str | None], strip_trailing_stars: bool = True) -> Route:
    """``route`` as a tuple of IPs: ``None`` -> ``*`` and (by default) trailing ``*`` removed."""
    out = [x or STAR for x in route]
    while strip_trailing_stars and out and out[-1] == STAR:
        out.pop()
    return tuple(out)


@dataclass
class RouteGraph:
    """The merged graph. ``nodes`` / ``edges`` map to the number of runs using them;
    ``ends[node]`` is how many runs finished at ``node``."""

    nodes: dict[Node, int] = field(default_factory=dict)
    edges: dict[tuple[Node, Node], int] = field(default_factory=dict)
    ends: dict[Node, int] = field(default_factory=dict)


@dataclass(frozen=True)
class PathFreq:
    """One distinct route, how many runs took it and the fraction of all runs."""

    path: Route
    count: int
    fraction: float


@dataclass(frozen=True)
class Stability:
    """Everything :func:`analyze` computes. ``score`` is ``None`` when there are no runs."""

    n_runs: int
    modal_path: Route
    score: float | None
    paths: tuple[PathFreq, ...]
    graph: RouteGraph

    def as_dict(self, include_graph: bool = True) -> dict[str, Any]:
        """JSON-friendly form; ``include_graph=False`` leaves out the node and edge lists."""
        out: dict[str, Any] = {
            "n_runs": self.n_runs, "score": self.score, "modal_path": list(self.modal_path),
            "paths": [{"path": list(p.path), "count": p.count, "fraction": p.fraction} for p in self.paths],
        }
        if include_graph:
            g = self.graph
            out["nodes"] = [{"hop": k, "ip": ip, "weight": w} for (k, ip), w in sorted(g.nodes.items())]
            out["edges"] = [{"from": {"hop": a[0], "ip": a[1]}, "to": {"hop": b[0], "ip": b[1]}, "weight": w}
                            for (a, b), w in sorted(g.edges.items())]
        return out


def build_graph(routes: Iterable[Route]) -> RouteGraph:
    """Merge already-normalised routes into a :class:`RouteGraph`."""
    g = RouteGraph()
    for route in routes:
        prev = SOURCE
        g.nodes[SOURCE] = g.nodes.get(SOURCE, 0) + 1
        for k, ip in enumerate(route, start=1):
            node = (k, ip)
            g.nodes[node] = g.nodes.get(node, 0) + 1
            g.edges[(prev, node)] = g.edges.get((prev, node), 0) + 1
            prev = node
        g.ends[prev] = g.ends.get(prev, 0) + 1
    return g


def modal_path(g: RouteGraph) -> Route:
    """The max-weight path through ``g`` (weakest link first, then total weight; see module doc)."""
    if not g.nodes:
        return ()
    preds: dict[Node, list[tuple[Node, int]]] = {}
    for (a, b), w in g.edges.items():
        preds.setdefault(b, []).append((a, w))
    # best[node] = ((weakest edge, total weight), previous node); processed by position
    best: dict[Node, tuple[tuple[float, int], Node | None]] = {SOURCE: ((float("inf"), 0), None)}
    for node in sorted(n for n in g.nodes if n != SOURCE):
        cands = []
        for u, w in sorted(preds.get(node, [])):
            if u in best:
                (weak, total), _ = best[u]
                cands.append(((min(weak, w), total + w), u))
        if cands:
            # strictly-greater wins; ``sorted`` above makes the first of equal candidates stable
            top = cands[0]
            for c in cands[1:]:
                if c[0] > top[0]:
                    top = c
            best[node] = top
    final: tuple[tuple[float, int], Node] | None = None
    for node in sorted(g.ends):
        if node not in best:
            continue
        (weak, total), _ = best[node]
        score = (min(weak, g.ends[node]), total + g.ends[node])
        if final is None or score > final[0]:
            final = (score, node)
    if final is None:
        return ()
    path: list[str] = []
    node: Node | None = final[1]
    while node is not None and node != SOURCE:
        path.append(node[1])
        node = best[node][1]
    return tuple(reversed(path))


def matches(route: Route, reference: Route, star_wildcard: bool = True) -> bool:
    """``True`` if ``route`` follows ``reference``: same length, each hop equal (or, with
    ``star_wildcard``, equal or ``*`` on either side)."""
    if len(route) != len(reference):
        return False
    return all(a == b or (star_wildcard and STAR in (a, b)) for a, b in zip(route, reference))


def analyze(routes: Sequence[Iterable[str | None]], star_wildcard: bool = True,
            strip_trailing_stars: bool = True) -> Stability:
    """Merge ``routes`` (oldest or newest first, order does not matter) and score their stability."""
    norm = [normalize(r, strip_trailing_stars) for r in routes]
    n = len(norm)
    graph = build_graph(norm)
    modal = modal_path(graph)
    freq = Counter(norm)
    paths = tuple(PathFreq(p, c, c / n) for p, c in sorted(freq.items(), key=lambda kv: (-kv[1], kv[0])))
    score = None if n == 0 else sum(1 for r in norm if matches(r, modal, star_wildcard)) / n
    return Stability(n, modal, score, paths, graph)
