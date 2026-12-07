"""Glue between the analysis modules and the app: events for a new run, a report for a view.

Both functions take ``runs``: the stored runs of **one target and one flow id**, oldest
first, the run in question last (each a dict with a ``hops`` list, as ``storage.db`` returns
them). They are pure, so they are tested without Flask or a database.

Design decisions
----------------
* **An event is raised once, when something *starts*.** Route changes are compared with the
  previous run. Anomalies and bottlenecks are *states* ("hop 7 is anomalous", "the
  bottleneck is hop 4"): the state is computed for the newest run and for the history
  without it, and only keys that are new become events. Otherwise a latency step would
  write one event per run for as long as it lasts.
* **Route changes ignore silent hops.** An op counts only if it touches a real hop
  (``Alignment.changes()``); a hop that stopped answering is not a new route.
* **Anomaly events use the MAD detector** (the one that is meant to replace the 2x rule);
  the other two are reported in the view so they can be compared, never stored as events.
* The bottleneck uses the typical RTT (median of the last few runs), not a single run, so
  one noisy trace does not move it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from analysis import anomaly
from analysis.align import align, ips
from analysis.stability import analyze

__all__ = ["Event", "build_report", "detect_events"]

Run = Mapping[str, Any]
BOTTLENECK_RUNS = 5          # runs behind the "typical" RTT used for bottleneck detection
STABILITY_RUNS = 50          # newest runs merged into the stability graph


@dataclass(frozen=True)
class Event:
    """Something worth telling the user about. ``kind`` is ``route_change``, ``anomaly`` or
    ``bottleneck``; ``detail`` holds the numbers behind ``message``."""

    kind: str
    ttl: int | None
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """The shape ``storage.db.save_events`` expects."""
        return {"kind": self.kind, "ttl": self.ttl, "message": self.message, "detail": self.detail}


def _traces(runs: Sequence[Run]) -> list[list[Mapping[str, Any]]]:
    return [list(r["hops"]) for r in runs]


# --------------------------------------------------------------------------- route changes
def _route_changes(runs: Sequence[Run]) -> list[Event]:
    if len(runs) < 2:
        return []
    old, new = list(runs[-2]["hops"]), list(runs[-1]["hops"])
    out = []
    for op in align(ips(old), ips(new)).changes():
        hop = new[op.new_index] if op.new_index is not None else old[op.old_index]
        ttl = int(hop["ttl"])
        if op.kind == "replaced":
            msg = f"Hop {ttl}: {op.old} -> {op.new}"
        elif op.kind == "inserted":
            msg = f"New hop {ttl}: {op.new}"
        else:
            msg = f"Hop {ttl} ({op.old}) is no longer on the path"
        out.append(Event("route_change", ttl, msg, {"op": op.kind, "old": op.old, "new": op.new}))
    return out


# --------------------------------------------------------------------------- states
def _states(runs: Sequence[Run], window: int, threshold: float) -> dict[tuple[str, int], Event]:
    """Anomaly and bottleneck states of the newest run in ``runs``, keyed by ``(kind, ttl)``."""
    states: dict[tuple[str, int], Event] = {}
    if not runs:
        return states
    traces = _traces(runs)
    for ttl, points in anomaly.scan(traces, anomaly.Method.MAD, window=window, threshold=threshold).items():
        p = points[-1]
        if p.flagged:
            states[("anomaly", ttl)] = Event(
                "anomaly", ttl,
                f"Hop {ttl}: median RTT {p.value:.1f} ms vs typical {p.baseline:.1f} ms "
                f"(robust z {p.score:.1f}, 2 runs in a row)",
                {"value": p.value, "baseline": p.baseline, "z": round(p.score, 2), "method": "mad"})
    b = anomaly.find_bottleneck(anomaly.typical_rtts(traces, BOTTLENECK_RUNS))
    if b:
        states[("bottleneck", b.ttl)] = Event(
            "bottleneck", b.ttl,
            f"Hop {b.ttl}: latency steps up by {b.step_ms:.0f} ms ({b.before_ms:.0f} -> {b.after_ms:.0f} ms) "
            "and stays up on every later hop", b.as_dict())
    return states


def detect_events(runs: Sequence[Run], window: int = anomaly.DEFAULT_WINDOW,
                  threshold: float = anomaly.DEFAULT_THRESHOLD[anomaly.Method.MAD]) -> list[Event]:
    """Events that *begin* with the newest run of ``runs`` (see the module docstring)."""
    if not runs:
        return []
    now, before = _states(runs, window, threshold), _states(runs[:-1], window, threshold)
    events = _route_changes(runs)
    events += [now[k] for k in sorted(now.keys() - before.keys())]
    return events


# --------------------------------------------------------------------------- the view
def build_report(runs: Sequence[Run], window: int = anomaly.DEFAULT_WINDOW,
                 threshold: float = anomaly.DEFAULT_THRESHOLD[anomaly.Method.MAD]) -> dict[str, Any]:
    """Analysis of the newest run in ``runs`` as JSON-friendly data.

    Keys: ``stability`` (over the last :data:`STABILITY_RUNS` runs, no graph), ``route_diff``
    (every op that is not ``same`` against the previous run, ``*`` edits included),
    ``detectors`` (``{ttl: {method: {score, exceeds, flagged}}}`` for the newest run, all
    three methods) and ``bottleneck`` (or ``None``).
    """
    if not runs:
        return {"stability": analyze([]).as_dict(False), "route_diff": [], "detectors": {}, "bottleneck": None}
    traces = _traces(runs)
    stability = analyze([ips(t) for t in traces[-STABILITY_RUNS:]]).as_dict(include_graph=False)
    diff = []
    if len(runs) > 1:
        diff = [o.as_dict() for o in align(ips(traces[-2]), ips(traces[-1])).changes(include_star=True)]
    detectors: dict[int, dict[str, Any]] = {}
    for m in anomaly.Method:
        kwargs: dict[str, Any] = {}
        if m is not anomaly.Method.RATIO:
            kwargs = {"window": window, "threshold": threshold}
        for ttl, points in anomaly.scan(traces, m, **kwargs).items():
            p = points[-1]
            detectors.setdefault(ttl, {})[m.value] = {
                "score": None if p.score is None else round(p.score, 2),
                "exceeds": p.exceeds, "flagged": p.flagged}
    b = anomaly.find_bottleneck(anomaly.typical_rtts(traces, BOTTLENECK_RUNS))
    return {"stability": stability, "route_diff": diff, "detectors": detectors,
            "bottleneck": b.as_dict() if b else None}
