"""Multipath Explorer: run one experiment over several flow ids and describe what was seen.

This is the bridge between :mod:`engine.flows` (which traces and compares the flows) and the web
app, the way :mod:`engine.runner` is for single traces. It sends nothing itself.

* :func:`discover` runs ``flows.run_flows`` with the configured probe settings, reports progress,
  can be stopped, and keeps the finished flows if a later one fails.
* :func:`describe` turns the :class:`engine.flows.FlowReport` into the JSON the UI draws. Pure.

Design decisions
----------------
* **Fixed budget, not** ``run_adaptive``. The adaptive mode opens a sniffer per probe and cannot be
  stopped half-way, and most of its flows are probed at only a few TTLs, so they are not paths.
  ``run_flows`` traces every flow from end to end. The adaptive *rule* is still used to say how far
  the sample goes: :func:`engine.flows.probes_needed` and :func:`engine.flows.confidence` are
  applied per TTL to the number of flows that answered there. This is not an implementation of MDA.
* **Flow ids never overlap with ordinary traces.** Those use ``settings.flow_id``; an experiment
  starts at the id after it. Replies are matched by the flow's identifier/ports, so a monitor
  tracing the same target at the same time cannot take an experiment's replies. The app runs one
  experiment at a time for the same reason.
* **No path is completed by guessing.** ``FlowReport.paths`` fills a flow's silent hops from other
  flows and is order dependent when a gap fits several paths, so it is not published. Instead
  ``paths`` here lists exactly what flows observed: flows are grouped only if their observations are
  identical, ``complete`` is true only without gaps up to the target, and an incomplete one says
  which complete paths it is ``compatible_with`` (possibly several: then its branch is unknown).
* **Links are drawn only between two answers of one flow.** ``skipped`` on a link counts the silent
  TTLs in between; ``uncertain`` marks a link touching a TTL where that flow saw two routers.
"""
from __future__ import annotations

import threading
from dataclasses import replace
from typing import Any, Callable, Sequence

from config import settings
from engine.errors import PrivilegeError, TraceError
from engine.flows import (FlowPath, FlowReport, analyse_flows, confidence, probes_needed, run_flows)
from engine.probe import MAX_FLOW_ID, Mode
from engine.tracer import TraceResult, trace

__all__ = ["describe", "discover", "first_flow_id"]

Progress = Callable[[dict[str, Any]], None]
SILENT_FLOWS_LIMIT = 2      # give up when this many flows in a row, from the first on, hear nothing at all


class _Stopped(Exception):
    """The user asked to stop (raised out of ``run_flows`` by a callback)."""


def first_flow_id(flows: int) -> int:
    """First id of a block of ``flows`` consecutive ids that leaves out ``settings.flow_id``."""
    start = settings.flow_id + 1
    return start if start + flows - 1 <= MAX_FLOW_ID else 0


def discover(target: str, flows: int, *, mode: str | None = None, probes_per_hop: int = 2,
             stop: threading.Event | None = None, progress: Progress | None = None,
             trace_fn: Callable[..., TraceResult] = trace) -> dict[str, Any]:
    """Trace ``target`` once per flow id and return the description of the result.

    ``mode`` defaults to ``PATHVIZ_TRACE_MODE``; hop limit, timeout, port and parallelism are those
    of ordinary web traces. ``progress`` receives ``{"flow", "flows", "flow_id", "ttl"}`` after every
    hop and the same with ``"finished": True`` after every flow. Setting ``stop`` ends the
    experiment at the next hop.

    A failure or a stop after at least two finished flows returns those, with ``error`` set and
    ``finished`` false. Otherwise the error is raised: ``ValueError`` (bad input, unknown name),
    :class:`engine.errors.PrivilegeError`, or :class:`TraceError` (nothing usable was measured).
    """
    probe_mode = Mode(mode or settings.trace_mode)
    first = first_flow_id(flows)
    done: list[TraceResult] = []

    def tell(ttl: int | None, **extra: Any) -> None:
        if progress is not None:
            progress({"flow": len(done) + 1, "flows": flows, "flow_id": first + len(done), "ttl": ttl, **extra})

    def on_hop(ttl: int, _probes: Sequence[Any]) -> None:
        if stop is not None and stop.is_set():
            raise _Stopped
        tell(ttl)

    def on_trace(result: TraceResult) -> None:
        tell(None, finished=True, reached=result.reached)
        done.append(result)
        if len(done) == SILENT_FLOWS_LIMIT and not any(p.ip for t in done for p in t.probes):
            raise TraceError(
                f"No router and no destination answered {len(done)} flows to {target}, so there is nothing to compare. "
                "Try another probe type. If this happens for every target, the network this server runs in is "
                "blocking traceroute replies.")
        if stop is not None and stop.is_set() and len(done) < flows:
            raise _Stopped

    error: str | None = None
    try:
        report = run_flows(
            target, flows, first_flow_id=first, trace_fn=trace_fn, on_trace=on_trace, on_hop=on_hop,
            mode=probe_mode, max_ttl=settings.web_max_hops, probes_per_hop=probes_per_hop,
            timeout=settings.probe_timeout, parallelism=settings.trace_parallelism,
            port=(settings.trace_port or None) if probe_mode.value == settings.trace_mode else None)
    except (PrivilegeError, TraceError):
        raise
    except (_Stopped, OSError, RuntimeError) as e:            # RuntimeError: the sniffer did not start
        stopped = isinstance(e, _Stopped)
        error = "Stopped before all flows were traced." if stopped else f"Sending probes failed: {e}"
        if len(done) < 2 or not any(p.ip for t in done for p in t.probes):
            raise TraceError(error + " Fewer than two flows gave a result, so there is nothing to compare.") from e
        report = analyse_flows(done)
    return describe(report, flows_requested=flows, error=error)


# --------------------------------------------------------------------------- description
def _by_popularity(ips: dict[str, set[int]]) -> list[str]:
    """Interfaces of one TTL: most flows first, then by address (a stable order for the drawing)."""
    return sorted(ips, key=lambda ip: (-len(ips[ip]), ip))


def _ttl_rows(report: FlowReport) -> list[dict[str, Any]]:
    """One row per TTL up to the last one that answered; every responder counts, not only the main one."""
    last = max((len(f.path) for f in report.flow_paths), default=0)
    divergent = {d.ttl for d in report.divergences}
    rows = []
    for ttl in range(1, last + 1):
        seen: dict[str, set[int]] = {}
        probed, answered = [], set()
        for t in report.traces:
            probes = t.probes_at(ttl)
            if not probes:
                continue                              # this flow had already ended before this TTL
            probed.append(t.flow_id)
            for p in probes:
                if p.ip:
                    seen.setdefault(p.ip, set()).add(t.flow_id)
                    answered.add(t.flow_id)
        k, n = len(seen), len(answered)
        rows.append({
            "ttl": ttl,
            "interfaces": [{"ip": ip, "flow_ids": sorted(seen[ip])} for ip in _by_popularity(seen)],
            "flows_probed": len(probed), "flows_answered": n,
            "silent_flow_ids": [f for f in probed if f not in answered],
            "divergent": ttl in divergent,
            "ambiguous_flow_ids": [f.flow_id for f in report.flow_paths if ttl in f.ambiguous_ttls],
            "flows_needed": probes_needed(k, settings.mda_alpha) if k else None,
            "confidence": round(confidence(k, n), 4) if k else None,
        })
    return rows


def _is_complete(f: FlowPath) -> bool:
    return f.reached and bool(f.path) and None not in f.path and not f.ambiguous_ttls


def _fits(partial: FlowPath, path: tuple[str | None, ...]) -> bool:
    """Could ``partial`` have taken the complete ``path``? (No contradicting answer, no longer than it.)"""
    n = len(partial.path)
    if n > len(path) or (partial.reached and n != len(path)):
        return False
    return all(a is None or a == b for a, b in zip(partial.path, path))


def _observed_paths(flow_paths: Sequence[FlowPath]) -> list[dict[str, Any]]:
    """Flows grouped by identical observation, complete paths first (see the module docstring)."""
    groups: dict[tuple[Any, ...], list[FlowPath]] = {}
    for f in flow_paths:
        groups.setdefault((_is_complete(f), f.path, f.reached), []).append(f)
    ordered = sorted(groups.items(), key=lambda g: (not g[0][0], -len(g[1]), g[1][0].flow_id))
    out: list[dict[str, Any]] = []
    complete = [key[1] for key, _ in ordered if key[0]]
    for (is_complete, path, reached), members in ordered:
        out.append({"path": list(path), "flow_ids": [f.flow_id for f in members], "reached": reached,
                    "complete": is_complete,
                    "compatible_with": [] if is_complete else
                    [i for i, full in enumerate(complete) if _fits(members[0], full)]})
    return out


def _topology(report: FlowReport, rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Nodes (one per TTL and address, plus source and destination) and the links flows really showed."""
    ends = {(f.flow_id, len(f.path)) for f in report.flow_paths if f.reached}       # where a flow met the target
    nodes: dict[str, dict[str, Any]] = {
        "src": {"id": "src", "kind": "source", "ttl": 0, "ip": None, "flow_ids": [f.flow_id for f in report.flow_paths]}}

    def node_id(flow_id: int, ttl: int, ip: str) -> str:
        return "dst" if (flow_id, ttl) in ends else f"{ttl}|{ip}"

    for row in rows:
        for i in row["interfaces"]:
            for flow_id in i["flow_ids"]:
                nid = node_id(flow_id, row["ttl"], i["ip"])
                if nid != "dst":
                    nodes.setdefault(nid, {"id": nid, "kind": "router", "ttl": row["ttl"], "ip": i["ip"],
                                           "flow_ids": []})["flow_ids"].append(flow_id)
    reached = [f for f in report.flow_paths if f.reached]
    nodes["dst"] = {"id": "dst", "kind": "destination", "ip": report.target_ip,
                    "ttl": max((len(f.path) for f in reached), default=None),
                    "flow_ids": [f.flow_id for f in reached]}

    links: dict[tuple[str, str], dict[str, Any]] = {}
    for f in report.flow_paths:
        prev, prev_ttl = "src", 0
        for ttl, ip in enumerate(f.path, start=1):
            if ip is None:
                continue
            here = node_id(f.flow_id, ttl, ip)
            link = links.setdefault((prev, here), {"source": prev, "target": here, "flow_ids": [],
                                                   "skipped": ttl - prev_ttl - 1, "uncertain": True})
            link["flow_ids"].append(f.flow_id)
            link["skipped"] = min(link["skipped"], ttl - prev_ttl - 1)
            # one flow without ambiguity at either end is enough to show the link
            if ttl not in f.ambiguous_ttls and prev_ttl not in f.ambiguous_ttls:
                link["uncertain"] = False
            prev, prev_ttl = here, ttl
    return {"nodes": list(nodes.values()), "links": list(links.values())}


def _doubts(report: FlowReport, rows: Sequence[dict[str, Any]], exhausted: bool, error: str | None,
            elsewhere: Sequence[str]) -> list[str]:
    """Plain sentences about what limits this result."""
    out = []
    total = len(report.flow_paths)
    if error:
        out.append(error)
    if elsewhere:
        out.append(f"The final reply came from {', '.join(elsewhere)}, not from the destination. A firewall or NAT device "
                   "may be answering for it.")
    silent = [str(r["ttl"]) for r in rows if r["silent_flow_ids"]]
    if silent:
        out.append(f"Some flows got no answer at TTL {', '.join(silent)}. A silent router may still be forwarding packets.")
    missed = total - sum(f.reached for f in report.flow_paths)
    if missed:
        out.append(f"{missed} of {total} flows got no answer from the destination, so the end of their path is unknown.")
    if any(f.ambiguous_ttls for f in report.flow_paths):
        out.append("At least one flow saw two routers at the same TTL. That points to per-packet balancing or a route "
                   "change during the test, which flow ids cannot explain.")
    if exhausted:
        out.append("The number of flows was too small at some TTLs to make a further hidden router unlikely. "
                   "More flows may reveal more.")
    return out


def describe(report: FlowReport, *, flows_requested: int, error: str | None = None) -> dict[str, Any]:
    """The JSON result of an experiment: what was observed, and how certain it is (pure).

    ``verdict`` is ``multiple`` (different flows were answered by different routers at one TTL),
    ``single`` (all flows showed the same complete path) or ``no_divergence`` (nothing differed, but
    parts were not observed). ``doubts`` lists the reasons for caution with any of them.
    """
    # A firewall in front of the target can send the final reply itself; that is not an answer from the target.
    elsewhere = sorted({f.path[-1] for f in report.flow_paths if f.reached and f.path and f.path[-1] != report.target_ip})
    report = replace(report, flow_paths=[replace(f, reached=f.reached and f.path[-1:] == (report.target_ip,))
                                         for f in report.flow_paths])
    rows = _ttl_rows(report)
    paths = _observed_paths(report.flow_paths)
    first = report.traces[0]
    exhausted = any(r["flows_needed"] is not None and r["flows_answered"] < r["flows_needed"] for r in rows)
    if report.load_balanced:
        verdict = "multiple"
    elif len(paths) == 1 and paths[0]["complete"]:
        verdict = "single"
    else:
        verdict = "no_divergence"
    return {
        "target": report.target, "target_ip": report.target_ip, "mode": first.mode.value,
        "verdict": verdict, "doubts": _doubts(report, rows, exhausted, error, elsewhere),
        "finished": error is None, "error": error,
        "flows_tested": len(report.flow_paths),
        "interfaces_observed": len({i["ip"] for r in rows for i in r["interfaces"]}),
        "budget": {"flows": flows_requested, "probes_per_hop": first.probes_per_hop, "max_ttl": first.max_ttl,
                   "max_probes": flows_requested * first.probes_per_hop * first.max_ttl,
                   "probes_recorded": sum(len(t.probes) for t in report.traces),
                   "alpha": settings.mda_alpha, "exhausted": exhausted},
        "flows": [{"flow_id": f.flow_id, "path": list(f.path), "reached": f.reached, "complete": _is_complete(f),
                   "stop_reason": t.stop_reason, "ambiguous_ttls": list(f.ambiguous_ttls)}
                  for f, t in zip(report.flow_paths, report.traces)],     # both are in flow id order
        "ttls": rows,
        "segments": [{"first_ttl": s.first_ttl, "last_ttl": s.last_ttl, "fork_ip": s.fork_ip, "join_ip": s.join_ip}
                     for s in report.segments],
        "paths": paths,
        "topology": _topology(report, rows),
        "duration_s": round(sum(t.duration_s for t in report.traces), 1),
    }
