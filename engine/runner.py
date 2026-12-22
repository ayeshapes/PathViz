"""Choose the tracing engine: Scapy when allowed, the OS tool otherwise.

This is the single entry point the web app uses. ``run_trace`` has the same signature
and return shape as :func:`engine.fallback.run_trace`, so callers do not change.

Design decisions
----------------
* ``PATHVIZ_ENGINE=auto`` (default) tries Scapy and **falls back on PrivilegeError**
  (no root/admin, no Npcap) or when Scapy is not installed. The reason is logged once
  per trace as a warning, so the fallback is never silent.
* **A trace in which no hop replied is an error, never a result.** It means replies are not
  reaching this machine (or it has no network), and storing it would show a route of pure
  timeouts. In ``auto`` mode the OS tool is tried once first, since it probes differently
  (UDP rather than ICMP on Linux); if it hears nothing either, :class:`TraceError` is raised.
* ``scapy`` forces the new engine and lets :class:`PrivilegeError` propagate (the app
  turns it into an HTTP 503); ``fallback`` forces the old tracer. Forcing is for demos
  and for debugging which engine produced a result.
* **The flow id travels with the hops, not in the return type.** ``run_trace`` still returns
  a ``list`` (so ``app`` and its tests are unchanged), but it is a :class:`TracedHops`: a
  list subclass with ``.flow_id`` (``None`` when the OS tool ran, since ``tracert`` cannot
  control its flow) and ``.engine``. The default flow id is the constant
  ``PATHVIZ_FLOW_ID``, so repeated/monitored traces follow one flow and a route change
  between them is real, not a re-hash.
* Scapy is imported lazily so a missing install degrades to the fallback instead of
  breaking ``import app``.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from config import settings
from engine import fallback
from engine.errors import PrivilegeError, TraceError

log = logging.getLogger(__name__)

Hop = dict[str, Any]
# Same shape as engine.tracer.HopCallback, repeated here so this module does not import Scapy.
HopCallback = Callable[[int, list[Any]], None]


class TracedHops(list):  # type: ignore[type-arg]
    """A plain ``list`` of hop dicts that also says how it was produced."""

    flow_id: int | None = None     # None = the engine could not control the flow
    engine: str = "fallback"       # "scapy" or "fallback"
    target_ip: str | None = None   # the address the name resolved to for this trace; None = unknown


def run_trace(target: str, max_hops: int = settings.default_max_hops,
              flow_id: int | None = None, on_hop: HopCallback | None = None) -> TracedHops:
    """Trace ``target`` and return hop dicts (``ttl``, ``ip``, ``rtt`` and, for Scapy, statistics).

    ``flow_id`` defaults to ``settings.flow_id``. The result's ``.flow_id`` is the flow
    actually used, or ``None`` if the OS tool ran.

    ``on_hop(ttl, probes)`` is called by the Scapy engine as each hop completes (TTL order,
    ending with the hop that ends the trace; see :func:`engine.tracer.trace`). The OS fallback
    ignores it.
    """
    if settings.engine != "fallback":
        try:
            from engine import tracer
            result = tracer.trace(
                target, max_ttl=max_hops, mode=settings.trace_mode,
                probes_per_hop=settings.probes_per_hop, timeout=settings.probe_timeout,
                port=settings.trace_port or None, parallelism=settings.trace_parallelism,
                flow_id=settings.flow_id if flow_id is None else flow_id,
                on_hop=on_hop,
            )
            hops = TracedHops(result.to_hops())
            hops.flow_id, hops.engine = result.flow_id, "scapy"
            hops.target_ip = result.target_ip
            if _answered(hops):
                return hops
            if settings.engine == "scapy":
                raise _no_replies(target, len(hops))
            log.warning("Scapy heard no reply from %s, trying the OS traceroute", target)
        except PrivilegeError as e:
            if settings.engine == "scapy":
                raise
            log.warning("Scapy engine unavailable, using the OS traceroute: %s", e)
        except ImportError as e:                       # Scapy not installed
            if settings.engine == "scapy":
                raise
            log.warning("Scapy is not installed, using the OS traceroute: %s", e)
        except OSError as e:                           # e.g. the host refuses the raw send
            if settings.engine == "scapy":
                raise TraceError(f"The Scapy engine could not send probes: {e}") from e
            log.warning("Scapy engine failed, using the OS traceroute: %s", e)
    found = fallback.run_trace(target, max_hops=max_hops)
    hops = TracedHops(found)
    hops.target_ip = getattr(found, "target_ip", None)
    if not _answered(hops):
        raise _no_replies(target, len(hops))
    return hops


def _answered(hops: list[Hop]) -> bool:
    return any(h.get("ip") for h in hops)


def _no_replies(target: str, n: int) -> TraceError:
    return TraceError(
        f"No replies from any of {n} hops, so no path to {target} could be measured. "
        "If this happens for every target, the server's network is blocking traceroute replies "
        f"(common on cloud hosting). It does not show that {target} is down.")
