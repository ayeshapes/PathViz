"""Multi-flow tracing: run one target under several flow ids and see where paths diverge.

Why a classic traceroute reports route changes that never happened
==================================================================
Equal-cost multi-path routing (ECMP) lets a router choose between several next hops of
equal cost. Almost all routers do it **per flow**: they hash the packet's flow identifier
(addresses, protocol and the first four bytes of the transport header: UDP/TCP ports, or
ICMP type/code/checksum) and use the result to pick a link, so that all packets of one
connection stay in order on one path.

A classic traceroute never kept that identifier still. Unix traceroute increments the
destination port with every probe; Windows ``tracert`` sends ICMP echoes whose changing
sequence number changes the ICMP checksum. To a per-flow balancer *every probe is a
different connection*. Two things follow:

1. **Within one run the path is stitched together from different paths.** The probe for
   TTL 5 may hash to branch A and the probe for TTL 6 to branch B, so the printed route
   contains a link (the A router at hop 5 followed by the B router at hop 6) that no
   packet ever travelled, and "diamonds" of routers that are really parallel alternatives.
2. **Between runs the result flips.** The next run uses other ports/checksums, so each hop
   may hash to a different branch. A tool that compares two runs hop by hop (as
   ``compare.diff`` does) reports a route change, but nothing changed in the network; only
   our probes' hash values did. On a monitored target behind ECMP this shows up as
   constant "route flapping".

Paris traceroute fixes both: it keeps the flow identifier constant within a trace (see
:mod:`engine.probe`), so each trace follows exactly one real path, and the same
``flow_id`` always follows the same path, so a change seen between two traces with the
same ``flow_id`` is a real change. :func:`run_flows` then deliberately varies the flow id
to *enumerate* the load-balanced alternatives instead of stumbling over them.

Design decisions
----------------
* **The analysis is pure** (:func:`analyse_flows` takes ``TraceResult`` objects, no I/O)
  so it is tested with hand-made results; :func:`run_flows` only loops over ``trace``.
* **Flows run one after another.** Parallel flows would multiply the probe rate towards
  the same routers, and routers rate-limit ICMP, which creates silent hops that look
  like differences.
* **The first trace pins the target address.** A hostname behind DNS round-robin could
  resolve differently per trace, which would show up as a fake divergence at the last hop.
* **A silent hop (``*``) is not evidence of a different router.** A path with a ``*`` where
  another has an address is *compatible* with it: it is neither a divergence nor a
  separate distinct path. Only two different *answers* at the same TTL diverge.
* **Variation inside one flow is reported separately** (``ambiguous_ttls``). Within a
  flow the path should be unique; if one TTL saw two routers anyway, the cause is per-packet
  balancing or a route change during the trace, not flow hashing, and the flow ids cannot
  explain it.

Adaptive discovery (:func:`run_adaptive`, in the style of MDA)
--------------------------------------------------------------
:func:`run_flows` guesses how many flow ids are enough. :func:`run_adaptive` decides per hop,
with the stopping rule of the Multipath Detection Algorithm (Veitch et al., 2009): having seen
``k`` distinct interfaces at a TTL, keep probing with fresh flow ids until ``n_k`` probes have
been answered, where ``n_k`` is the smallest integer with ``(k + 1) * (k / (k + 1)) ** n <= alpha``
(:func:`probes_needed`: 6, 11, 16, 21 for k = 1, 2, 3, 4 at alpha = 0.05). The left side bounds
the chance that a *hidden* (k+1)-th interface, taking an equal share of the flows, was missed by
all ``n`` probes (union bound over the k+1 interfaces); each hop therefore ends with a
**confidence** of ``1 - bound`` for what it has seen (:func:`confidence`).

* **The assumption: balancers are per-flow, uniform and independent.** A flow id always maps to
  the same interface (that is what lets a flow id *name* a path), different ids map to the
  interfaces with equal probability, independently of each other, and the id is all that
  matters (the hash covers the fields :class:`engine.probe.Flow` varies). The confidence is a
  bound *under that model*, not a measurement, and it covers each stopping decision on its own:
  a hop with several interfaces takes several decisions on the way (stop at k = 1? at 2? ...), so
  the chance of missing something over the whole hop can be a little above ``alpha`` (simulated
  with 4 equal interfaces and alpha = 0.05: about 6 %). What violates the model:

  - **Per-packet balancers** (round-robin or random per packet) ignore the flow id. Discovery
    still finds the interfaces (the probes are then really random samples), but "flow 7 took
    path X" is meaningless: ``paths``, ``flow_ids`` and ``segments`` of the report describe
    nothing reproducible, and re-running a flow id does not repeat its path.
  - **Unequal shares** (weighted ECMP, 90/10 splits): a rare interface is missed far more
    often than the bound says, so the confidence is too high.
  - **Hashes over fields we do not vary** (per-destination balancing, or a hash on the IP
    addresses only): every flow id lands on the same interface and the balancer is invisible
    whatever the confidence says.

* **The rule is applied per TTL, not per node.** Full MDA applies it to the successors of each
  interface of the previous hop separately; here ``k`` is the number of interfaces answering at
  the whole TTL, as if one balancer fed them. For nested balancers this is an approximation.
* **Flow ids are drawn without replacement from ``0..MAX_FLOW_ID`` by a seeded generator**
  and every hop uses the same sequence from its start, one probe per flow id (re-probing a flow
  tells nothing new). Sequential ids would let a weak hash correlate neighbours and break the
  independence above. The default seed is constant, so the same target gets the same flow ids on
  every run (a change between two runs is then a real change, as with ``PATHVIZ_FLOW_ID``).
* **Only answered probes count towards ``n_k``**: a lost probe does not say which interface its
  flow maps to, so counting it would overstate the confidence. ``probes_used`` counts everything
  sent. A hop that stays completely silent for ``n_1`` probes is reported as silent
  (no interfaces, no confidence) instead of spending the budget on timeouts.
* **``max_probes`` is a budget per hop.** A hop that hits it before the rule is satisfied is
  reported with ``budget_exhausted=True`` and the (lower) confidence of what was actually sent.
* **One transport per probe.** The transport is bound to a flow (see :class:`engine.probe.RawTransport`),
  so ``transport_factory(flow)`` is called for each probe and closed right after it: no pool of
  sockets that grows with the budget, at the price of a sniffer start-up per probe. A caller who
  wants pooling can inject a caching factory.
* Hops are probed one after another and the first TTL where the target (or a dead end) answers
  is the last one, as in :func:`engine.tracer.trace`. A path whose tail is silent costs ``n_1``
  timeouts per remaining TTL up to ``max_ttl``.
"""
from __future__ import annotations

import random
import socket
import time
from collections import Counter
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Sequence

from config import settings
from engine.probe import (MAX_FLOW_ID, Flow, Mode, ProbeReply, ProbeResult, RawTransport,
                          Transport, check_privileges)
from engine.tracer import DEFAULT_MAX_TTL, DEFAULT_TIMEOUT, TraceResult, resolve, trace

__all__ = [
    "DEFAULT_ALPHA", "DEFAULT_MAX_PROBES", "DistinctPath", "Divergence", "FlowPath", "FlowReport",
    "HopDiscovery", "Segment", "analyse_flows", "confidence", "discover_hop", "failure_probability",
    "find_divergences", "find_segments", "group_paths", "path_of", "probes_needed", "run_adaptive",
    "run_flows",
]

DEFAULT_ALPHA = 0.05         # keep equal to config.Settings.mda_alpha
DEFAULT_MAX_PROBES = 300     # keep equal to config.Settings.mda_max_probes

Path = tuple[str | None, ...]          # responder per TTL starting at TTL 1; None = silent


# --------------------------------------------------------------------------- data types
@dataclass(frozen=True)
class FlowPath:
    """The path one trace (one flow id) observed.

    ``path[i]`` is the responder at TTL ``i + 1`` (the one seen most often when several
    probes answered), ``None`` for a silent TTL; trailing silent TTLs are trimmed.
    ``ambiguous_ttls`` lists TTLs where this *single* trace saw more than one router.
    """

    flow_id: int
    path: Path
    reached: bool
    ambiguous_ttls: tuple[int, ...] = ()


@dataclass(frozen=True)
class DistinctPath:
    """One distinct path and the flows that took it (silent hops filled in from peers)."""

    path: Path
    flow_ids: tuple[int, ...]


@dataclass(frozen=True)
class Divergence:
    """A TTL where flows were answered by different routers.

    ``responders`` is ``((ip, flow_ids), ...)`` ordered by the first flow that saw ``ip``.
    """

    ttl: int
    responders: tuple[tuple[str, tuple[int, ...]], ...]

    @property
    def ips(self) -> tuple[str, ...]:
        """The distinct routers seen at this TTL."""
        return tuple(ip for ip, _ in self.responders)


@dataclass(frozen=True)
class Segment:
    """A run of divergent TTLs: the stretch between a fork and a join.

    A TTL in between that did not answer, or answered on one branch only, does not end the run:
    nothing shows that the branches met there.

    ``fork_ip`` (the TTL before ``first_ttl``) is the router that spreads the flows, and
    ``join_ip`` (the TTL after ``last_ttl``) is where they converge again. Either is
    ``None`` if that TTL is the source itself (fork), was silent, or was not common, or if only
    flows of a single branch answered there: one branch cannot show that the others meet it.
    """

    first_ttl: int
    last_ttl: int
    fork_ip: str | None
    join_ip: str | None


@dataclass(frozen=True)
class HopDiscovery:
    """What :func:`run_adaptive` learned at one TTL.

    ``interfaces`` are the distinct responders in the order first seen (empty: the hop stayed
    silent). ``probes_used`` counts every probe sent, ``replies`` those that were answered; only
    those count towards the stopping rule. ``confidence`` is ``1 - failure_probability`` for the
    interfaces seen and the replies received (see :func:`confidence`), ``None`` when nothing
    answered. ``budget_exhausted`` is true when the per-hop budget ran out before the stopping
    rule was satisfied: ``confidence`` is then below ``1 - alpha``.
    """

    ttl: int
    interfaces: tuple[str, ...]
    probes_used: int
    replies: int
    confidence: float | None
    budget_exhausted: bool

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly form (confidence rounded to 6 places)."""
        return {"ttl": self.ttl, "interfaces": list(self.interfaces), "probes_used": self.probes_used,
                "replies": self.replies,
                "confidence": None if self.confidence is None else round(self.confidence, 6),
                "budget_exhausted": self.budget_exhausted}


@dataclass
class FlowReport:
    """Outcome of :func:`run_flows` / :func:`analyse_flows` / :func:`run_adaptive`.

    ``hops`` is filled only by :func:`run_adaptive` (one :class:`HopDiscovery` per TTL probed);
    it is empty for a fixed-``k`` report, which makes no statistical claim.
    """

    target: str
    target_ip: str
    traces: list[TraceResult]
    flow_paths: list[FlowPath]
    paths: list[DistinctPath]
    divergences: list[Divergence]
    segments: list[Segment] = field(default_factory=list)
    hops: list[HopDiscovery] = field(default_factory=list)

    @property
    def load_balanced(self) -> bool:
        """True if at least one TTL was answered by different routers for different flows."""
        return bool(self.divergences)

    @property
    def first_divergence_ttl(self) -> int | None:
        """Lowest divergent TTL, or ``None`` when every flow took the same path."""
        return self.divergences[0].ttl if self.divergences else None

    @property
    def budget_exhausted(self) -> bool:
        """True if any hop ran out of probes before its stopping rule was satisfied."""
        return any(h.budget_exhausted for h in self.hops)

    @property
    def confidence(self) -> float | None:
        """The lowest hop confidence (the weakest link), or ``None`` without any."""
        return min((h.confidence for h in self.hops if h.confidence is not None), default=None)

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly form for the web API."""
        return {
            "target": self.target, "target_ip": self.target_ip,
            "load_balanced": self.load_balanced,
            "first_divergence_ttl": self.first_divergence_ttl,
            "hops": [h.to_dict() for h in self.hops],
            "budget_exhausted": self.budget_exhausted,
            "confidence": None if self.confidence is None else round(self.confidence, 6),
            "flows": [{"flow_id": f.flow_id, "path": list(f.path), "reached": f.reached,
                       "ambiguous_ttls": list(f.ambiguous_ttls)} for f in self.flow_paths],
            "paths": [{"path": list(p.path), "flow_ids": list(p.flow_ids)} for p in self.paths],
            "divergences": [{"ttl": d.ttl, "responders": {ip: list(ids) for ip, ids in d.responders}}
                            for d in self.divergences],
            "segments": [{"first_ttl": s.first_ttl, "last_ttl": s.last_ttl,
                          "fork_ip": s.fork_ip, "join_ip": s.join_ip} for s in self.segments],
        }


# --------------------------------------------------------------------------- analysis
def path_of(result: TraceResult) -> FlowPath:
    """Reduce a trace to the :class:`FlowPath` it observed."""
    by_ttl: dict[int, Counter[str]] = {}
    for p in sorted(result.probes, key=lambda p: (p.ttl, p.probe_idx)):
        if p.ip:
            by_ttl.setdefault(p.ttl, Counter())[p.ip] += 1
    last = max(by_ttl, default=0)
    path: list[str | None] = [None] * last
    ambiguous: list[int] = []
    for ttl, seen in by_ttl.items():
        path[ttl - 1] = seen.most_common(1)[0][0]       # ties: the router seen first
        if len(seen) > 1:
            ambiguous.append(ttl)
    return FlowPath(result.flow_id, tuple(path), result.reached, tuple(sorted(ambiguous)))


def _at(path: Path, i: int) -> str | None:
    """Responder at index ``i``; before the first or beyond the last TTL counts as silent.

    The lower bound matters: ``path[-1]`` would silently return the *last* hop, which is
    what a fork at TTL 1 (looking up "TTL 0", the source) would have got.
    """
    return path[i] if 0 <= i < len(path) else None


def _compatible(a: Path, b: Path) -> bool:
    """True if no TTL has two *different answers* (a silent hop matches anything)."""
    return all(x is None or y is None or x == y
               for x, y in ((_at(a, i), _at(b, i)) for i in range(max(len(a), len(b)))))


def _merge(a: Path, b: Path) -> Path:
    """Union of two compatible paths: silent hops are filled from the other path."""
    n = max(len(a), len(b))
    return tuple(_at(a, i) or _at(b, i) for i in range(n))


def group_paths(flow_paths: Sequence[FlowPath]) -> list[DistinctPath]:
    """Group flows into distinct paths.

    Two flows share a group when their paths are compatible (identical wherever both
    answered); the group's path then fills silent hops from every member. Greedy, in
    flow-id order: a path with silent hops that is compatible with two *different* full
    paths joins the first one. That order dependence only matters for such ambiguous
    input, and it never merges two paths that truly differ.
    """
    groups: list[tuple[Path, list[int]]] = []
    for fp in sorted(flow_paths, key=lambda f: f.flow_id):
        for i, (path, ids) in enumerate(groups):
            if _compatible(path, fp.path):
                groups[i] = (_merge(path, fp.path), ids + [fp.flow_id])
                break
        else:
            groups.append((fp.path, [fp.flow_id]))
    return [DistinctPath(p, tuple(ids)) for p, ids in groups]


def find_divergences(flow_paths: Sequence[FlowPath]) -> list[Divergence]:
    """TTLs at which at least two flows were answered by two different routers."""
    ordered = sorted(flow_paths, key=lambda f: f.flow_id)
    width = max((len(f.path) for f in ordered), default=0)
    out: list[Divergence] = []
    for i in range(width):
        seen: dict[str, list[int]] = {}
        for f in ordered:
            ip = _at(f.path, i)
            if ip is not None:
                seen.setdefault(ip, []).append(f.flow_id)
        if len(seen) > 1:
            out.append(Divergence(i + 1, tuple((ip, tuple(ids)) for ip, ids in seen.items())))
    return out


def find_segments(divergences: Sequence[Divergence], flow_paths: Sequence[FlowPath]) -> list[Segment]:
    """Merge divergent TTLs into fork-to-join segments; only a shown join ends one."""
    def common(ttl: int, branch_ttl: int) -> str | None:
        """The router at ``ttl`` shared by the branches seen at ``branch_ttl`` (``None`` if not shown).

        Every flow that answered at ``ttl`` must name the same router, and those flows must come
        from at least two of the branches. A flow that already reached the target at an earlier
        TTL counts as being at the target (branches of unequal length still end there).
        """
        ips: set[str] = set()
        branches: set[str] = set()
        for f in flow_paths:
            ip = _at(f.path, ttl - 1)
            if ip is None and f.reached and 0 < len(f.path) < ttl:
                ip = f.path[-1]
            if ip is None:
                continue
            ips.add(ip)
            branch = _at(f.path, branch_ttl - 1)
            if branch is not None:
                branches.add(branch)
        return next(iter(ips)) if len(ips) == 1 and len(branches) > 1 else None

    def segment(run: list[int]) -> Segment:
        first, last = run[0], run[-1]
        return Segment(first, last, common(first - 1, first), common(last + 1, last))

    segments: list[Segment] = []
    run: list[int] = []
    for d in divergences:
        if run and any(common(t, run[-1]) for t in range(run[-1] + 1, d.ttl)):
            segments.append(segment(run))
            run = []
        run.append(d.ttl)
    if run:
        segments.append(segment(run))
    return segments


def analyse_flows(traces: Sequence[TraceResult]) -> FlowReport:
    """Compare traces of one target made with different flow ids (pure, no I/O)."""
    if not traces:
        raise ValueError("need at least one trace")
    flow_paths = [path_of(t) for t in sorted(traces, key=lambda t: t.flow_id)]
    divergences = find_divergences(flow_paths)
    return FlowReport(traces[0].target, traces[0].target_ip, sorted(traces, key=lambda t: t.flow_id),
                      flow_paths, group_paths(flow_paths), divergences,
                      find_segments(divergences, flow_paths))


# --------------------------------------------------------------------------- running
def run_flows(target: str, k: int, *, first_flow_id: int = 0,
              trace_fn: Callable[..., TraceResult] = trace,
              on_trace: Callable[[TraceResult], None] | None = None,
              **trace_kwargs: Any) -> FlowReport:
    """Trace ``target`` ``k`` times with flow ids ``first_flow_id .. first_flow_id + k - 1``.

    Returns the set of distinct paths and where they diverge as a :class:`FlowReport`.
    ``trace_kwargs`` (mode, probes_per_hop, timeout, ...) go to every trace. ``on_trace``
    is called with each finished trace, e.g. to store it with its ``flow_id``; this module
    does not touch the database. ``trace_fn`` is the injection point for tests.

    Raises ``ValueError`` before sending anything if ``k`` or the id range is invalid, and
    lets :class:`engine.errors.PrivilegeError` propagate.
    """
    if k < 1:
        raise ValueError(f"k must be >= 1, got {k}")
    if first_flow_id < 0 or first_flow_id + k - 1 > MAX_FLOW_ID:
        raise ValueError(f"flow ids {first_flow_id}..{first_flow_id + k - 1} exceed 0..{MAX_FLOW_ID}")
    if "transport" in trace_kwargs or "flow_id" in trace_kwargs:
        raise ValueError("transport and flow_id are set per flow by run_flows; use trace_fn to inject")
    traces: list[TraceResult] = []
    pinned_ip: str | None = None
    for flow_id in range(first_flow_id, first_flow_id + k):
        kwargs = dict(trace_kwargs)
        if pinned_ip is not None:                           # same address for every flow
            kwargs["resolver"] = lambda _name, ip=pinned_ip: ip
        result = trace_fn(target, flow_id=flow_id, **kwargs)
        pinned_ip = pinned_ip or result.target_ip
        traces.append(result)
        if on_trace is not None:
            on_trace(result)
    return analyse_flows(traces)


# --------------------------------------------------------------------------- adaptive discovery
def failure_probability(k: int, n: int) -> float:
    """Bound on missing an interface: ``(k + 1) * (k / (k + 1)) ** n``, capped at 1.

    The chance that ``n`` independent, uniformly balanced probes miss at least one of ``k + 1``
    equally likely interfaces (union bound), i.e. that a hidden extra interface exists next to
    the ``k`` seen. ``k >= 1``, ``n >= 0``.
    """
    if k < 1 or n < 0:
        raise ValueError(f"need k >= 1 and n >= 0, got k={k}, n={n}")
    return min(1.0, (k + 1) * (k / (k + 1)) ** n)


def probes_needed(k: int, alpha: float = DEFAULT_ALPHA) -> int:
    """Smallest ``n`` with ``failure_probability(k, n) <= alpha``: 6, 11, 16, 21 for k = 1..4 at 0.05."""
    if not 0 < alpha < 1:
        raise ValueError(f"alpha must be in (0, 1), got {alpha}")
    n = 1
    while failure_probability(k, n) > alpha:
        n += 1
    return n


def confidence(k: int, n: int) -> float:
    """``1 - failure_probability(k, n)``: how sure we are that ``k`` interfaces are all there are."""
    return 1.0 - failure_probability(k, n)


Prober = Callable[[int, int], ProbeReply | None]            # (flow_id, ttl) -> reply, None if lost
Observation = tuple[int, ProbeReply | None]                 # (flow id, what came back)
TransportFactory = Callable[[Flow], AbstractContextManager[Transport]]


def discover_hop(ttl: int, flow_ids: Sequence[int], probe: Prober,
                 alpha: float = DEFAULT_ALPHA) -> tuple[HopDiscovery, list[Observation]]:
    """Probe one TTL with ``flow_ids`` in order (at most ``len(flow_ids)`` probes) until the rule is met.

    ``flow_ids`` is both the order and the budget. Stops when the answered probes reach
    ``probes_needed(k)`` for the ``k`` interfaces seen, when ``probes_needed(1)`` probes were all
    silent (a silent hop), or when the ids run out (``budget_exhausted``). Pure apart from
    ``probe``; returns the result and every observation in send order.
    """
    seen: dict[str, None] = {}                    # ordered set of interfaces
    observed: list[Observation] = []
    replies = 0
    while True:
        k, sent = len(seen), len(observed)
        if k and replies >= probes_needed(k, alpha):
            exhausted = False
            break
        if not k and sent >= probes_needed(1, alpha):
            exhausted = False                     # silent: no evidence either way, stop spending probes
            break
        if sent >= len(flow_ids):
            exhausted = True
            break
        flow_id = flow_ids[sent]
        reply = probe(flow_id, ttl)
        observed.append((flow_id, reply))
        if reply is not None:
            replies += 1
            seen.setdefault(reply.ip)
    k = len(seen)
    hop = HopDiscovery(ttl, tuple(seen), len(observed), replies,
                       confidence(k, replies) if k else None, exhausted)
    return hop, observed


def _trace_of(flow_id: int, probes: list[ProbeResult], *, target: str, target_ip: str, mode: Mode,
              max_ttl: int, timeout: float, stop_reason: str) -> TraceResult:
    """The single-flow view of an adaptive run, so :func:`analyse_flows` can read it."""
    reached = any(p.kind is not None and p.kind.reached_destination for p in probes)
    return TraceResult(target, target_ip, mode, max_ttl, 1, timeout, probes=probes, reached=reached,
                       stop_reason=stop_reason, flow_id=flow_id)


def run_adaptive(target: str, alpha: float | None = None, max_probes: int | None = None, *,
                 max_ttl: int = DEFAULT_MAX_TTL, mode: Mode | str = Mode.ICMP, port: int | None = None,
                 timeout: float = DEFAULT_TIMEOUT, seed: int = 0,
                 transport_factory: TransportFactory | None = None,
                 resolver: Callable[[str], str] = socket.gethostbyname) -> FlowReport:
    """Discover the interfaces of every hop towards ``target`` with an MDA-style stopping rule.

    ``alpha`` (default ``PATHVIZ_MDA_ALPHA``) is the failure bound and ``max_probes`` (default
    ``PATHVIZ_MDA_MAX_PROBES``) the probe budget *per hop*; see the module docstring for the rule,
    for the per-flow assumption it rests on, and for how flow ids are drawn (``seed``).

    Returns a :class:`FlowReport` built from the probes sent (one pseudo-trace per flow id used,
    flow ids that were never probed at a TTL are silent there) with ``hops`` filled in. Raises
    ``ValueError`` before sending anything for bad arguments or an unresolvable target, and
    lets :class:`engine.errors.PrivilegeError` propagate. ``transport_factory(flow)`` must return a
    context manager yielding a :class:`engine.probe.Transport`; the default opens a
    :class:`engine.probe.RawTransport` and is the only case that checks privileges. ``resolver`` and
    ``transport_factory`` are the injection points for tests.
    """
    alpha = settings.mda_alpha if alpha is None else alpha
    max_probes = settings.mda_max_probes if max_probes is None else max_probes
    mode = Mode(mode)
    if not 0 < alpha < 1:
        raise ValueError(f"alpha must be in (0, 1), got {alpha}")
    if not 1 <= max_probes <= MAX_FLOW_ID + 1:
        raise ValueError(f"max_probes must be 1..{MAX_FLOW_ID + 1} (one distinct flow id per probe), got {max_probes}")
    if not 1 <= max_ttl <= 255:
        raise ValueError(f"max_ttl must be 1..255, got {max_ttl}")
    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    if transport_factory is None:
        check_privileges()                                  # fail fast, before DNS
        transport_factory = RawTransport
    target_ip = resolve(target, resolver)
    flow_ids = random.Random(seed).sample(range(MAX_FLOW_ID + 1), max_probes)
    factory = transport_factory

    def probe(flow_id: int, ttl: int) -> ProbeReply | None:
        with factory(Flow.create(mode, target_ip, flow_id=flow_id, port=port)) as transport:
            return transport.probe(ttl, ttl, timeout)       # one probe per (flow, ttl): the ttl is a unique key

    started = time.perf_counter()
    hops: list[HopDiscovery] = []
    probes_by_flow: dict[int, list[ProbeResult]] = {}
    stop_reason = "max_ttl"
    for ttl in range(1, max_ttl + 1):
        hop, observed = discover_hop(ttl, flow_ids, probe, alpha)
        hops.append(hop)
        for flow_id, reply in observed:
            probes_by_flow.setdefault(flow_id, []).append(
                ProbeResult(ttl, 0, reply.ip if reply else None, reply.rtt_ms if reply else None,
                            reply.kind if reply else None))
        ends = [r.kind for _, r in observed if r is not None and r.kind.terminal]
        if ends:                                            # the target (or a dead end) answered: last hop
            stop_reason = "destination" if any(k.reached_destination for k in ends) else "unreachable"
            break
    duration = round(time.perf_counter() - started, 3)
    traces = [_trace_of(f, p, target=target, target_ip=target_ip, mode=mode, max_ttl=max_ttl,
                        timeout=timeout, stop_reason=stop_reason) for f, p in probes_by_flow.items()]
    for t in traces:
        t.duration_s = duration
    return replace(analyse_flows(traces), hops=hops)
