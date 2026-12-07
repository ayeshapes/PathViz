"""Traceroute orchestration on top of :mod:`engine.probe`, plus a small CLI.

    python -m engine.tracer example.com                 # ICMP, 3 probes/hop, sequential
    python -m engine.tracer example.com -M tcp -p 443   # TCP SYN to port 443
    python -m engine.tracer example.com -M udp -P 8     # UDP, 8 hops probed in parallel
    python -m engine.tracer example.com --json          # machine-readable
    python -m engine.tracer example.com --fallback      # use OS tracert/traceroute if no rights

Design decisions
----------------
* **Probe key = f(ttl, probe_idx)**: ``key = (ttl - first_ttl) * probes_per_hop + probe_idx + 1``.
  It is unique by construction, needs no shared counter (so threads cannot race), and
  the arithmetic is easy to explain. It is checked to fit the mode's header field.
* **Sequential by default** (like real traceroute): it can stop at the first hop where
  the destination answers, and never sends a probe beyond it. With ``parallelism > 1``
  a thread pool probes several TTLs at once, which is much faster when many hops are
  silent (every silent probe costs a full timeout). The price is a few wasted probes
  past the destination; their results are discarded, so both modes return the same.
* **``on_hop`` streams in both modes, always in TTL order, always from the calling thread.**
  Sequentially a hop is reported as soon as it is done. With a thread pool the futures are
  consumed in TTL order, so hop *n* is reported once hops 1..n are all done: a slow or silent
  early hop delays the later ones that already finished (the price of an ordered stream), but
  nothing is ever reported twice or out of order. The first hop that ends the trace is the last
  one reported; hops past it are never passed to ``on_hop`` (they are discarded anyway).
  The callback runs in the thread that called :func:`trace`, never in a pool worker, so it needs
  no locking of its own. If it raises, the trace stops and the exception propagates.
* **Within one hop the probes are sent one after another**, each waiting for its own
  reply. Sending them back-to-back would make probes queue behind each other and
  inflate RTTs and loss on slow links.
* **Stop rule**: after finishing the hop where the destination (or a dead end such as
  "administratively prohibited") first answered, nothing further is probed or kept.
  All N probes of that hop are completed so its statistics are complete.
* **One flow per trace** (Paris-style, see :mod:`engine.probe`): ``flow_id`` picks the
  constant header values; :mod:`engine.flows` runs several ids and compares the paths.
* **IPv4 only** (the Team Cymru / ip-api steps later in the project are IPv4 too).
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from engine.errors import PrivilegeError
from engine.probe import (Flow, Mode, ProbeResult, ReplyKind, RawTransport, Transport,
                          check_privileges, max_key)
from engine.stats import summarize

__all__ = ["DEFAULT_MAX_TTL", "DEFAULT_PROBES", "DEFAULT_TIMEOUT", "HopCallback", "TraceResult",
           "format_hop", "hop_dict", "main", "trace"]

DEFAULT_MAX_TTL = 30
DEFAULT_PROBES = 3
DEFAULT_TIMEOUT = 2.0      # seconds to wait for each individual probe

HopCallback = Callable[[int, list[ProbeResult]], None]


@dataclass
class TraceResult:
    """Everything one trace produced.

    ``probes`` holds one :class:`ProbeResult` per probe actually kept (hops beyond the
    destination are dropped). ``stop_reason`` is ``"destination"`` (target answered),
    ``"unreachable"`` (a router said there is no way on) or ``"max_ttl"`` (gave up).
    ``flow_id`` is the flow the trace used (see :class:`engine.probe.Flow`): traces with
    different ids may legitimately take different paths behind a load balancer, traces
    with the same id should not.
    """

    target: str
    target_ip: str
    mode: Mode
    max_ttl: int
    probes_per_hop: int
    timeout: float
    probes: list[ProbeResult] = field(default_factory=list)
    reached: bool = False
    stop_reason: str = "max_ttl"
    duration_s: float = 0.0
    flow_id: int = 0

    def ttls(self) -> list[int]:
        """The TTLs present in the result, ascending."""
        return sorted({p.ttl for p in self.probes})

    def probes_at(self, ttl: int) -> list[ProbeResult]:
        """The probes of one hop in send order."""
        return sorted((p for p in self.probes if p.ttl == ttl), key=lambda p: p.probe_idx)

    def to_hops(self) -> list[dict[str, Any]]:
        """Convert to the hop dicts the rest of PathViz stores and displays.

        ``ip`` is the responder seen most often at that TTL (several can appear when a
        router load-balances); ``rtt`` is the mean, which keeps ``compare.py`` and the
        history chart working unchanged. The remaining keys are the new statistics.
        """
        return [hop_dict(ttl, self.probes_at(ttl)) for ttl in self.ttls()]


def hop_dict(ttl: int, probes: Sequence[ProbeResult]) -> dict[str, Any]:
    """The stored/displayed form of one hop (see :meth:`TraceResult.to_hops`).

    Pure, so a live ``on_hop`` consumer can serialise a hop the moment it completes and get
    exactly the dict the finished trace will later contain for that TTL.
    """
    ordered = sorted(probes, key=lambda p: p.probe_idx)
    rtts = [p.rtt_ms for p in ordered]
    s = summarize(rtts)
    ips = Counter(p.ip for p in ordered if p.ip)
    return {
        "ttl": ttl,
        "ip": ips.most_common(1)[0][0] if ips else None,
        "rtt": _r(s.mean),
        "rtts": rtts,
        "sent": s.sent, "received": s.received,
        "loss_pct": _r(s.loss_pct),
        "mean": _r(s.mean), "median": _r(s.median),
        "stddev": _r(s.stddev), "jitter": _r(s.jitter),
    }


def _r(x: float | None) -> float | None:
    """Round to microsecond resolution, passing ``None`` through."""
    return None if x is None else round(x, 3)


# --------------------------------------------------------------------------- engine
def resolve(target: str, resolver: Callable[[str], str] = socket.gethostbyname) -> str:
    """Resolve ``target`` to an IPv4 address string, or raise ``ValueError``."""
    try:
        return resolver(target)
    except (socket.gaierror, UnicodeError, OSError) as e:
        raise ValueError(f"Cannot resolve {target!r} to an IPv4 address: {e}") from e


def trace(target: str, *, max_ttl: int = DEFAULT_MAX_TTL, first_ttl: int = 1,
          probes_per_hop: int = DEFAULT_PROBES, timeout: float = DEFAULT_TIMEOUT,
          mode: Mode | str = Mode.ICMP, port: int | None = None, flow_id: int = 0,
          parallelism: int = 1, transport: Transport | None = None,
          resolver: Callable[[str], str] = socket.gethostbyname,
          on_hop: HopCallback | None = None) -> TraceResult:
    """Trace the path to ``target`` and return a :class:`TraceResult`.

    Raises :class:`PrivilegeError` if raw packets are not allowed (check happens before
    any DNS or network activity), and ``ValueError`` for bad arguments or an
    unresolvable target. ``transport`` and ``resolver`` are injection points for tests.
    ``on_hop(ttl, probes)`` is called as each hop completes, in TTL order, in both the
    sequential and the parallel mode, from the thread that called ``trace`` (the CLI uses it
    for live output, the web app for its event stream). The hop that ends the trace is the last
    one reported; hops beyond it are never reported. See the module docstring for the ordering.
    """
    mode = Mode(mode)
    _validate(max_ttl, first_ttl, probes_per_hop, timeout, parallelism, mode)
    if transport is None:
        check_privileges()                                # fail fast, before DNS
    target_ip = resolve(target, resolver)
    flow = Flow.create(mode, target_ip, flow_id=flow_id, port=port)
    result = TraceResult(target, target_ip, mode, max_ttl, probes_per_hop, timeout,
                         flow_id=flow_id)
    started = time.perf_counter()
    if transport is not None:
        _run(result, transport, flow, first_ttl, parallelism, on_hop)
    else:
        with RawTransport(flow) as raw:
            _run(result, raw, flow, first_ttl, parallelism, on_hop)
    result.duration_s = round(time.perf_counter() - started, 3)
    return result


def _validate(max_ttl: int, first_ttl: int, probes_per_hop: int, timeout: float,
              parallelism: int, mode: Mode) -> None:
    if not 1 <= first_ttl <= max_ttl <= 255:
        raise ValueError(f"need 1 <= first_ttl ({first_ttl}) <= max_ttl ({max_ttl}) <= 255")
    if probes_per_hop < 1:
        raise ValueError("probes_per_hop must be >= 1")
    if timeout <= 0:
        raise ValueError("timeout must be > 0")
    if parallelism < 1:
        raise ValueError("parallelism must be >= 1")
    total = (max_ttl - first_ttl + 1) * probes_per_hop
    if total > max_key(mode):
        raise ValueError(f"{total} probes do not fit the {mode.value} probe field (max {max_key(mode)})")


def _ends_trace(probes: Sequence[ProbeResult]) -> bool:
    """True if any probe of the hop got a reply that makes probing further TTLs pointless."""
    return any(p.kind is not None and p.kind.terminal for p in probes)


def _run(result: TraceResult, transport: Transport, flow: Flow, first_ttl: int,
         parallelism: int, on_hop: HopCallback | None) -> None:
    """Probe the hops (sequentially or with a thread pool), fill ``result`` and stream to ``on_hop``."""
    n, timeout = result.probes_per_hop, result.timeout
    stop_ttl: int | None = None              # lowest TTL whose hop ended the trace
    lock = threading.Lock()

    def probe_hop(ttl: int) -> list[ProbeResult] | None:
        nonlocal stop_ttl
        with lock:
            if stop_ttl is not None and ttl > stop_ttl:
                return None                   # a lower hop already ended the trace: skip
        out: list[ProbeResult] = []
        for idx in range(n):
            key = (ttl - first_ttl) * n + idx + 1
            reply = transport.probe(ttl, key, timeout)
            out.append(ProbeResult(ttl, idx, reply.ip if reply else None,
                                   reply.rtt_ms if reply else None, reply.kind if reply else None))
        if _ends_trace(out):
            with lock:
                stop_ttl = ttl if stop_ttl is None else min(stop_ttl, ttl)
        return out

    ttls = range(first_ttl, result.max_ttl + 1)
    if parallelism == 1:
        for ttl in ttls:
            hop = probe_hop(ttl)
            assert hop is not None
            result.probes.extend(hop)
            if on_hop:
                on_hop(ttl, hop)
            if stop_ttl is not None:
                break
    else:
        with ThreadPoolExecutor(max_workers=parallelism, thread_name_prefix="probe") as pool:
            futures = [pool.submit(probe_hop, ttl) for ttl in ttls]
            for ttl, f in zip(ttls, futures):
                hop = f.result()                  # blocks until hops first..ttl are all consumed: TTL order
                if hop is None:
                    continue                      # skipped: a lower hop ended the trace (we stopped before it)
                result.probes.extend(hop)
                if on_hop:
                    on_hop(ttl, hop)
                if _ends_trace(hop):              # the lowest ending hop is the last one kept and reported
                    break

    last = [p for p in result.probes if stop_ttl is not None and p.ttl == stop_ttl]
    if stop_ttl is None:
        result.stop_reason = "max_ttl"
    elif any(p.kind is not None and p.kind.reached_destination for p in last):
        result.reached, result.stop_reason = True, "destination"
    else:
        result.stop_reason = "unreachable"


# --------------------------------------------------------------------------- CLI
def format_hop(ttl: int, probes: Sequence[ProbeResult]) -> str:
    """One traceroute-style line: ``' 3  10.0.0.1  1.2 ms  1.1 ms  *'``."""
    parts: list[str] = []
    last_ip: str | None = None
    for p in sorted(probes, key=lambda p: p.probe_idx):
        if p.ip is None or p.rtt_ms is None:
            parts.append("*")
            continue
        if p.ip != last_ip:
            parts.append(p.ip)
            last_ip = p.ip
        parts.append(f"{p.rtt_ms:.3f} ms")
    return f"{ttl:2d}  " + "  ".join(parts)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m engine.tracer",
                                 description="Traceroute built on Scapy (needs root/admin).")
    ap.add_argument("target", help="hostname or IPv4 address")
    ap.add_argument("-m", "--max-ttl", type=int, default=DEFAULT_MAX_TTL)
    ap.add_argument("-q", "--probes", type=int, default=DEFAULT_PROBES, help="probes per hop")
    ap.add_argument("-w", "--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds per probe")
    ap.add_argument("-M", "--mode", choices=[m.value for m in Mode], default="icmp")
    ap.add_argument("-p", "--port", type=int, default=None,
                    help="UDP base port (default 33434) or TCP port (default 80)")
    ap.add_argument("-P", "--parallel", type=int, default=1, help="TTLs probed concurrently")
    ap.add_argument("-f", "--flow-id", type=int, default=0, help="flow id: a different id changes the flow tuple (source port / ICMP checksum)")
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    ap.add_argument("--fallback", action="store_true",
                    help="if raw packets are not allowed, use the OS tracert/traceroute instead")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Exit codes: 0 ok, 2 bad input, 3 no privileges, 130 interrupted."""
    args = _parser().parse_args(argv)
    live = args.parallel == 1 and not args.json
    try:
        if live:
            print(f"traceroute to {args.target}, {args.max_ttl} hops max, {args.mode.upper()}, "
                  f"{args.probes} probes per hop", flush=True)
        result = trace(args.target, max_ttl=args.max_ttl, probes_per_hop=args.probes,
                       timeout=args.timeout, mode=args.mode, port=args.port,
                       flow_id=args.flow_id, parallelism=args.parallel,
                       on_hop=(lambda ttl, probes: print(format_hop(ttl, probes), flush=True)) if live else None)
    except PrivilegeError as e:
        if args.fallback:
            return _run_fallback(args)
        print(f"error: {e}\n(use --fallback to run the OS traceroute instead)", file=sys.stderr)
        return 3
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    if args.json:
        print(json.dumps({"target": result.target, "target_ip": result.target_ip,
                          "mode": result.mode.value, "flow_id": result.flow_id,
                          "reached": result.reached,
                          "stop_reason": result.stop_reason, "duration_s": result.duration_s,
                          "hops": result.to_hops()}, indent=2))
    elif not live:
        print(f"traceroute to {result.target} ({result.target_ip}), {args.mode.upper()}")
        for ttl in result.ttls():
            print(format_hop(ttl, result.probes_at(ttl)))
    if not args.json:
        print(f"-- {'reached' if result.reached else 'did not reach'} {result.target_ip} "
              f"({result.stop_reason}) in {result.duration_s:.1f} s")
    return 0


def _run_fallback(args: argparse.Namespace) -> int:
    """CLI helper: run the OS tool through ``engine.fallback`` and print its hops."""
    from engine import fallback
    print("note: raw packets not allowed, using the OS traceroute", file=sys.stderr)
    try:
        hops = fallback.run_trace(args.target, max_hops=args.max_ttl)
    except OSError as e:                      # tracert/traceroute not installed or not runnable
        print(f"error: the OS traceroute could not be run either: {e}", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps({"target": args.target, "engine": "fallback", "hops": hops}, indent=2))
    else:
        for h in hops:
            rtt = "*" if h["rtt"] is None else f"{h['rtt']:.1f} ms"
            print(f"{h['ttl']:2d}  {h['ip'] or '*'}  {rtt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
