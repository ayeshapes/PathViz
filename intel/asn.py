"""IP -> AS number and name via Team Cymru's DNS service, and AS-level path collapsing.

Two TXT queries per new address (https://www.team-cymru.com/ip-asn-mapping):

1. ``<reversed-ip>.origin.asn.cymru.com`` -> ``"15169 | 8.8.8.0/24 | US | arin | 1992-12-01"``
2. ``AS<n>.asn.cymru.com``                  -> ``"15169 | US | arin | 2000-03-30 | GOOGLE, US"``

Design decisions
----------------
* **Private and CGNAT addresses never leave the machine.** ``10/8``, ``172.16/12``, ``192.168/16``
  and the other non-global ranges are labelled "Private network"; ``100.64.0.0/10`` (RFC 6598,
  the carrier-grade NAT range, which ``ipaddress`` does *not* call private) is labelled
  "Carrier-grade NAT". Both are free to classify, so they are not cached.
* **Two kinds of "no answer".** NXDOMAIN / empty answer is a *definitive* result (the address is
  not announced): it becomes ``category="unknown"`` and is cached. A timeout or a resolver error
  is a *failure*: the result is flagged ``failed=True``, shown as unknown, and **not** cached, so
  the next call retries. Same rule as ``intel.geo``.
* **Nothing here raises for a network problem.** ``lookup_many`` always returns an entry per
  address; the UI degrades to "Unknown AS" instead of an error page.
* **Two caches.** A SQLite ``ip_cache`` table (survives restarts, expires after
  ``settings.asn_cache_days``) and an in-process ``ASN -> name`` dict, because hundreds of
  routers share a few dozen ASes and the name query is the same for all of them.
* **The DNS call is injectable** (``txt=``), so tests supply canned answers and no test can
  reach the network. ``dnspython`` is imported lazily: without it every lookup is a failure,
  not an ``ImportError`` at ``import app``.
* **Lookups run in a small thread pool**; a route has ~15 public hops and DNS is latency-bound.
  All database access stays on the calling thread.
* :func:`collapse_to_as_path` is pure (it works on hops already annotated by :func:`annotate`)
  so it is tested without DNS or a database.
"""
from __future__ import annotations

import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Sequence

from config import settings
from storage import db as store

__all__ = ["AsBlock", "AsnInfo", "DnsFailure", "annotate", "classify", "collapse_to_as_path",
           "lookup", "lookup_many", "query_txt"]

log = logging.getLogger(__name__)

ORIGIN_ZONE = "origin.asn.cymru.com"
NAME_ZONE = "asn.cymru.com"
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
MAX_WORKERS = 8

# categories
PUBLIC, PRIVATE, CGNAT, UNKNOWN, INVALID, SILENT = "public", "private", "cgnat", "unknown", "invalid", "silent"

TxtQuery = Callable[[str, float], list[str]]   # (dns name, timeout seconds) -> TXT strings

_name_cache: dict[int, str] = {}               # ASN -> AS name, process wide


class DnsFailure(Exception):
    """A DNS query failed in a way that says nothing about the address (timeout, SERVFAIL, ...)."""


def query_txt(name: str, timeout: float) -> list[str]:
    """TXT strings for ``name``; ``[]`` for NXDOMAIN / no TXT record; :class:`DnsFailure` otherwise."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError as e:
        raise DnsFailure(f"dnspython is not installed: {e}") from e
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = resolver.lifetime = timeout
        answer = resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as e:       # Timeout, NoNameservers, NoResolverConfiguration...
        raise DnsFailure(f"{name}: {type(e).__name__}") from e
    return [b"".join(rr.strings).decode("ascii", "replace") for rr in answer]


# --------------------------------------------------------------------------- result type
def _label(category: str, asn: int | None, name: str | None) -> str:
    if category == PRIVATE:
        return "Private network"
    if category == CGNAT:
        return "Carrier-grade NAT"
    if category == SILENT:
        return "No reply"
    if category == INVALID:
        return "Invalid address"
    if asn is None:
        return "Unknown AS"
    return f"AS{asn} {name}" if name else f"AS{asn}"


@dataclass(frozen=True)
class AsnInfo:
    """What is known about one address. ``failed`` = the lookup errored (result not trustworthy)."""

    ip: str
    asn: int | None
    as_name: str | None
    category: str
    failed: bool = False

    @property
    def label(self) -> str:
        """Human-readable name, e.g. ``"AS15169 GOOGLE, US"`` or ``"Private network"``."""
        return _label(self.category, self.asn, self.as_name)


def classify(ip: str) -> str:
    """``private``, ``cgnat``, ``public`` or ``invalid`` for an IPv4 string (no network access)."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return INVALID
    if addr in CGNAT_NET:
        return CGNAT
    return PUBLIC if addr.is_global else PRIVATE


# --------------------------------------------------------------------------- parsing
def _parse_origin(txt: str) -> int | None:
    """ASN from an origin record. A multi-origin prefix lists several ASNs; the first is used."""
    first = txt.split("|", 1)[0].split()
    return int(first[0]) if first and first[0].isdigit() else None


def _parse_name(txt: str) -> str | None:
    """AS name from an ``AS<n>`` record (the fifth field, which may itself contain commas)."""
    parts = [p.strip() for p in txt.split("|", 4)]
    return parts[4] or None if len(parts) == 5 else None


def _resolve(ip: str, txt: TxtQuery, timeout: float) -> AsnInfo:
    """Two DNS queries for one public address; never raises."""
    try:
        reversed_ip = ".".join(reversed(str(ipaddress.IPv4Address(ip)).split(".")))
        asn = next((a for a in map(_parse_origin, txt(f"{reversed_ip}.{ORIGIN_ZONE}", timeout))
                    if a is not None), None)
        if asn is None:
            return AsnInfo(ip, None, None, UNKNOWN)          # definitive: not announced
        name = _name_cache.get(asn)
        if name is None:
            try:
                name = next((n for n in map(_parse_name, txt(f"AS{asn}.{NAME_ZONE}", timeout)) if n), None)
            except Exception as e:                           # origin worked, name did not
                log.debug("AS name lookup failed for AS%s: %s", asn, e)
                return AsnInfo(ip, asn, None, PUBLIC, failed=True)
            if name:
                _name_cache[asn] = name
        return AsnInfo(ip, asn, name, PUBLIC)
    except Exception as e:                                   # graceful: any DNS problem -> unknown
        log.debug("ASN lookup failed for %s: %s", ip, e)
        return AsnInfo(ip, None, None, UNKNOWN, failed=True)


# --------------------------------------------------------------------------- lookup
def lookup_many(ips: Iterable[str | None], *, txt: TxtQuery | None = None, timeout: float | None = None,
                use_db: bool = True) -> dict[str, AsnInfo]:
    """:class:`AsnInfo` for every distinct non-empty address in ``ips`` (order of first appearance).

    Order of work: classify locally -> ``ip_cache`` -> DNS. Fresh, non-failed DNS results are
    written back to ``ip_cache``. A database error only costs the cache, never the answer.
    """
    txt = txt or query_txt
    timeout = settings.asn_timeout if timeout is None else timeout
    uniq = list(dict.fromkeys(i for i in ips if i))
    out: dict[str, AsnInfo] = {}
    todo: list[str] = []
    for ip in uniq:
        cat = classify(ip)
        if cat == PUBLIC:
            todo.append(ip)
        else:
            out[ip] = AsnInfo(ip, None, None, cat)

    if todo and use_db:
        try:
            for ip, row in store.ip_cache_get(todo, settings.asn_cache_days * 86400).items():
                out[ip] = AsnInfo(ip, row["asn"], row["as_name"], row["category"])
        except Exception:
            log.exception("ip_cache read failed; continuing without the cache")
        todo = [ip for ip in todo if ip not in out]

    if todo:
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(todo))) as pool:
            fresh = list(pool.map(lambda ip: _resolve(ip, txt, timeout), todo))
        out.update((i.ip, i) for i in fresh)
        if use_db:
            try:
                store.ip_cache_put({"ip": i.ip, "asn": i.asn, "as_name": i.as_name, "category": i.category}
                                   for i in fresh if not i.failed)
            except Exception:
                log.exception("ip_cache write failed")
    return {ip: out[ip] for ip in uniq}


def lookup(ip: str, **kwargs: Any) -> AsnInfo:
    """:class:`AsnInfo` for one address (see :func:`lookup_many`)."""
    return lookup_many([ip], **kwargs)[ip]


def annotate(hops: Sequence[Mapping[str, Any]],
             infos: Mapping[str, AsnInfo] | None = None, **kwargs: Any) -> list[dict[str, Any]]:
    """Copies of ``hops`` with ``asn``, ``as_name`` and ``as_category`` added.

    A hop with no IP (timeout) gets category ``silent``. Pass ``infos`` (from one
    :func:`lookup_many` over many runs) to avoid a lookup per call.
    """
    if infos is None:
        infos = lookup_many((h.get("ip") for h in hops), **kwargs)
    out = []
    for h in hops:
        ip = h.get("ip")
        info = infos.get(ip) if ip else None
        if not ip:
            asn, name, cat = None, None, SILENT
        else:
            asn, name, cat = (info.asn, info.as_name, info.category) if info else (None, None, UNKNOWN)
        out.append({**h, "asn": asn, "as_name": name, "as_category": cat})
    return out


# --------------------------------------------------------------------------- AS-level path
@dataclass(frozen=True)
class AsBlock:
    """Consecutive hops that belong to one network.

    ``latency_delta`` is how much latency this block added to the path (its exit RTT minus the
    previous block's exit RTT; the source counts as 0 ms). ``internal_delta`` is the growth
    inside the block (exit RTT minus entry RTT). Either is ``None`` when RTTs are missing, and
    either can be negative: routers answer ICMP on a slow path, so RTTs are not monotonic.
    """

    kind: str                  # "as", "private", "cgnat", "unknown", "silent" or "invalid"
    asn: int | None
    as_name: str | None
    label: str
    entry_ttl: int             # first hop of the block that answered
    exit_ttl: int              # last hop of the block that answered
    hop_count: int             # hops spanned, including silent ones inside the block
    ips: tuple[str, ...]
    entry_rtt: float | None
    exit_rtt: float | None
    latency_delta: float | None
    internal_delta: float | None

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly form."""
        return {**self.__dict__, "ips": list(self.ips)}


def _key(h: Mapping[str, Any]) -> tuple[Any, ...]:
    if not h.get("ip"):
        return (SILENT,)
    if h.get("asn") is not None:
        return ("as", h["asn"])
    return (h.get("as_category") or UNKNOWN,)


def _rtt_or_none(a: float | None, b: float | None) -> float | None:
    return None if a is None or b is None else round(a - b, 3)


def collapse_to_as_path(hops: Sequence[Mapping[str, Any]]) -> list[AsBlock]:
    """Merge consecutive hops of the same AS (or the same non-AS class) into :class:`AsBlock` s.

    ``hops`` are dicts as returned by :func:`annotate` (``ttl``, ``ip``, ``rtt``, ``asn``,
    ``as_name``, ``as_category``). Rules:

    * Private hops merge with private hops, CGNAT with CGNAT, unannounced addresses with each other.
    * **Silent hops do not split a block**: ``A, *, A`` is one block of 3 hops, because a router
      that ignores probes says nothing about where the AS boundary is. Silent hops between two
      *different* networks, or at the start, form their own ``silent`` block.
    * **Trailing silent hops are dropped** (a target that ignores probes would otherwise add a
      block of noise; same convention as ``analysis.stability``).
    """
    groups: list[tuple[tuple[Any, ...], list[Mapping[str, Any]]]] = []
    pending: list[Mapping[str, Any]] = []
    for h in sorted(hops, key=lambda x: x["ttl"]):
        if not h.get("ip"):
            pending.append(h)
            continue
        key = _key(h)
        if groups and groups[-1][0] == key:
            groups[-1][1].extend([*pending, h])
        else:
            if pending:
                groups.append(((SILENT,), pending))
            groups.append((key, [h]))
        pending = []

    blocks: list[AsBlock] = []
    prev_exit = 0.0
    for key, members in groups:
        answered = [m for m in members if m.get("ip")] or members
        rtts = [m["rtt"] for m in members if m.get("rtt") is not None]
        entry_rtt, exit_rtt = (rtts[0], rtts[-1]) if rtts else (None, None)
        kind = key[0]
        asn = key[1] if kind == "as" else None
        name = next((m.get("as_name") for m in members if m.get("as_name")), None)
        blocks.append(AsBlock(
            kind=kind, asn=asn, as_name=name, label=_label(SILENT if kind == SILENT else
                                                           PUBLIC if kind == "as" else kind, asn, name),
            entry_ttl=answered[0]["ttl"], exit_ttl=answered[-1]["ttl"], hop_count=len(members),
            ips=tuple(dict.fromkeys(m["ip"] for m in members if m.get("ip"))),
            entry_rtt=entry_rtt, exit_rtt=exit_rtt,
            latency_delta=_rtt_or_none(exit_rtt, prev_exit),
            internal_delta=_rtt_or_none(exit_rtt, entry_rtt)))
        if exit_rtt is not None:
            prev_exit = exit_rtt
    return blocks
