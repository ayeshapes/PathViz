"""Hop classification: tell ICMP rate-limiting and silence apart from real packet loss.

``traceroute`` loss figures are easy to misread. Routers answer TTL-expired probes on a
slow path and often rate-limit or ignore them, so a hop can show 60 % loss while the
traffic *through* it is perfectly fine. The one fact that separates the cases is what
the hops **after** it do: loss of forwarded traffic cannot be hidden by a later hop.

Labels
------
=============== ==============================================================
``normal``       loss is at or below the threshold (or unknown)
``rate_limited`` loss above the threshold, but it does not carry on to the later hops
``silent``       no reply at all from this hop (see the two silent cases below)
``real_loss``    loss above the threshold here and on every later hop that replies
=============== ==============================================================

Design decisions
----------------
* **The rule is "what do the later hops say?"**, evaluated per trace, right to left.
  A partly lossy hop is ``real_loss`` if every later *informative* hop is also lossy,
  otherwise ``rate_limited``. One clean later hop is enough to refute forwarding loss.
* **Silent and unknown hops are skipped when looking at later hops.** A router that never
  answers says nothing about whether it forwards, so ``[0, 33, 100, 0]`` is a rate-limited
  hop 2, not "loss that does not persist because hop 3 is lossy".
* **Loss is strictly ``> threshold``** (default 5 %). With the usual 3 probes per hop the
  possible values are 0/33/67/100, so in practice any lost probe counts.
* **The last replying hop has no later hop to learn from.** It is ``real_loss`` only when
  it continues a lossy hop just before it; a lossy final hop on its own is ``rate_limited``
  (typically the destination deprioritising ICMP echo replies).
* **A destination that drops ICMP.** When every hop from some point to the end of the
  trace is at 100 % loss there is no later reply to prove anything, and "the target
  filters ICMP" looks identical to "a blackhole" from a traceroute alone. We call this
  trailing run ``silent`` (this stretches the "later hops reply" wording; the reason text
  says so) rather than accusing the path. The trailing run is also ignored as evidence
  for the hops before it. To flag it as ``real_loss`` instead, change
  :func:`_classify_one` where ``_TAIL_REASON`` is used.
* **Several traces.** Each trace is classified on its own, then for every hop of the
  *newest* trace a non-normal label wins only if it appeared in at least ``min_hits`` of
  the last ``window`` traces (defaults 2 of 3). With fewer traces than ``min_hits`` all of
  them must agree. Traces are matched by TTL only; if the route changed between traces the
  comparison is approximate. Callers should pass traces of one flow id (``app.py`` does).
* **Legacy hops** (OS ``tracert`` or PathViz 1.0 rows) have no ``loss_pct``. They get 100 %
  when ``rtt`` is ``None`` and 0 % otherwise, so they can only ever be ``silent`` or
  ``normal``: partial loss was never measured and is not invented.
* Pure functions, no I/O and no config import; the caller passes the threshold.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence

__all__ = ["DEFAULT_MIN_HITS", "DEFAULT_THRESHOLD_PCT", "DEFAULT_WINDOW", "HopClass", "Label",
           "classify_trace", "classify_traces"]

DEFAULT_THRESHOLD_PCT = 5.0
DEFAULT_WINDOW = 3
DEFAULT_MIN_HITS = 2

Hop = Mapping[str, Any]   # a stored hop dict: needs "ttl"; "loss_pct"/"sent"/"received"/"rtt" optional


class Label(str, Enum):
    """The four hop labels; the string value is what the API and the UI use."""

    NORMAL = "normal"
    RATE_LIMITED = "rate_limited"
    SILENT = "silent"
    REAL_LOSS = "real_loss"


# Tie-break when several labels reach ``min_hits`` (only possible with window > 2 * min_hits - 1).
_SEVERITY = {Label.REAL_LOSS: 3, Label.SILENT: 2, Label.RATE_LIMITED: 1}

_TAIL_REASON = ("No replies from this hop to the end of the trace. The destination (or a firewall "
                "before it) probably drops ICMP; a traceroute cannot tell that from a blackhole.")
_ALL_SILENT_REASON = "No hop replied at all: the first router and everything beyond it ignore probes."
_MID_SILENT_REASON = ("No replies, but later hops answer: this router does not send ICMP "
                      "time-exceeded messages; traffic passes through it fine.")


@dataclass(frozen=True)
class HopClass:
    """The verdict for one hop: its TTL, a :class:`Label` and a one-sentence explanation."""

    ttl: int
    label: Label
    reason: str

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly form: ``{"ttl", "label", "reason"}``."""
        return {"ttl": self.ttl, "label": self.label.value, "reason": self.reason}


def _check_threshold(threshold_pct: float) -> None:
    """Reject negative or NaN thresholds (a value of 100 or more simply flags nothing)."""
    if not threshold_pct >= 0:
        raise ValueError(f"threshold_pct must be >= 0, got {threshold_pct!r}")


def _loss_pct(hop: Hop) -> float | None:
    """Loss in percent for one hop dict, or ``None`` if it cannot be known.

    Order: an explicit ``loss_pct`` (even if the key holds ``None`` = unknown), then
    ``sent``/``received``, then the legacy rule (no ``rtt`` = 100 %, else 0 %).
    """
    if "loss_pct" in hop:
        return hop["loss_pct"]
    sent, received = hop.get("sent"), hop.get("received")
    if sent:
        return 100.0 * (sent - (received or 0)) / sent
    return 100.0 if hop.get("rtt") is None else 0.0


def _classify_one(rows: list[tuple[int, float | None]], thr: float) -> list[HopClass]:
    """Classify one trace given ``(ttl, loss)`` rows already sorted by TTL."""
    n = len(rows)
    loss = [r[1] for r in rows]
    lossy = [x is not None and x > thr for x in loss]
    dead = [x is not None and x >= 100.0 for x in loss]            # no reply at all
    last_reply = max((i for i in range(n) if loss[i] is not None and loss[i] < 100.0), default=-1)

    out: list[HopClass | None] = [None] * n

    # 1) trailing run with no replies: ignored as evidence, labelled silent
    for i in range(last_reply + 1, n):
        if dead[i] and lossy[i]:
            reason = _ALL_SILENT_REASON if last_reply == -1 else _TAIL_REASON
            out[i] = HopClass(rows[i][0], Label.SILENT, reason)
        else:                               # unknown loss, or a threshold of 100 that flags nothing
            out[i] = HopClass(rows[i][0], Label.NORMAL, "No loss data for this hop." if loss[i] is None
                              else f"Loss {loss[i]:.0f}% is within the {thr:g}% threshold.")

    # 2) everything up to the last replying hop, right to left
    prev_evidence = [-1] * n               # nearest earlier hop that is evidence (known, not silent)
    last = -1
    for i in range(last_reply + 1):
        prev_evidence[i] = last
        if loss[i] is not None and not (dead[i] and lossy[i]):
            last = i

    n_later, later_all_lossy = 0, True     # over evidence hops after i
    for i in range(last_reply, -1, -1):
        ttl = rows[i][0]
        if loss[i] is None:
            out[i] = HopClass(ttl, Label.NORMAL, "No loss data for this hop.")
            continue
        if dead[i] and lossy[i]:
            out[i] = HopClass(ttl, Label.SILENT, _MID_SILENT_REASON)
            continue
        if not lossy[i]:
            out[i] = HopClass(ttl, Label.NORMAL, f"Loss {loss[i]:.0f}% is within the {thr:g}% threshold.")
        else:
            if n_later:
                persists = later_all_lossy
            else:                           # last replying hop: only a lossy neighbour can vouch for it
                p = prev_evidence[i]
                persists = p >= 0 and lossy[p]
            if persists:
                out[i] = HopClass(ttl, Label.REAL_LOSS, f"{loss[i]:.0f}% loss here carries on through "
                                  "the later hops: packets are probably dropped on the path.")
            elif n_later:
                out[i] = HopClass(ttl, Label.RATE_LIMITED, f"{loss[i]:.0f}% loss here, but a later hop is "
                                  "clean: this router rate-limits ICMP replies; forwarded traffic is fine.")
            else:
                out[i] = HopClass(ttl, Label.RATE_LIMITED, f"{loss[i]:.0f}% loss on the last replying hop "
                                  "and no later hop to confirm it: most likely ICMP rate-limiting by "
                                  "the destination.")
        n_later += 1
        later_all_lossy = later_all_lossy and lossy[i]

    return [c for c in out if c is not None]   # every slot is filled by now


def classify_trace(hops: Sequence[Hop], threshold_pct: float = DEFAULT_THRESHOLD_PCT) -> list[HopClass]:
    """Label every hop of one trace; the result is sorted by TTL.

    ``hops`` are stored hop dicts (``ttl`` plus ``loss_pct``, or ``sent``/``received``, or
    only ``rtt`` for legacy rows). Raises ``ValueError`` for a negative/NaN threshold.
    """
    _check_threshold(threshold_pct)
    rows = sorted(((int(h["ttl"]), _loss_pct(h)) for h in hops), key=lambda r: r[0])
    return _classify_one(rows, threshold_pct)


def classify_traces(traces: Sequence[Sequence[Hop]], threshold_pct: float = DEFAULT_THRESHOLD_PCT,
                    window: int = DEFAULT_WINDOW, min_hits: int = DEFAULT_MIN_HITS) -> list[HopClass]:
    """Label the hops of the newest trace using the last ``window`` traces.

    ``traces`` is ordered oldest to newest. A non-normal label is kept only if the same
    label was found for that TTL in at least ``min_hits`` of the last ``window`` traces
    (fewer traces than ``min_hits``: all of them). Otherwise the hop is ``normal`` and the
    reason says how often the pattern was seen. One trace behaves like :func:`classify_trace`.
    """
    _check_threshold(threshold_pct)
    if window < 1 or not 1 <= min_hits <= window:
        raise ValueError(f"need window >= 1 and 1 <= min_hits <= window, got {window=}, {min_hits=}")
    if not traces:
        return []
    recent = [classify_trace(t, threshold_pct) for t in traces[-window:]]
    if len(recent) == 1:                  # nothing to compare with: same as classify_trace
        return recent[0]
    need = min(min_hits, len(recent))
    by_ttl = [{c.ttl: c for c in r} for r in recent]

    out: list[HopClass] = []
    for newest in recent[-1]:
        seen = [m[newest.ttl] for m in by_ttl if newest.ttl in m]
        counts = Counter(c.label for c in seen if c.label is not Label.NORMAL)
        winners = [lab for lab, k in counts.items() if k >= need]
        if winners:
            label = max(winners, key=lambda lab: (counts[lab], _SEVERITY[lab]))
            ref = next(c for c in reversed(seen) if c.label is label)
            out.append(HopClass(newest.ttl, label,
                                f"{ref.reason} (seen in {counts[label]} of the last {len(recent)} traces)"))
        elif counts:
            k = max(counts.values())
            out.append(HopClass(newest.ttl, Label.NORMAL,
                                f"A problem was seen in only {k} of the last {len(recent)} traces "
                                f"(need {need}), so it is treated as normal."))
        else:
            out.append(newest)
    return out
