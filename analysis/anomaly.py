"""Latency anomaly detection per hop, three ways, plus bottleneck detection.

The input is the **median RTT of one hop, one value per run, oldest first**, with ``None``
for a run in which the hop did not answer. All three detectors return one :class:`Point`
per run so they can be laid side by side (:func:`compare_methods`).

* ``mad``    score ``0.6745 * (x - median) / MAD`` over the previous 40 runs; flag above 3.5
  for 2 runs in a row.
* ``zscore`` score ``(x - mean) / stddev`` over the same window; flag above 3.5 for 2 runs.
* ``ratio``  score ``x / previous run`` (the original ``compare.latency_spikes`` rule); flag
  above 2.0 for a single run.

Design decisions
----------------
* **The baseline is the window *before* the run being judged** (up to ``window`` runs, lost
  runs skipped), never including it, so a spike cannot hide itself by raising its own mean.
* **Why MAD:** after a route change or a one-off spike the mean and standard deviation are
  dragged towards the outliers, so a *sustained* shift is partly masked by its own first
  run. The median and MAD ignore up to half the window being bad. ``0.6745`` makes MAD
  comparable to a standard deviation for normal data (``MAD * 1.4826 ~ sigma``).
  ``tests/test_analysis_anomaly.py`` has a series where plain z misses a shift MAD catches.
* **MAD = 0 guard.** RTTs are quantised, so more than half a window can be identical and
  MAD is 0. Then the scale falls back to the mean absolute deviation
  (``1.253314 * meanAD``, the usual consistent estimate of sigma); if that is 0 too (a
  perfectly flat window) the scale is ``floor_ms`` (default 1 ms), so a 0.1 ms wobble is
  not an "infinite" z-score. The same floor guards a zero stddev in ``zscore``.
* **Only increases are flagged** (score above the threshold, not its absolute value): a hop
  getting faster is not an incident. Pass a negative-friendly threshold yourself if you want.
* **Two consecutive runs** (``consecutive=2``) must exceed the threshold before a point is
  ``flagged``; the flag lands on the second one. One slow run is usually a queue or a
  rate-limited router; two in a row is a pattern. ``Point.exceeds`` still shows each single
  exceedance. ``ratio`` keeps the old single-run behaviour by default.
* **Too little history is "unknown", not "normal":** with fewer than ``min_samples``
  baseline values (default 10) ``score`` is ``None`` and nothing is flagged.
* **Bottleneck** (:func:`find_bottleneck`): walk the hops in TTL order using one typical RTT
  each; a *step-up* is the rise from the previous answering hop. The bottleneck is the
  **largest** step-up of at least ``min_step_ms`` after which **every later hop stays at least
  ``persist`` (default 80 %) of the step above the level before it**. A router that is slow
  only at answering (its own hop jumps, the next one drops back) therefore never qualifies,
  and a step at the last hop does not either, as nothing after it can confirm it persists.
  The very first hop has no predecessor, so it cannot be a step.
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence

__all__ = ["Bottleneck", "DEFAULT_WINDOW", "Method", "Point", "compare_methods", "detect",
           "find_bottleneck", "robust_z", "classic_z", "scan", "series_by_ttl", "typical_rtts"]

DEFAULT_WINDOW = 40
DEFAULT_MIN_SAMPLES = 10
DEFAULT_FLOOR_MS = 1.0
MAD_SCALE = 0.6745            # makes MAD comparable to sigma for normal data
MEANAD_SCALE = 1.253314       # same, for the mean absolute deviation (fallback when MAD = 0)

Series = Sequence[float | None]


class Method(str, Enum):
    """The three detectors."""

    MAD = "mad"
    ZSCORE = "zscore"
    RATIO = "ratio"


DEFAULT_THRESHOLD: dict[Method, float] = {Method.MAD: 3.5, Method.ZSCORE: 3.5, Method.RATIO: 2.0}
DEFAULT_CONSECUTIVE: dict[Method, int] = {Method.MAD: 2, Method.ZSCORE: 2, Method.RATIO: 1}


@dataclass(frozen=True)
class Point:
    """The verdict for one run of one hop.

    ``score`` is the z-score (or the ratio for ``ratio``), ``None`` when it cannot be
    computed. ``baseline`` is what the run was compared with (median, mean, or the previous
    value). ``exceeds`` = this run alone is over the threshold; ``flagged`` = it and the
    ``consecutive - 1`` runs before it all are.
    """

    index: int
    value: float | None
    score: float | None
    baseline: float | None
    exceeds: bool
    flagged: bool

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly form."""
        return {"index": self.index, "value": self.value, "score": self.score,
                "baseline": self.baseline, "exceeds": self.exceeds, "flagged": self.flagged}


# --------------------------------------------------------------------------- scores
def robust_z(x: float, baseline: Sequence[float], floor_ms: float = DEFAULT_FLOOR_MS) -> float:
    """``0.6745 * (x - median) / MAD`` against ``baseline`` (see the MAD = 0 guard above)."""
    med = statistics.median(baseline)
    devs = [abs(b - med) for b in baseline]
    mad = statistics.median(devs)
    if mad > 0:
        return MAD_SCALE * (x - med) / mad
    mean_ad = statistics.fmean(devs)
    if mean_ad > 0:
        return (x - med) / (MEANAD_SCALE * mean_ad)
    return (x - med) / floor_ms


def classic_z(x: float, baseline: Sequence[float], floor_ms: float = DEFAULT_FLOOR_MS) -> float:
    """``(x - mean) / sample stddev`` against ``baseline``; a zero stddev uses ``floor_ms``."""
    sd = statistics.stdev(baseline)
    return (x - statistics.fmean(baseline)) / (sd if sd > 0 else floor_ms)


# --------------------------------------------------------------------------- detection
def detect(series: Series, method: Method = Method.MAD, *, window: int = DEFAULT_WINDOW,
           threshold: float | None = None, consecutive: int | None = None,
           min_samples: int = DEFAULT_MIN_SAMPLES, floor_ms: float = DEFAULT_FLOOR_MS) -> list[Point]:
    """Run one detector over one hop's series; one :class:`Point` per run.

    ``threshold`` and ``consecutive`` default per method (3.5 / 2, 3.5 / 2, 2.0 / 1).
    """
    method = Method(method)
    if window < 2 or not 2 <= min_samples <= window:
        raise ValueError(f"need window >= 2 and 2 <= min_samples <= window, got {window=}, {min_samples=}")
    thr = DEFAULT_THRESHOLD[method] if threshold is None else threshold
    need = DEFAULT_CONSECUTIVE[method] if consecutive is None else consecutive
    if need < 1:
        raise ValueError(f"consecutive must be >= 1, got {need}")

    points: list[Point] = []
    streak = 0
    for i, x in enumerate(series):
        score = base = None
        if x is not None:
            if method is Method.RATIO:
                prev = series[i - 1] if i > 0 else None
                if prev:                                    # None and 0 both mean "no usable previous"
                    score, base = x / prev, prev
            else:
                got = [v for v in series[max(0, i - window):i] if v is not None]
                if len(got) >= min_samples:
                    if method is Method.MAD:
                        score, base = robust_z(x, got, floor_ms), statistics.median(got)
                    else:
                        score, base = classic_z(x, got, floor_ms), statistics.fmean(got)
        exceeds = score is not None and score > thr
        streak = streak + 1 if exceeds else 0
        points.append(Point(i, x, score, base, exceeds, streak >= need))
    return points


def compare_methods(series: Series, **kwargs: Any) -> dict[Method, list[Point]]:
    """All three detectors on the same series, for side-by-side comparison.

    Keyword arguments are passed to :func:`detect`; ``threshold`` and ``consecutive`` are not
    shared (they differ per method), so leave them out to get each method's defaults.
    """
    if "threshold" in kwargs or "consecutive" in kwargs:
        raise ValueError("compare_methods uses each method's own threshold and consecutive count")
    return {m: detect(series, m, **kwargs) for m in Method}


# --------------------------------------------------------------------------- from runs
def _hop_rtt(hop: Mapping[str, Any]) -> float | None:
    """Median RTT of a stored hop, or its ``rtt`` for rows without statistics."""
    v = hop.get("median")
    return hop.get("rtt") if v is None else v


def series_by_ttl(traces: Sequence[Sequence[Mapping[str, Any]]]) -> dict[int, list[float | None]]:
    """Median-RTT series per TTL over ``traces`` (oldest first); ``None`` where a run lacks the hop.

    Hops are matched by TTL, so a route change shifts what a series measures; the caller
    decides whether to mix runs (``app.py`` only mixes runs of the same flow id).
    """
    ttls = sorted({int(h["ttl"]) for t in traces for h in t})
    out: dict[int, list[float | None]] = {t: [] for t in ttls}
    for trace in traces:
        row = {int(h["ttl"]): _hop_rtt(h) for h in trace}
        for t in ttls:
            out[t].append(row.get(t))
    return out


def scan(traces: Sequence[Sequence[Mapping[str, Any]]], method: Method = Method.MAD,
         **kwargs: Any) -> dict[int, list[Point]]:
    """:func:`detect` for every TTL of ``traces``."""
    return {t: detect(s, method, **kwargs) for t, s in series_by_ttl(traces).items()}


# --------------------------------------------------------------------------- bottleneck
@dataclass(frozen=True)
class Bottleneck:
    """The hop where latency steps up and stays up."""

    ttl: int
    step_ms: float        # rise over the previous answering hop
    before_ms: float      # RTT of that previous hop
    after_ms: float       # RTT at the bottleneck hop

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly form."""
        return {"ttl": self.ttl, "step_ms": self.step_ms, "before_ms": self.before_ms,
                "after_ms": self.after_ms}


def typical_rtts(traces: Sequence[Sequence[Mapping[str, Any]]], last: int = 5) -> dict[int, float | None]:
    """One robust RTT per TTL: the median of the hop medians over the last ``last`` traces."""
    out: dict[int, float | None] = {}
    for ttl, s in series_by_ttl(traces[-last:]).items():
        got = [v for v in s if v is not None]
        out[ttl] = statistics.median(got) if got else None
    return out


def find_bottleneck(rtt_by_ttl: Mapping[int, float | None], *, min_step_ms: float = 10.0,
                    persist: float = 0.8) -> Bottleneck | None:
    """The largest persistent step-up in ``rtt_by_ttl`` (see the module docstring), or ``None``.

    ``persist`` in (0, 1]: how much of the step later hops must keep (1.0 = no dip at all).
    """
    if min_step_ms <= 0 or not 0 < persist <= 1:
        raise ValueError(f"need min_step_ms > 0 and 0 < persist <= 1, got {min_step_ms=}, {persist=}")
    known = [(t, r) for t, r in sorted(rtt_by_ttl.items()) if r is not None]
    best: tuple[float, int] | None = None
    for k in range(1, len(known) - 1):                    # a hop needs a predecessor and a successor
        (_, before), (ttl, here) = known[k - 1], known[k]
        step = here - before
        if step < min_step_ms:
            continue
        if all(r >= before + persist * step for _, r in known[k + 1:]):
            if best is None or step > best[0]:            # strictly larger: earliest wins ties
                best = (step, k)
    if best is None:
        return None
    step, k = best
    return Bottleneck(known[k][0], round(step, 3), known[k - 1][1], known[k][1])
