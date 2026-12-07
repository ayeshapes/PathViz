"""Per-hop latency statistics as pure functions (no I/O, no Scapy, no clock).

Every function takes the RTTs of one hop as a sequence in *send order*, where a lost
probe is ``None``:  ``[12.1, None, 12.9]`` = three probes, the second got no reply.

Design decisions (worth stating in the report)
----------------------------------------------
* **"Cannot be computed" is ``None``, never 0 and never an exception.** A mean of
  zero samples is not 0 ms; ``None`` maps to SQL ``NULL`` and to "-" in the UI.
  A statistic that needs *k* samples returns ``None`` below *k*.
* **Standard deviation is the sample one (n-1)**, so it needs >= 2 replies. With a
  single reply the spread is unknown, and reporting 0.0 would claim "perfectly
  stable" from one data point. (``ping`` prints the population value; with the
  3 probes per hop used here the difference is large, so the choice matters.)
* **Jitter is the mean absolute difference of consecutive *received* RTTs**:
  ``mean(|r[i+1] - r[i]|)``. Lost probes are dropped first, so ``[10, None, 14]``
  has jitter 4. This mirrors how ``mtr`` treats losses and uses every reply.
  Needs >= 2 replies.
* ``loss_pct`` is relative to probes *sent*; with nothing sent it is ``None``.
"""
from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass
from itertools import pairwise
from typing import Sequence

Rtts = Sequence[float | None]


def _received(rtts: Rtts) -> list[float]:
    """The RTTs that actually came back (drops the ``None`` entries), order kept."""
    return [r for r in rtts if r is not None]


def loss_pct(rtts: Rtts) -> float | None:
    """Percentage (0-100) of probes with no reply; ``None`` if no probe was sent."""
    if not rtts:
        return None
    return 100.0 * (len(rtts) - len(_received(rtts))) / len(rtts)


def mean(rtts: Rtts) -> float | None:
    """Arithmetic mean of the received RTTs; ``None`` if every probe was lost."""
    got = _received(rtts)
    return statistics.fmean(got) if got else None


def median(rtts: Rtts) -> float | None:
    """Median of the received RTTs (average of the middle two if even); ``None`` if none."""
    got = _received(rtts)
    return statistics.median(got) if got else None


def stddev(rtts: Rtts) -> float | None:
    """Sample standard deviation (n-1) of the received RTTs; ``None`` below 2 replies."""
    got = _received(rtts)
    return statistics.stdev(got) if len(got) >= 2 else None


def jitter(rtts: Rtts) -> float | None:
    """Mean absolute difference of consecutive received RTTs; ``None`` below 2 replies."""
    got = _received(rtts)
    if len(got) < 2:
        return None
    return sum(abs(b - a) for a, b in pairwise(got)) / (len(got) - 1)


@dataclass(frozen=True)
class HopStats:
    """All statistics for one hop, as stored in the ``hops`` table."""

    sent: int
    received: int
    loss_pct: float | None
    mean: float | None
    median: float | None
    stddev: float | None
    jitter: float | None

    def as_dict(self) -> dict[str, float | int | None]:
        """Plain dict with the column names used by the DB and the API."""
        return asdict(self)


def summarize(rtts: Rtts) -> HopStats:
    """Compute every statistic for one hop in one call."""
    return HopStats(
        sent=len(rtts),
        received=len(_received(rtts)),
        loss_pct=loss_pct(rtts),
        mean=mean(rtts),
        median=median(rtts),
        stddev=stddev(rtts),
        jitter=jitter(rtts),
    )
