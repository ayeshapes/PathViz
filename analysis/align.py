"""Route alignment: weighted edit distance between two hop-IP lists, with a backtrace.

The old ``compare.diff`` pairs hops by *position*, so one inserted router makes every later
hop look changed. Here the two routes are aligned with the classic dynamic programme
(Wagner-Fischer) and the cheapest sequence of edits is read back out.

Costs
-----
=========================================  ======
match (equal IPs, including ``*`` vs ``*``)  0
substitute / insert / delete a real hop      1
any of those three involving a ``*``         0.2
=========================================  ======

Design decisions
----------------
* **A ``*`` (no reply) is cheap to change** because it is weak evidence: a router that
  ignores probes this time says nothing about the path. ``[A, *, C]`` vs ``[A, B, C]`` costs
  0.2, a real route change (``B`` -> ``X``) costs 1. :attr:`AlignOp.cost` is kept per
  operation so callers can ask "did a *real* hop change?" (:meth:`Alignment.changes`).
* **``*`` matches ``*`` at cost 0 and is reported ``same``.** Two silent hops may be
  different routers, but nothing distinguishes them, and calling them different would raise
  false route-change alarms every time a rate-limited router stays quiet.
* **Ties prefer the diagonal, then ``removed``, then ``inserted``.** Back-pointers are
  stored while the table is filled (no float equality tests in the backtrace) and the
  preference makes the output deterministic. When ``[A, B]`` -> ``[B, C]`` costs the same
  either way, it is reported as two replacements (hop positions are TTLs, so "hop 1
  changed" is the faithful reading).
* ``None`` is accepted for ``*`` so stored hop dicts (``ip`` is ``None`` for a timeout) can
  be used via :func:`ips`.
* Costs are summed in floats and rounded to 9 places so ``0.2 + 0.2 + 0.2`` prints as 0.6.
* Pure and O(len(old) * len(new)) in time and memory; routes are at most ~30 hops.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Literal, Mapping, Sequence

__all__ = ["STAR", "AlignOp", "Alignment", "Kind", "align", "ips"]

STAR = "*"
Kind = Literal["same", "replaced", "inserted", "removed"]

COST_MATCH = 0.0
COST_EDIT = 1.0
COST_STAR = 0.2

_DIAG, _DEL, _INS = "d", "x", "i"     # back-pointer codes


def ips(hops: Iterable[Mapping[str, Any]]) -> list[str]:
    """The IP of each stored hop dict in order, ``*`` for a timeout (``ip`` is ``None``)."""
    return [h.get("ip") or STAR for h in hops]


def _norm(route: Iterable[str | None]) -> list[str]:
    """Copy of ``route`` with ``None`` and empty strings turned into ``*``."""
    return [x or STAR for x in route]


def _sub_cost(a: str, b: str) -> float:
    if a == b:
        return COST_MATCH
    return COST_STAR if STAR in (a, b) else COST_EDIT


def _indel_cost(x: str) -> float:
    return COST_STAR if x == STAR else COST_EDIT


@dataclass(frozen=True)
class AlignOp:
    """One step of the alignment.

    ``old_index`` / ``new_index`` are 0-based positions in the first / second list (``None``
    on the side where nothing exists: ``inserted`` has no old side, ``removed`` no new
    side). ``old`` / ``new`` are the IPs there. ``cost`` is what the step added to the total.
    """

    kind: Kind
    old_index: int | None
    new_index: int | None
    old: str | None
    new: str | None
    cost: float

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly form."""
        return {"kind": self.kind, "old_index": self.old_index, "new_index": self.new_index,
                "old": self.old, "new": self.new, "cost": self.cost}


@dataclass(frozen=True)
class Alignment:
    """Result of :func:`align`: the total ``cost`` and the ``ops`` in route order."""

    cost: float
    ops: tuple[AlignOp, ...]

    def changes(self, include_star: bool = False) -> list[AlignOp]:
        """Operations that are not ``same``; by default only those that touch a real hop.

        Pass ``include_star=True`` to also get the cheap ``*`` edits (a hop that started or
        stopped answering).
        """
        return [o for o in self.ops if o.kind != "same" and (include_star or o.cost >= COST_EDIT)]

    @property
    def identical(self) -> bool:
        """``True`` when every op is ``same`` (the routes are equal, ``*`` included)."""
        return all(o.kind == "same" for o in self.ops)


def align(old: Sequence[str | None], new: Sequence[str | None]) -> Alignment:
    """Cheapest edit script turning ``old`` into ``new`` (see module docstring for costs)."""
    a, b = _norm(old), _norm(new)
    n, m = len(a), len(b)
    dp = [[0.0] * (m + 1) for _ in range(n + 1)]
    ptr = [[""] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        dp[i][0], ptr[i][0] = dp[i - 1][0] + _indel_cost(a[i - 1]), _DEL
    for j in range(1, m + 1):
        dp[0][j], ptr[0][j] = dp[0][j - 1] + _indel_cost(b[j - 1]), _INS
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            # candidates listed in tie-break order: diagonal, delete, insert
            best = (dp[i - 1][j - 1] + _sub_cost(a[i - 1], b[j - 1]), _DIAG)
            for cost, code in ((dp[i - 1][j] + _indel_cost(a[i - 1]), _DEL),
                               (dp[i][j - 1] + _indel_cost(b[j - 1]), _INS)):
                if cost < best[0] - 1e-9:          # strictly better only: earlier candidate wins ties
                    best = (cost, code)
            dp[i][j], ptr[i][j] = best

    ops: list[AlignOp] = []
    i, j = n, m
    while i > 0 or j > 0:
        code = ptr[i][j]
        if code == _DIAG:
            c = _sub_cost(a[i - 1], b[j - 1])
            ops.append(AlignOp("same" if a[i - 1] == b[j - 1] else "replaced",
                               i - 1, j - 1, a[i - 1], b[j - 1], c))
            i, j = i - 1, j - 1
        elif code == _DEL:
            ops.append(AlignOp("removed", i - 1, None, a[i - 1], None, _indel_cost(a[i - 1])))
            i -= 1
        else:
            ops.append(AlignOp("inserted", None, j - 1, None, b[j - 1], _indel_cost(b[j - 1])))
            j -= 1
    ops.reverse()
    return Alignment(round(dp[n][m], 9), tuple(ops))
