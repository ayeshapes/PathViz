"""CSV export of runs and history as pure functions (no Flask, no I/O, no clock).

Design decisions
----------------
* **Absent is blank, never 0.** Hops saved by PathViz 1.0 or by the OS tracert carry only
  ``ttl``/``ip``/``rtt`` (see ``storage.db``); a statistic that was never measured, or could
  not be computed, is ``None`` or missing. Both become an empty CSV cell, so a spreadsheet
  cannot mistake "unknown" for "0 ms" or "0 % loss". A real ``0`` stays ``0``.
* **One row per hop** (``run_export_csv``) or **one row per run and hop** (``history_csv``).
  A run with no hops writes no rows; the header is always written.
* **Numbers are written with ``repr``-style shortest form** (``str(float)``), not rounded:
  an export is for further analysis, so it must not lose precision.
* The ``csv`` module does all quoting and line endings; nothing here joins strings by hand.
* The history export is flow-id-agnostic, like ``/api/history``: every run is listed and the
  ``flow_id`` column says which flow it used (blank = unknown / OS tracert).
"""
from __future__ import annotations

import csv
import io
from typing import Any, Iterable, Mapping

HOP_COLUMNS: tuple[str, ...] = ("ttl", "ip", "rtt", "sent", "received", "loss_pct",
                                "mean", "median", "stddev", "jitter")
HISTORY_COLUMNS: tuple[str, ...] = ("run_id", "ts", "flow_id") + HOP_COLUMNS


def cell(value: Any) -> Any:
    """``None`` -> empty cell; everything else unchanged (so a real 0 stays 0)."""
    return "" if value is None else value


def hop_cells(hop: Mapping[str, Any]) -> list[Any]:
    """The :data:`HOP_COLUMNS` values of one hop dict; missing keys are blank."""
    return [cell(hop.get(k)) for k in HOP_COLUMNS]


def _write(header: Iterable[str], rows: Iterable[Iterable[Any]]) -> str:
    buf = io.StringIO(newline="")
    w = csv.writer(buf)
    w.writerow(list(header))
    w.writerows(rows)
    return buf.getvalue()


def run_export_csv(run: Mapping[str, Any]) -> str:
    """One row per hop of ``run`` (a ``storage.db.Run``)."""
    return _write(HOP_COLUMNS, (hop_cells(h) for h in run["hops"]))


def history_csv(runs: Iterable[Mapping[str, Any]]) -> str:
    """One row per run and hop; ``runs`` as returned by ``storage.db.history`` (oldest first)."""
    return _write(HISTORY_COLUMNS,
                  ([r["id"], r["ts"], cell(r.get("flow_id")), *hop_cells(h)]
                   for r in runs for h in r["hops"]))
