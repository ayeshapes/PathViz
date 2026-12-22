"""SQLite persistence for trace runs (moved out of the old top-level store.py).

Design: one short-lived connection per call, so the Flask threads and the monitor
thread never share a connection object. The schema is brought up to date on connect
(``storage.migrations``), which also upgrades databases made by PathViz 1.0.

Storage layout
--------------
* ``runs(id, target, ts, hops, flow_id, engine, target_ip, max_hops)``: one row per trace. ``flow_id`` is the Paris-style
  flow the trace used, or ``NULL`` when unknown (PathViz 1.0 rows, OS ``tracert`` runs).
  ``engine`` is ``'scapy'`` or ``'fallback'``, or ``NULL`` when unknown (rows saved before
  schema v6). ``target_ip`` is the address the target resolved to and ``max_hops`` the hop limit
  of that trace, both ``NULL`` for rows saved before schema v8. In 1.0 the hops were stored as a
  JSON list in ``runs.hops``. **New runs leave that column as ``'[]'``** and store their
  hops as rows of the ``hops`` table instead, so they can be queried with SQL
  (``AVG(loss_pct) ... GROUP BY ip``) for the analysis stage.
* ``hops(run_id, ttl, ip, rtt, rtts_json, sent, received, loss_pct, mean, median,
  stddev, jitter)``: one row per hop.
* ``events(run_id, target, ts, kind, ttl, message, detail_json)``: what the analysis found
  when a run was saved (route change / anomaly / bottleneck); see :func:`save_events`.
* ``multipath(id, target, ts, result_json)``: finished Multipath Explorer experiments, kept
  apart from ``runs`` so they never show up in the single-trace history or its analysis.

Reading is uniform whatever the origin: a run that has rows in ``hops`` is read from
there, otherwise from the legacy JSON column. A hop read back is a dict with the three
keys every hop has always had (``ttl``, ``ip``, ``rtt``); **only if per-probe statistics
were recorded** does it also carry ``rtts, sent, received, loss_pct, mean, median,
stddev, jitter``. So old rows look exactly as they did under 1.0 and consumers must
treat the extra keys as optional ("absent = never measured", not "zero").
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

from config import settings
from storage import migrations

DB: str = str(settings.db_path)   # module attribute kept so tests can monkeypatch it

Run = dict[str, Any]   # {"id", "target", "ts", "hops": list[dict], "flow_id": int | None, "engine": str | None,
                       #  "target_ip": str | None, "max_hops": int | None}
_RUN_SELECT = "id, target, ts, hops, flow_id, engine, target_ip, max_hops"   # explicit: never depend on column order

# Statistic keys that are persisted in their own column (in table order).
STAT_KEYS: tuple[str, ...] = ("sent", "received", "loss_pct", "mean", "median", "stddev", "jitter")
_HOP_SELECT = "run_id, ttl, ip, rtt, rtts_json, " + ", ".join(STAT_KEYS)
_HOP_INSERT = ("INSERT INTO hops(run_id, ttl, ip, rtt, rtts_json, " + ", ".join(STAT_KEYS)
               + ") VALUES(" + ",".join("?" * (5 + len(STAT_KEYS))) + ")")
_IN_CHUNK = 500   # stay far below SQLite's bound-variable limit


@contextmanager
def _c() -> Iterator[sqlite3.Connection]:
    """Open the DB, migrate it, commit/rollback on exit, then close."""
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB)
    try:
        migrations.migrate(c)
        c.execute("PRAGMA foreign_keys = ON")
        with c:   # commit on success, roll back on error
            yield c
    finally:
        c.close()   # sqlite3's own "with" never closes, which leaks handles (locks the file on Windows)


def _hop_params(run_id: int, h: dict[str, Any]) -> tuple:
    """Column values for one hop dict; statistics absent from ``h`` are stored as NULL."""
    rtts = h.get("rtts")
    return (run_id, h["ttl"], h.get("ip"), h.get("rtt"),
            None if rtts is None else json.dumps(rtts),
            *(h.get(k) for k in STAT_KEYS))


def _hop_dict(r: tuple) -> dict[str, Any]:
    """Inverse of :func:`_hop_params` (``r`` is a row without ``run_id``)."""
    hop: dict[str, Any] = {"ttl": r[0], "ip": r[1], "rtt": r[2]}
    if r[4] is not None:        # ``sent`` is set whenever statistics were recorded
        hop["rtts"] = json.loads(r[3]) if r[3] is not None else None
        hop.update(zip(STAT_KEYS, r[4:]))
    return hop


def _hops_by_run(c: sqlite3.Connection, run_ids: Iterable[int]) -> dict[int, list[dict[str, Any]]]:
    """Hops from the ``hops`` table for the given runs, in insertion order."""
    ids = list(run_ids)
    out: dict[int, list[dict[str, Any]]] = {}
    for i in range(0, len(ids), _IN_CHUNK):
        part = ids[i:i + _IN_CHUNK]
        rows = c.execute(f"SELECT {_HOP_SELECT} FROM hops WHERE run_id IN ({','.join('?' * len(part))}) "
                         "ORDER BY id", part)
        for r in rows:
            out.setdefault(r[0], []).append(_hop_dict(r[1:]))
    return out


def _runs(c: sqlite3.Connection, rows: list[tuple]) -> list[Run]:
    """Turn ``runs`` rows into run dicts, taking hops from ``hops`` or the legacy column."""
    table = _hops_by_run(c, (r[0] for r in rows))
    return [{"id": r[0], "target": r[1], "ts": r[2], "flow_id": r[4], "engine": r[5], "target_ip": r[6], "max_hops": r[7],
             "hops": table[r[0]] if r[0] in table else json.loads(r[3] or "[]")} for r in rows]


def save(target: str, hops: list[dict[str, Any]], flow_id: int | None = None,
         engine: str | None = None, target_ip: str | None = None, max_hops: int | None = None) -> int:
    """Insert one run (and its hops) stamped with the current time; return its id.

    ``flow_id`` is the flow the trace used; leave it ``None`` when the engine could not
    control the flow (OS ``tracert``), which is stored as ``NULL``. ``engine`` names the
    engine that produced the hops (``'scapy'`` / ``'fallback'``); ``None`` = unknown, stored
    as ``NULL``. ``target_ip`` (the resolved destination) and ``max_hops`` (the hop limit) follow
    the same rule.
    """
    with _c() as c:
        rid = c.execute("INSERT INTO runs(target,ts,hops,flow_id,engine,target_ip,max_hops) VALUES(?,?,?,?,?,?,?)",
                        (target, time.time(), "[]", flow_id, engine, target_ip, max_hops)).lastrowid
        c.executemany(_HOP_INSERT, [_hop_params(rid, h) for h in hops])
        return rid


def ping() -> None:
    """Open the database (migrating it if needed) and run a trivial query.

    Raises whatever SQLite/the filesystem raises; used by the ``/healthz`` endpoint.
    """
    with _c() as c:
        c.execute("SELECT 1").fetchone()


def history(target: str, limit: int = settings.history_limit) -> list[Run]:
    """Latest ``limit`` runs for ``target``, oldest first."""
    with _c() as c:
        rows = c.execute(f"SELECT {_RUN_SELECT} FROM runs WHERE target=? ORDER BY ts DESC LIMIT ?", (target, limit)).fetchall()
        return _runs(c, list(reversed(rows)))


def get(run_id: int) -> Run | None:
    """Run by id, or ``None`` if it does not exist."""
    with _c() as c:
        r = c.execute(f"SELECT {_RUN_SELECT} FROM runs WHERE id=?", (run_id,)).fetchone()
        return _runs(c, [r])[0] if r else None


def prev(target: str, run_id: int) -> Run | None:
    """The run for ``target`` immediately before ``run_id``, or ``None``."""
    with _c() as c:
        r = c.execute(f"SELECT {_RUN_SELECT} FROM runs WHERE target=? AND id<? ORDER BY id DESC LIMIT 1", (target, run_id)).fetchone()
        return _runs(c, [r])[0] if r else None


def targets() -> list[str]:
    """Every distinct target that has at least one run, sorted."""
    with _c() as c:
        return [r[0] for r in c.execute("SELECT DISTINCT target FROM runs ORDER BY target")]


Event = dict[str, Any]   # {"id", "run_id", "target", "ts", "kind", "ttl", "message", "detail"}
_EVENT_SELECT = "id, run_id, target, ts, kind, ttl, message, detail_json"


def save_events(run_id: int, events: Iterable[dict[str, Any]]) -> int:
    """Store ``events`` (dicts with ``kind``, ``message`` and optional ``ttl``/``detail``) for a run.

    ``target`` and ``ts`` are copied from the run. Returns the number stored; an unknown
    ``run_id`` stores nothing (the foreign key would reject it) and returns 0.
    """
    rows = list(events)
    with _c() as c:
        run = c.execute("SELECT target, ts FROM runs WHERE id=?", (run_id,)).fetchone()
        if not run or not rows:
            return 0
        c.executemany(
            "INSERT INTO events(run_id, target, ts, kind, ttl, message, detail_json) VALUES(?,?,?,?,?,?,?)",
            [(run_id, run[0], run[1], e["kind"], e.get("ttl"), e["message"],
              json.dumps(e["detail"]) if e.get("detail") is not None else None) for e in rows])
        return len(rows)


def _event(r: tuple) -> Event:
    return {"id": r[0], "run_id": r[1], "target": r[2], "ts": r[3], "kind": r[4], "ttl": r[5],
            "message": r[6], "detail": json.loads(r[7]) if r[7] is not None else None}


def events(target: str | None = None, limit: int = 100) -> list[Event]:
    """Latest ``limit`` events (newest first), for one ``target`` or for all of them."""
    with _c() as c:
        if target is None:
            rows = c.execute(f"SELECT {_EVENT_SELECT} FROM events ORDER BY ts DESC, id DESC LIMIT ?", (limit,))
        else:
            rows = c.execute(f"SELECT {_EVENT_SELECT} FROM events WHERE target=? ORDER BY ts DESC, id DESC LIMIT ?",
                             (target, limit))
        return [_event(r) for r in rows.fetchall()]


def run_events(run_id: int) -> list[Event]:
    """The events found for one run, in the order they were stored."""
    with _c() as c:
        return [_event(r) for r in c.execute(
            f"SELECT {_EVENT_SELECT} FROM events WHERE run_id=? ORDER BY id", (run_id,))]


IpCacheRow = dict[str, Any]   # {"ip", "asn", "as_name", "category", "checked"}


def ip_cache_get(ips: Iterable[str], max_age: float, now: float | None = None) -> dict[str, IpCacheRow]:
    """Cached ASN rows for ``ips`` that are younger than ``max_age`` seconds, keyed by IP.

    Older rows are simply not returned (and stay in the table until overwritten), so the
    caller treats them as a miss and looks the address up again.
    """
    ids = list(ips)
    oldest = (time.time() if now is None else now) - max_age
    out: dict[str, IpCacheRow] = {}
    with _c() as c:
        for i in range(0, len(ids), _IN_CHUNK):
            part = ids[i:i + _IN_CHUNK]
            rows = c.execute("SELECT ip, asn, as_name, category, checked FROM ip_cache "
                             f"WHERE checked >= ? AND ip IN ({','.join('?' * len(part))})", [oldest, *part])
            out.update({r[0]: {"ip": r[0], "asn": r[1], "as_name": r[2], "category": r[3], "checked": r[4]}
                        for r in rows})
    return out


def ip_cache_put(rows: Iterable[Mapping[str, Any]], now: float | None = None) -> int:
    """Insert or refresh cache rows (``ip``, ``asn``, ``as_name``, ``category``); return how many."""
    stamp = time.time() if now is None else now
    data = [(r["ip"], r.get("asn"), r.get("as_name"), r["category"], stamp) for r in rows]
    if data:
        with _c() as c:
            c.executemany("INSERT OR REPLACE INTO ip_cache(ip, asn, as_name, category, checked) "
                          "VALUES(?,?,?,?,?)", data)
    return len(data)


def save_multipath(target: str, result: Mapping[str, Any]) -> int:
    """Store the result of one Multipath Explorer experiment; return its id."""
    with _c() as c:
        return c.execute("INSERT INTO multipath(target, ts, result_json) VALUES(?,?,?)",
                         (target, time.time(), json.dumps(result))).lastrowid


def get_multipath(experiment_id: int) -> dict[str, Any] | None:
    """A stored experiment (its result plus ``id`` and ``ts``), or ``None`` if it does not exist."""
    with _c() as c:
        r = c.execute("SELECT id, ts, result_json FROM multipath WHERE id=?", (experiment_id,)).fetchone()
    return {**json.loads(r[2]), "id": r[0], "ts": r[1]} if r else None


def multipath_history(limit: int = 20) -> list[dict[str, Any]]:
    """The latest ``limit`` experiments of any target, newest first, in the form of :func:`get_multipath`."""
    with _c() as c:
        rows = c.execute("SELECT id, ts, result_json FROM multipath ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [{**json.loads(r[2]), "id": r[0], "ts": r[1]} for r in rows]
