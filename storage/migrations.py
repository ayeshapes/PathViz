"""Versioned SQLite schema migrations.

The schema version lives in SQLite's own ``PRAGMA user_version`` (an integer in the
file header), so there is no extra bookkeeping table. :func:`migrate` is called every
time a connection is opened and does nothing once the file is current.

======= ===================================================================
Version What it does
======= ===================================================================
0       A brand-new file, **or** a PathViz 1.0 database (it never set a version)
1       Baseline = the 1.0 schema: ``runs(id, target, ts, hops)`` + index. Written
        with ``IF NOT EXISTS`` so it is a no-op on a 1.0 file and creates it on a new one.
2       Adds the ``hops`` table with the per-probe statistics columns.
3       Adds ``runs.flow_id`` (nullable): the flow id the trace used (Paris-style flow
        control, see ``engine.probe``). ``NULL`` = unknown / not controllable.
4       Adds the ``events`` table: route changes, latency anomalies and bottlenecks that
        ``analysis.report.detect_events`` found when a run was saved.
5       Adds the ``ip_cache`` table: one row per looked-up IP (ASN, AS name, lookup time),
        used by ``intel.asn`` so Team Cymru is not asked about the same router twice.
6       Adds ``runs.engine`` (nullable): which traceroute engine produced the run,
        ``'scapy'`` or ``'fallback'`` (the OS tracert). ``NULL`` = unknown (older rows).
7       Adds the ``multipath`` table: one row per finished Multipath Explorer experiment.
        Separate from ``runs`` so its many traces never enter the single-trace history.
8       Adds ``runs.target_ip`` and ``runs.max_hops`` (nullable): the address the target
        resolved to and the hop limit of that trace. ``NULL`` = unknown (older rows).
======= ===================================================================

Design decisions
----------------
* **Old rows are never rewritten.** Version 2 only *adds* a table; runs saved by 1.0
  keep their hops in the JSON column ``runs.hops`` and are read from there (see
  ``storage.db``). A backfill would have to invent statistics 1.0 never measured.
* **Each migration runs in one transaction with the version bump** (``BEGIN IMMEDIATE``).
  A crash leaves the file at the old version, never half-migrated. ``IMMEDIATE`` takes
  the write lock up front, so if the Flask thread and the monitor thread both open a
  1.0 file at once, one migrates while the other waits and then sees version 2.
* **``flow_id`` is NULL, not 0, for old and OS-tool runs.** 0 is a real flow id; a 1.0 row
  or a ``tracert`` run had no controlled flow, and analysis must not compare it with
  flow-0 runs as if it had.
* **``engine`` is NULL, not ``'fallback'``, for old rows.** Before version 6 nobody recorded
  which engine ran, and guessing would present an assumption as a measurement; the UI shows
  these as "unknown". Old rows are never rewritten.
* To add a migration later: append ``(n, "what", function)`` to :data:`MIGRATIONS`.
"""
from __future__ import annotations

import sqlite3
from typing import Callable

Migration = Callable[[sqlite3.Connection], None]


def _v1_baseline(c: sqlite3.Connection) -> None:
    """The PathViz 1.0 schema (idempotent, so it also accepts an existing 1.0 file)."""
    c.execute("CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target TEXT, ts REAL, hops TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_runs_target_ts ON runs(target, ts)")


def _v2_hop_stats(c: sqlite3.Connection) -> None:
    """One row per hop per run, with the statistics from ``engine.stats``.

    ``ttl``, ``ip`` and ``rtt`` mirror the keys every hop has always had; ``rtt`` is the
    representative latency (the mean for Scapy runs). The rest is new. Every statistic
    is nullable: NULL means "unknown / not computable", which is what a mean of zero
    replies or the single-sample stddev is. ``rtts_json`` holds the per-probe RTTs in
    send order as a JSON array, ``null`` for a lost probe.
    """
    c.execute("""
        CREATE TABLE IF NOT EXISTS hops(
            id        INTEGER PRIMARY KEY,
            run_id    INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            ttl       INTEGER NOT NULL,
            ip        TEXT,
            rtt       REAL,
            rtts_json TEXT,
            sent      INTEGER,
            received  INTEGER,
            loss_pct  REAL,
            mean      REAL,
            median    REAL,
            stddev    REAL,
            jitter    REAL
        )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_hops_run ON hops(run_id)")


def _v3_flow_id(c: sqlite3.Connection) -> None:
    """``runs.flow_id INTEGER`` (NULL for every existing row; they are never rewritten)."""
    c.execute("ALTER TABLE runs ADD COLUMN flow_id INTEGER")


def _v4_events(c: sqlite3.Connection) -> None:
    """``events``: one row per detected event, tied to the run that produced it.

    ``ttl`` is nullable (an event may concern the whole path); ``detail_json`` holds the
    numbers behind the message (z-score, old/new IP, ...). ``ON DELETE CASCADE`` removes
    the events with their run. ``target`` and ``ts`` are copied from the run so the event
    feed needs no join.
    """
    c.execute("""
        CREATE TABLE IF NOT EXISTS events(
            id          INTEGER PRIMARY KEY,
            run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            target      TEXT NOT NULL,
            ts          REAL NOT NULL,
            kind        TEXT NOT NULL,
            ttl         INTEGER,
            message     TEXT NOT NULL,
            detail_json TEXT
        )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_events_target_ts ON events(target, ts)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id)")


def _v5_ip_cache(c: sqlite3.Connection) -> None:
    """``ip_cache``: ASN lookups that survive restarts.

    ``asn`` is NULL for a public address that no AS announces (``category`` = ``unknown``);
    otherwise ``category`` is ``public``. Private and CGNAT addresses are classified locally
    and never stored. ``checked`` is the
    Unix time of the lookup so ``intel.asn`` can expire rows. Failed lookups are **not**
    written: a DNS timeout must be retried, not remembered as "this IP has no AS".
    """
    c.execute("""
        CREATE TABLE IF NOT EXISTS ip_cache(
            ip       TEXT PRIMARY KEY,
            asn      INTEGER,
            as_name  TEXT,
            category TEXT NOT NULL,
            checked  REAL NOT NULL
        )""")


def _v6_engine(c: sqlite3.Connection) -> None:
    """``runs.engine TEXT`` (NULL for every existing row; they are never rewritten)."""
    c.execute("ALTER TABLE runs ADD COLUMN engine TEXT")


def _v7_multipath(c: sqlite3.Connection) -> None:
    """``multipath``: the finished result of one multi-flow experiment (``engine.multipath``).

    ``result_json`` is exactly what the UI draws, so an old experiment is shown as it was
    measured. ``runs``/``hops`` are not used: the anomaly, stability and history code reads
    those as repeated measurements of *one* flow, which an experiment deliberately is not.
    """
    c.execute("""
        CREATE TABLE IF NOT EXISTS multipath(
            id          INTEGER PRIMARY KEY,
            target      TEXT NOT NULL,
            ts          REAL NOT NULL,
            result_json TEXT NOT NULL
        )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_multipath_ts ON multipath(ts)")


def _v8_destination_and_limit(c: sqlite3.Connection) -> None:
    """``runs.target_ip TEXT`` and ``runs.max_hops INTEGER`` (NULL for every existing row).

    Stored per run because both can change between runs: DNS may give another address, and
    the limit is a setting.
    """
    c.execute("ALTER TABLE runs ADD COLUMN target_ip TEXT")
    c.execute("ALTER TABLE runs ADD COLUMN max_hops INTEGER")


MIGRATIONS: list[tuple[int, str, Migration]] = [
    (1, "baseline (PathViz 1.0 schema)", _v1_baseline),
    (2, "hops table with per-probe statistics", _v2_hop_stats),
    (3, "runs.flow_id", _v3_flow_id),
    (4, "events table", _v4_events),
    (5, "ip_cache table (ASN lookups)", _v5_ip_cache),
    (6, "runs.engine", _v6_engine),
    (7, "multipath table (Multipath Explorer)", _v7_multipath),
    (8, "runs.target_ip and runs.max_hops", _v8_destination_and_limit),
]
LATEST: int = MIGRATIONS[-1][0]


def current_version(c: sqlite3.Connection) -> int:
    """The schema version stored in the file (0 for new and 1.0 files)."""
    return int(c.execute("PRAGMA user_version").fetchone()[0])


def migrate(c: sqlite3.Connection) -> int:
    """Bring the database behind ``c`` up to :data:`LATEST`; return the version reached."""
    if current_version(c) >= LATEST:
        return current_version(c)
    saved, c.isolation_level = c.isolation_level, None      # we issue BEGIN/COMMIT ourselves
    try:
        c.execute("BEGIN IMMEDIATE")
        try:
            version = current_version(c)                    # re-read: another thread may have migrated
            for number, _name, step in MIGRATIONS:
                if number > version:
                    step(c)
                    c.execute(f"PRAGMA user_version = {number}")   # PRAGMA cannot take a bound parameter
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
    finally:
        c.isolation_level = saved
    return current_version(c)
