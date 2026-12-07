"""storage.migrations: the schema ladder, in particular v3 (runs.flow_id). In-memory SQLite only."""
from __future__ import annotations

import sqlite3

import pytest

from storage import migrations


@pytest.fixture()
def conn() -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    yield c
    c.close()


def _columns(c: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in c.execute(f"PRAGMA table_info({table})")]


def _make_v2(c: sqlite3.Connection) -> None:
    """A database exactly as PathViz stage 2 left it (schema v2) with one saved run."""
    migrations._v1_baseline(c)
    migrations._v2_hop_stats(c)
    c.execute("PRAGMA user_version = 2")
    c.execute("INSERT INTO runs(target, ts, hops) VALUES('a.com', 1.0, '[]')")
    c.execute("INSERT INTO hops(run_id, ttl, ip, rtt) VALUES(1, 1, '10.0.0.1', 2.5)")
    c.commit()


def test_new_database_reaches_the_latest_version_with_flow_id(conn: sqlite3.Connection) -> None:
    assert migrations.migrate(conn) == migrations.LATEST == 6
    assert "flow_id" in _columns(conn, "runs")


def test_v2_database_is_upgraded_without_touching_old_rows(conn: sqlite3.Connection) -> None:
    _make_v2(conn)
    assert "flow_id" not in _columns(conn, "runs")
    assert migrations.migrate(conn) == migrations.LATEST
    assert conn.execute("SELECT target, ts, flow_id FROM runs").fetchall() == [("a.com", 1.0, None)]
    assert conn.execute("SELECT ip, rtt FROM hops").fetchall() == [("10.0.0.1", 2.5)]


def test_old_runs_get_null_not_zero_because_zero_is_a_real_flow(conn: sqlite3.Connection) -> None:
    _make_v2(conn)
    migrations.migrate(conn)
    assert conn.execute("SELECT flow_id FROM runs").fetchone() == (None,)


def test_migrate_is_idempotent(conn: sqlite3.Connection) -> None:
    migrations.migrate(conn)
    assert migrations.migrate(conn) == migrations.LATEST          # a second call must not re-run ALTER TABLE


def test_a_pathviz_1_0_database_climbs_all_the_way(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE runs(id INTEGER PRIMARY KEY, target TEXT, ts REAL, hops TEXT)")
    conn.execute("INSERT INTO runs(target, ts, hops) VALUES('b.com', 2.0, '[]')")
    assert migrations.migrate(conn) == migrations.LATEST
    assert {"hops", "runs"} <= {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
    assert conn.execute("SELECT target FROM runs").fetchall() == [("b.com",)]


def test_v3_database_gets_the_events_table_and_keeps_its_runs(conn: sqlite3.Connection) -> None:
    _make_v2(conn)
    migrations._v3_flow_id(conn)
    conn.execute("PRAGMA user_version = 3")
    conn.commit()
    assert migrations.migrate(conn) == migrations.LATEST
    assert _columns(conn, "events") == ["id", "run_id", "target", "ts", "kind", "ttl", "message", "detail_json"]
    assert conn.execute("SELECT target FROM runs").fetchall() == [("a.com",)]


def test_events_are_deleted_with_their_run(conn: sqlite3.Connection) -> None:
    migrations.migrate(conn)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("INSERT INTO runs(id, target, ts, hops) VALUES(1, 'a.com', 1.0, '[]')")
    conn.execute("INSERT INTO events(run_id, target, ts, kind, message) VALUES(1, 'a.com', 1.0, 'anomaly', 'm')")
    conn.execute("DELETE FROM runs WHERE id = 1")
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone() == (0,)


# ------------------------------------------------------------------ v6: runs.engine
def test_v5_database_gets_a_nullable_engine_column_and_keeps_its_runs(conn: sqlite3.Connection) -> None:
    _make_v2(conn)
    for step in (migrations._v3_flow_id, migrations._v4_events, migrations._v5_ip_cache):
        step(conn)
    conn.execute("PRAGMA user_version = 5")
    conn.commit()
    assert "engine" not in _columns(conn, "runs")
    assert migrations.migrate(conn) == migrations.LATEST == 6
    assert "engine" in _columns(conn, "runs")
    # old rows are not rewritten: engine is NULL ("unknown"), never a guessed 'fallback'
    assert conn.execute("SELECT target, ts, engine FROM runs").fetchall() == [("a.com", 1.0, None)]
    assert conn.execute("SELECT ip, rtt FROM hops").fetchall() == [("10.0.0.1", 2.5)]


def test_new_database_has_the_engine_column(conn: sqlite3.Connection) -> None:
    migrations.migrate(conn)
    assert "engine" in _columns(conn, "runs")
