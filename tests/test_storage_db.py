"""Tests for store.py against a throwaway SQLite file (never the real pathviz.db)."""
import sqlite3
from pathlib import Path
from typing import Iterator

import pytest

from storage import db as store


@pytest.fixture()
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    path = str(tmp_path / "sub" / "t.db")          # also proves the parent dir is created
    monkeypatch.setattr(store, "DB", path)
    yield path


def _plan(path: str, sql: str, args: tuple) -> str:
    with sqlite3.connect(path) as c:
        return " | ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + sql, args))


def test_roundtrip_save_get_history_prev_targets(db: str) -> None:
    h = [{"ttl": 1, "ip": "10.0.0.1", "rtt": 1.5}]
    a, b, c = store.save("a.com", h), store.save("a.com", h), store.save("b.com", h)
    assert store.get(a)["hops"] == h and store.get(999) is None
    assert [r["id"] for r in store.history("a.com")] == [a, b]      # oldest first
    assert store.prev("a.com", b)["id"] == a and store.prev("a.com", a) is None
    assert store.targets() == ["a.com", "b.com"] and c


def test_history_limit_returns_latest_runs_oldest_first(db: str) -> None:
    ids = [store.save("a.com", []) for _ in range(5)]
    assert [r["id"] for r in store.history("a.com", limit=2)] == ids[-2:]


def test_index_on_target_ts_exists(db: str) -> None:
    store.targets()
    with sqlite3.connect(db) as c:
        cols = [r[2] for r in c.execute("PRAGMA index_info(idx_runs_target_ts)")]
    assert cols == ["target", "ts"]


def test_index_is_added_to_a_pre_existing_database(db: str) -> None:
    Path(db).parent.mkdir(parents=True)
    with sqlite3.connect(db) as c:     # schema exactly as shipped in PathViz 1.0, no index
        c.execute("CREATE TABLE runs(id INTEGER PRIMARY KEY, target TEXT, ts REAL, hops TEXT)")
        c.execute("INSERT INTO runs(target,ts,hops) VALUES('a.com',1.0,'[]')")
    assert store.history("a.com")[0]["ts"] == 1.0                  # old data preserved
    with sqlite3.connect(db) as c:
        assert c.execute("SELECT 1 FROM sqlite_master WHERE name='idx_runs_target_ts'").fetchone()


def test_history_query_uses_the_index_without_sorting(db: str) -> None:
    store.targets()
    plan = _plan(db, "SELECT * FROM runs WHERE target=? ORDER BY ts DESC LIMIT ?", ("a.com", 5))
    assert "idx_runs_target_ts" in plan and "TEMP B-TREE" not in plan


def test_connection_is_closed_after_use(db: str, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[sqlite3.Connection] = []
    real = sqlite3.connect
    monkeypatch.setattr(store.sqlite3, "connect", lambda *a, **k: opened.append(real(*a, **k)) or opened[-1])
    store.targets()
    with pytest.raises(sqlite3.ProgrammingError):
        opened[0].execute("SELECT 1")


def test_flow_id_is_stored_and_read_back_on_get_history_and_prev(db: str) -> None:
    h = [{"ttl": 1, "ip": "10.0.0.1", "rtt": 1.5}]
    a, b = store.save("a.com", h, flow_id=0), store.save("a.com", h, flow_id=7)
    assert store.get(a)["flow_id"] == 0            # 0 is a real flow id, not "missing"
    assert [r["flow_id"] for r in store.history("a.com")] == [0, 7]
    assert store.prev("a.com", b)["flow_id"] == 0


def test_flow_id_defaults_to_none_for_runs_without_flow_control(db: str) -> None:
    rid = store.save("a.com", [{"ttl": 1, "ip": "10.0.0.1", "rtt": 1.5}])
    assert store.get(rid)["flow_id"] is None


def test_pre_flow_id_database_is_upgraded_and_old_runs_read_back_with_none(db: str) -> None:
    Path(db).parent.mkdir(parents=True)
    with sqlite3.connect(db) as c:                 # a v2 file: has hops table, no flow_id column
        c.execute("CREATE TABLE runs(id INTEGER PRIMARY KEY, target TEXT, ts REAL, hops TEXT)")
        c.execute("INSERT INTO runs(target,ts,hops) VALUES('a.com',1.0,'[{\"ttl\":1,\"ip\":\"1.1.1.1\",\"rtt\":3.0}]')")
    old = store.history("a.com")[0]
    assert old["flow_id"] is None and old["hops"][0]["ip"] == "1.1.1.1"
    assert store.get(store.save("a.com", [], flow_id=2))["flow_id"] == 2


def test_events_roundtrip_newest_first_and_per_target(db: str) -> None:
    a, b = store.save("a.com", []), store.save("b.com", [])
    assert store.save_events(a, [{"kind": "anomaly", "ttl": 3, "message": "slow", "detail": {"z": 4.2}},
                                 {"kind": "route_change", "message": "path"}]) == 2
    assert store.save_events(b, [{"kind": "bottleneck", "ttl": 5, "message": "step"}]) == 1
    everything = store.events()
    assert [e["kind"] for e in everything] == ["bottleneck", "route_change", "anomaly"]   # newest first
    only_a = store.events("a.com")
    assert [e["kind"] for e in only_a] == ["route_change", "anomaly"]
    assert only_a[1]["detail"] == {"z": 4.2} and only_a[1]["ttl"] == 3 and only_a[0]["ttl"] is None
    assert only_a[0]["detail"] is None and only_a[0]["target"] == "a.com" and only_a[0]["run_id"] == a
    assert [e["kind"] for e in store.run_events(a)] == ["anomaly", "route_change"]       # insertion order


def test_events_limit_and_unknown_run(db: str) -> None:
    a = store.save("a.com", [])
    store.save_events(a, [{"kind": "anomaly", "message": str(i)} for i in range(5)])
    assert len(store.events(limit=2)) == 2
    assert store.save_events(999, [{"kind": "anomaly", "message": "x"}]) == 0
    assert store.save_events(a, []) == 0
    assert store.events("nobody.com") == []


# ------------------------------------------------------------------ runs.engine
@pytest.mark.parametrize("engine", ["scapy", "fallback", None])
def test_engine_roundtrips_through_save_get_and_history(db: str, engine: str | None) -> None:
    rid = store.save("a.com", [{"ttl": 1, "ip": "10.0.0.1", "rtt": 1.5}], engine=engine)
    assert store.get(rid)["engine"] == engine
    assert store.history("a.com")[0]["engine"] == engine
    assert store.prev("a.com", rid + 1) is not None and store.prev("a.com", rid + 1)["engine"] == engine


def test_save_without_engine_stores_null(db: str) -> None:
    assert store.get(store.save("a.com", []))["engine"] is None


def test_rows_saved_before_v6_read_back_with_engine_none(db: str) -> None:
    Path(db).parent.mkdir(parents=True)
    with sqlite3.connect(db) as c:     # a PathViz 1.0 file: no engine column yet
        c.execute("CREATE TABLE runs(id INTEGER PRIMARY KEY, target TEXT, ts REAL, hops TEXT)")
        c.execute("INSERT INTO runs(target,ts,hops) VALUES('a.com',1.0,'[]')")
    old = store.history("a.com")[0]
    assert old["engine"] is None and old["flow_id"] is None
    new = store.save("a.com", [], flow_id=0, engine="scapy")
    assert store.get(new)["engine"] == "scapy"
    assert store.history("a.com")[0]["engine"] is None      # the old row is untouched


# ------------------------------------------------------------------ runs.target_ip / runs.max_hops
def test_destination_and_limit_roundtrip_and_are_none_for_a_v7_row(db: str) -> None:
    old = store.save("a.com", [])
    with sqlite3.connect(db) as c:     # back to schema v7, as an existing pathviz.db is
        c.execute("ALTER TABLE runs DROP COLUMN target_ip")
        c.execute("ALTER TABLE runs DROP COLUMN max_hops")
        c.execute("PRAGMA user_version = 7")
    new = store.save("a.com", [], target_ip="192.0.2.1", max_hops=30)
    assert (store.get(old)["target_ip"], store.get(old)["max_hops"]) == (None, None)
    assert (store.get(new)["target_ip"], store.get(new)["max_hops"]) == ("192.0.2.1", 30)
