"""``GET /api/compare``: two stored runs aligned with analysis.align. No network, no tracing."""
from __future__ import annotations

from pathlib import Path

import pytest

import app as app_module
from storage import db as store


def hops(*ips: str | None) -> list[dict]:
    return [{"ttl": i + 1, "ip": ip, "rtt": None if ip is None else 10.0 + i} for i, ip in enumerate(ips)]


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    return app_module.app.test_client()


def compare(client, a: int, b: int):
    return client.get(f"/api/compare?a={a}&b={b}")


def test_identical_runs_have_no_changes(client) -> None:
    a = store.save("example.com", hops("10.0.0.1", "1.1.1.1", "8.8.8.8"))
    b = store.save("example.com", hops("10.0.0.1", "1.1.1.1", "8.8.8.8"))
    body = compare(client, a, b).get_json()
    assert body["summary"] == {"real_changes": 0, "total_cost": 0.0}
    assert [o["kind"] for o in body["ops"]] == ["same"] * 3
    assert body["ops"][1] == {"kind": "same", "cost": 0.0, "old": {"ttl": 2, "ip": "1.1.1.1", "rtt": 11.0},
                              "new": {"ttl": 2, "ip": "1.1.1.1", "rtt": 11.0}}
    assert body["a"]["id"] == a and body["b"]["id"] == b and body["target"] == "example.com"


def test_one_inserted_router_does_not_mark_later_hops_changed(client) -> None:
    a = store.save("example.com", hops("10.0.0.1", "1.1.1.1", "8.8.8.8"))
    b = store.save("example.com", hops("10.0.0.1", "9.9.9.9", "1.1.1.1", "8.8.8.8"))
    body = compare(client, a, b).get_json()
    assert [o["kind"] for o in body["ops"]] == ["same", "inserted", "same", "same"]
    assert body["summary"] == {"real_changes": 1, "total_cost": 1.0}
    ins = body["ops"][1]
    assert ins["old"] is None and ins["new"] == {"ttl": 2, "ip": "9.9.9.9", "rtt": 11.0} and ins["cost"] == 1.0
    assert body["ops"][2]["old"]["ttl"] == 2 and body["ops"][2]["new"]["ttl"] == 3   # same router, shifted TTL


def test_removed_router_has_no_new_side(client) -> None:
    a = store.save("example.com", hops("10.0.0.1", "9.9.9.9", "8.8.8.8"))
    b = store.save("example.com", hops("10.0.0.1", "8.8.8.8"))
    body = compare(client, a, b).get_json()
    assert [o["kind"] for o in body["ops"]] == ["same", "removed", "same"]
    assert body["ops"][1]["new"] is None and body["ops"][1]["old"]["ip"] == "9.9.9.9"


def test_silent_hop_is_a_cheap_change_not_a_real_one(client) -> None:
    a = store.save("example.com", hops("10.0.0.1", "1.1.1.1", "8.8.8.8"))
    b = store.save("example.com", hops("10.0.0.1", None, "8.8.8.8"))
    body = compare(client, a, b).get_json()
    assert body["ops"][1]["kind"] == "replaced" and body["ops"][1]["cost"] == 0.2
    assert body["ops"][1]["new"] == {"ttl": 2, "ip": None, "rtt": None}
    assert body["summary"] == {"real_changes": 0, "total_cost": 0.2}


def test_real_replacement_counts_as_a_change(client) -> None:
    a = store.save("example.com", hops("10.0.0.1", "1.1.1.1"))
    b = store.save("example.com", hops("10.0.0.1", "2.2.2.2"))
    assert compare(client, a, b).get_json()["summary"] == {"real_changes": 1, "total_cost": 1.0}


def test_different_targets_are_a_400(client) -> None:
    a = store.save("example.com", hops("10.0.0.1"))
    b = store.save("example.org", hops("10.0.0.1"))
    r = compare(client, a, b)
    assert r.status_code == 400 and "different targets" in r.get_json()["error"]


def test_unknown_run_is_404_on_either_side(client) -> None:
    a = store.save("example.com", hops("10.0.0.1"))
    assert compare(client, a, 9999).status_code == 404
    assert compare(client, 9999, a).status_code == 404


@pytest.mark.parametrize("qs", ["", "a=1", "b=1", "a=x&b=1", "a=1&b="])
def test_missing_or_bad_ids_are_a_400(client, qs: str) -> None:
    assert client.get(f"/api/compare?{qs}").status_code == 400


def test_page_has_compare_ui_in_both_copies() -> None:
    root = Path(__file__).resolve().parent.parent
    for page in ("static/index.html", "vercel/public/index.html"):
        html = (root / page).read_text(encoding="utf-8")
        for needle in ("Compare with…", "/api/compare?a=", 'id="cmp"', 'id="hist"', ".cmp .inserted"):
            assert needle in html, (page, needle)
