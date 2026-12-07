"""The AS-path and aggregated-graph endpoints. DNS is faked; runs are saved straight into a temp DB."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import app as app_module
from intel import asn
from storage import db as store

ANSWERS = {
    "1.0.0.5.origin.asn.cymru.com": ["100 | 5.0.0.0/24 | US | arin | 2000-01-01"],
    "2.0.0.5.origin.asn.cymru.com": ["100 | 5.0.0.0/24 | US | arin | 2000-01-01"],
    "8.8.8.8.origin.asn.cymru.com": ["15169 | 8.8.8.0/24 | US | arin | 1992-12-01"],
    "1.0.0.6.origin.asn.cymru.com": ["200 | 6.0.0.0/24 | US | arin | 2000-01-01"],
    "AS100.asn.cymru.com": ["100 | US | arin | 2000-01-01 | EXAMPLE-ISP, US"],
    "AS200.asn.cymru.com": ["200 | US | arin | 2000-01-01 | OTHER-NET, US"],
    "AS15169.asn.cymru.com": ["15169 | US | arin | 2000-03-30 | GOOGLE, US"],
}


class Dns:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.fail = False

    def __call__(self, name: str, timeout: float) -> list[str]:
        self.calls.append(name)
        if self.fail:
            raise asn.DnsFailure("offline")
        return ANSWERS.get(name, [])


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(asn, "_name_cache", {})
    dns = Dns()
    monkeypatch.setattr(asn, "query_txt", dns)
    app_module.monitors.clear()
    c = app_module.app.test_client()
    c.dns = dns  # type: ignore[attr-defined]
    return c


def save(ips: list[str | None], rtts: list[float | None], flow_id: int | None = 0, target: str = "t.com") -> int:
    return store.save(target, [{"ttl": i, "ip": ip, "rtt": r} for i, (ip, r) in enumerate(zip(ips, rtts), 1)], flow_id)


ROUTE_A = ["10.0.0.1", "5.0.0.1", "5.0.0.2", "8.8.8.8"]
ROUTE_B = ["10.0.0.1", "6.0.0.1", "8.8.8.8"]


def test_aspath_returns_one_block_per_as(client) -> None:
    rid = save(ROUTE_A, [1.0, 10.0, 12.0, 30.0])
    body = client.get(f"/api/run/{rid}/aspath").get_json()
    assert body["id"] == rid and body["target"] == "t.com"
    assert [b["label"] for b in body["blocks"]] == ["Private network", "AS100 EXAMPLE-ISP, US", "AS15169 GOOGLE, US"]
    isp = body["blocks"][1]
    assert (isp["entry_ttl"], isp["exit_ttl"], isp["hop_count"], isp["latency_delta"]) == (2, 3, 2, 11.0)


def test_aspath_unknown_run_is_404(client) -> None:
    assert client.get("/api/run/999/aspath").status_code == 404


def test_the_main_run_view_never_does_dns(client, monkeypatch: pytest.MonkeyPatch) -> None:
    from intel import geo
    monkeypatch.setattr(geo, "geo_cache", {"8.8.8.8": {"country": "US", "isp": "Google"}})
    monkeypatch.setattr(geo.urllib.request, "urlopen", lambda *a, **k: pytest.fail("network"))
    rid = save(["10.0.0.1", "8.8.8.8"], [1.0, 9.0])
    assert client.get(f"/api/run/{rid}").status_code == 200
    assert client.dns.calls == []


def test_aspath_survives_an_offline_resolver(client) -> None:
    client.dns.fail = True
    rid = save(ROUTE_A, [1.0, 10.0, 12.0, 30.0])
    r = client.get(f"/api/run/{rid}/aspath")
    assert r.status_code == 200
    assert [b["kind"] for b in r.get_json()["blocks"]] == ["private", "unknown"]   # 3 public hops merge


def test_aspath_is_cached_between_requests(client) -> None:
    rid = save(ROUTE_A, [1.0, 10.0, 12.0, 30.0])
    client.get(f"/api/run/{rid}/aspath")
    n = len(client.dns.calls)
    assert n > 0
    client.get(f"/api/run/{rid}/aspath")
    assert len(client.dns.calls) == n


def test_graph_at_as_level_has_frequency_and_median_latency(client) -> None:
    for ips, rtts in [(ROUTE_A, [1, 10, 12, 30]), (ROUTE_A, [1, 11, 13, 32]), (ROUTE_B, [1, 8, 25])]:
        save(ips, rtts)
    g = client.get("/api/graph/t.com").get_json()
    assert (g["level"], g["n_runs"]) == ("as", 3)
    by = {(e["source"], e["target"]): e for e in g["edges"]}
    assert by[("private", "AS100")]["frequency"] == pytest.approx(2 / 3)
    assert by[("private", "AS200")]["count"] == 1
    assert by[("AS100", "AS15169")]["median_rtt"] == 31.0           # exit RTT of AS15169: 30 and 32
    assert {n["label"] for n in g["nodes"]} >= {"You", "Private network", "AS100 EXAMPLE-ISP, US"}


def test_graph_at_hop_level_needs_no_dns(client) -> None:
    save(ROUTE_A, [1, 10, 12, 30])
    save(ROUTE_B, [1, 8, 25])
    g = client.get("/api/graph/t.com?level=hop").get_json()
    assert g["level"] == "hop" and client.dns.calls == []
    assert {n["id"] for n in g["nodes"]} >= {"1|10.0.0.1", "2|5.0.0.1", "2|6.0.0.1"}


def test_graph_only_uses_runs_of_the_newest_flow_id_and_honours_runs_limit(client) -> None:
    save(ROUTE_B, [1, 8, 25], flow_id=1)
    save(ROUTE_A, [1, 10, 12, 30], flow_id=2)
    save(ROUTE_A, [1, 10, 12, 30], flow_id=2)
    assert client.get("/api/graph/t.com").get_json()["n_runs"] == 2
    assert client.get("/api/graph/t.com?runs=1").get_json()["n_runs"] == 1
    assert client.get("/api/graph/t.com?runs=0").get_json()["n_runs"] == 1       # clamped to >= 1


def test_graph_of_an_unknown_target_is_empty_not_an_error(client) -> None:
    assert client.get("/api/graph/never.seen").get_json()["nodes"] == []


@pytest.mark.parametrize("url", ["/api/graph/t.com?level=bogus", "/api/graph/-flag"])
def test_graph_rejects_bad_input(client, url: str) -> None:
    assert client.get(url).status_code == 400
