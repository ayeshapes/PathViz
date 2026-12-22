"""Smoke tests for the Flask routes. Tracing and geo-lookup are stubbed: no network, no subprocess."""
from pathlib import Path
from typing import Iterator

import pytest

import app as app_module
from intel import geo as geo_module
from storage import db as store

HOPS = [{"ttl": 1, "ip": "10.0.0.1", "rtt": 2.0}, {"ttl": 2, "ip": "8.8.8.8", "rtt": 9.0}]


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    traced: list[tuple] = []
    monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops: traced.append((t, max_hops)) or HOPS)
    monkeypatch.setattr(geo_module.urllib.request, "urlopen",
                        lambda *a, **k: pytest.fail("live network call attempted"))
    monkeypatch.setattr(geo_module, "geo_cache", {"8.8.8.8": {"country": "US", "isp": "Google"}})
    app_module.monitors.clear()
    c = app_module.app.test_client()
    c.traced = traced  # type: ignore[attr-defined]
    return c


def test_index_serves_the_ui(client) -> None:
    r = client.get("/")
    assert r.status_code == 200 and b"PATHVIZ" in r.data
    r.close()


def test_trace_stores_and_returns_enriched_run(client) -> None:
    r = client.post("/api/trace", json={"target": "example.com"})
    body = r.get_json()
    assert r.status_code == 200 and client.traced == [("example.com", 30)]
    assert body["hops"][1]["geo"]["country"] == "US" and body["hops"][0]["geo"]["country"] == "Private"
    assert client.get(f"/api/run/{body['id']}").status_code == 200
    assert client.get("/api/run/9999").status_code == 404


def test_second_trace_reports_no_changes_when_identical(client) -> None:
    client.post("/api/trace", json={"target": "example.com"})
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert body["changes"] == [] and body["spikes"] == []
    hist = client.get("/api/history/example.com").get_json()
    assert [h["changed"] for h in hist] == [False, False]
    assert client.get("/api/targets").get_json()["targets"] == ["example.com"]


@pytest.mark.parametrize("bad", ["", "-flag", "a b", "x;rm -rf /"])
def test_invalid_target_is_rejected(client, bad: str) -> None:
    assert client.post("/api/trace", json={"target": bad}).status_code == 400
    assert client.traced == []


def test_monitor_start_and_stop(client) -> None:
    assert client.post("/api/monitor", json={"target": "example.com", "minutes": 2}).status_code == 200
    assert client.get("/api/targets").get_json()["monitoring"] == {"example.com": 120}
    client.delete("/api/monitor/example.com")
    assert client.get("/api/targets").get_json()["monitoring"] == {}


def test_trace_stores_the_flow_id_reported_by_the_engine(client, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.runner import TracedHops
    hops = TracedHops(HOPS)
    hops.flow_id = 5
    monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops: hops)
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert body["flow_id"] == 5 and store.get(body["id"])["flow_id"] == 5


def test_trace_from_a_plain_list_stores_no_flow_id(client) -> None:
    """The OS tracert (and the stub above) cannot control a flow: stored as NULL, not 0."""
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert body["flow_id"] is None and store.get(body["id"])["flow_id"] is None


# ------------------------------------------------------------------ hop labels in the API
def _stub_trace(monkeypatch: pytest.MonkeyPatch, losses: list[float], flow_id: int | None = None) -> None:
    from engine.runner import TracedHops
    # like a real Scapy hop: 3 probes, so ``sent`` is set and storage keeps the statistics
    hops = TracedHops({"ttl": i, "ip": f"10.0.0.{i}", "rtt": 5.0, "loss_pct": x,
                       "sent": 3, "received": round(3 * (1 - x / 100))}
                      for i, x in enumerate(losses, start=1))
    hops.flow_id = flow_id
    monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops: hops)


def test_hops_carry_a_label_and_a_tooltip_text(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_trace(monkeypatch, [0, 67, 0])
    hops = client.post("/api/trace", json={"target": "example.com"}).get_json()["hops"]
    assert [h["label"] for h in hops] == ["normal", "rate_limited", "normal"]
    assert "rate-limit" in hops[1]["label_reason"] and all(h["label_reason"] for h in hops)


def test_a_problem_must_repeat_before_it_is_shown(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_trace(monkeypatch, [0, 67, 0])
    client.post("/api/trace", json={"target": "example.com"})
    _stub_trace(monkeypatch, [0, 0, 0])
    second = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert second["hops"][1]["label"] == "normal"          # seen in 1 of the last 2 traces
    assert "1 of the last 2" in second["hops"][1]["label_reason"]
    _stub_trace(monkeypatch, [0, 67, 0])
    third = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert third["hops"][1]["label"] == "rate_limited"      # 2 of the last 3


def test_opening_an_old_run_only_uses_runs_before_it(client, monkeypatch: pytest.MonkeyPatch) -> None:
    ids = []
    for losses in ([0, 67, 0], [0, 67, 0], [0, 0, 0]):
        _stub_trace(monkeypatch, losses)
        ids.append(client.post("/api/trace", json={"target": "example.com"}).get_json()["id"])
    assert client.get(f"/api/run/{ids[1]}").get_json()["hops"][1]["label"] == "rate_limited"
    assert client.get(f"/api/run/{ids[0]}").get_json()["hops"][1]["label"] == "rate_limited"   # alone: 1 of 1


def test_runs_with_another_flow_id_are_not_mixed_in(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_trace(monkeypatch, [0, 67, 0], flow_id=1)
    client.post("/api/trace", json={"target": "example.com"})
    _stub_trace(monkeypatch, [0, 67, 0], flow_id=2)
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    # the flow-1 run is ignored: a window of one trace, so no "seen in n of the last m" suffix
    assert body["hops"][1]["label"] == "rate_limited" and "seen in" not in body["hops"][1]["label_reason"]


def test_legacy_hops_without_statistics_still_get_a_label(client) -> None:
    hops = client.post("/api/trace", json={"target": "example.com"}).get_json()["hops"]
    assert [h["label"] for h in hops] == ["normal", "normal"]


# ------------------------------------------------------------------ analysis in the API
def _stub_route(monkeypatch: pytest.MonkeyPatch, ips: list[str | None], rtts: list[float | None] | None = None) -> None:
    rtts = rtts or [float(i) for i in range(1, len(ips) + 1)]
    hops = [{"ttl": i, "ip": ip, "rtt": r} for i, (ip, r) in enumerate(zip(ips, rtts), start=1)]
    monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops: list(hops))


def test_view_carries_stability_route_diff_bottleneck_and_detectors(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_route(monkeypatch, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
    for _ in range(3):
        body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert body["stability"]["score"] == 1.0 and body["stability"]["n_runs"] == 3
    assert body["stability"]["modal_path"] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert body["route_diff"] == [] and body["bottleneck"] is None and body["events"] == []
    assert set(body["hops"][0]["detectors"]) == {"mad", "zscore", "ratio"}


def test_a_route_change_is_stored_as_an_event_and_shown_by_the_api(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_route(monkeypatch, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
    client.post("/api/trace", json={"target": "example.com"})
    _stub_route(monkeypatch, ["10.0.0.1", "10.0.0.9", "10.0.0.2", "10.0.0.3"])     # one inserted hop
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert [o["kind"] for o in body["route_diff"]] == ["inserted"]
    assert [e["kind"] for e in body["events"]] == ["route_change"] and "10.0.0.9" in body["events"][0]["message"]
    assert body["stability"]["score"] == 0.5
    feed = client.get("/api/events/example.com").get_json()
    assert [e["kind"] for e in feed] == ["route_change"] and feed[0]["target"] == "example.com"
    assert client.get("/api/events").get_json() == feed
    assert client.get("/api/events/other.com").get_json() == []
    # opening the first run later shows no event: it had none
    assert client.get(f"/api/run/{body['id'] - 1}").get_json()["events"] == []


def test_a_bottleneck_event_is_stored_once(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_route(monkeypatch, ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"], [1, 2, 3, 80, 82])
    first = client.post("/api/trace", json={"target": "example.com"}).get_json()
    second = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert [e["kind"] for e in first["events"]] == ["bottleneck"] and second["events"] == []
    assert second["bottleneck"]["ttl"] == 4
    assert len(client.get("/api/events/example.com").get_json()) == 1


def test_events_endpoint_validates_the_target_and_the_limit(client, monkeypatch: pytest.MonkeyPatch) -> None:
    assert client.get("/api/events/-flag").status_code == 400
    _stub_route(monkeypatch, ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"], [1, 2, 3, 80, 82])
    client.post("/api/trace", json={"target": "example.com"})
    assert len(client.get("/api/events?limit=0").get_json()) == 1      # clamped to at least 1


def test_a_failing_analysis_never_loses_the_trace(client, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a, **k):
        raise RuntimeError("analysis bug")
    monkeypatch.setattr(app_module, "detect_events", boom)
    r = client.post("/api/trace", json={"target": "example.com"})
    assert r.status_code == 200 and store.get(r.get_json()["id"]) is not None
    assert client.get("/api/events").get_json() == []


def test_runs_of_another_flow_do_not_create_route_change_events(client, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.runner import TracedHops
    for flow, ips in ((1, ["10.0.0.1", "10.0.0.2"]), (2, ["10.0.0.1", "10.0.0.7"])):
        hops = TracedHops({"ttl": i, "ip": ip, "rtt": 1.0} for i, ip in enumerate(ips, start=1))
        hops.flow_id = flow
        monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops, h=hops: h)
        body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert body["events"] == [] and body["stability"]["n_runs"] == 1


# ------------------------------------------------------------------ engine in the API
@pytest.mark.parametrize("engine", ["scapy", "fallback"])
def test_view_reports_the_engine_that_produced_the_run(client, monkeypatch: pytest.MonkeyPatch, engine: str) -> None:
    from engine.runner import TracedHops
    hops = TracedHops(HOPS)
    hops.engine = engine
    monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops: hops)
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert body["engine"] == engine and store.get(body["id"])["engine"] == engine
    assert client.get(f"/api/run/{body['id']}").get_json()["engine"] == engine


def test_view_engine_is_null_for_a_plain_list_and_old_fields_remain(client) -> None:
    """A stub that returns a bare list has no ``.engine``: unknown, not a guess."""
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert body["engine"] is None
    assert {"id", "target", "ts", "flow_id", "hops", "stability", "route_diff", "bottleneck",
            "events", "changes", "spikes"} <= set(body)          # nothing removed


# ------------------------------------------------------------------ engine badge in the UI
def test_both_uis_carry_the_same_engine_badge() -> None:
    root = Path(__file__).resolve().parent.parent
    pages = [(root / p).read_text(encoding="utf-8") for p in ("static/index.html", "vercel/public/index.html")]
    for html in pages:
        assert "Scapy engine" in html and "OS tracert" in html and '"unknown"' in html
        assert "drawEngine(d.engine)" in html and ".eng-scapy" in html and ".eng-fallback" in html
    assert pages[0] == pages[1]          # the Vercel copy must stay identical


# ------------------------------------------------------------------ /healthz and /api/engine
def _engine_settings(monkeypatch: pytest.MonkeyPatch, engine: str = "auto") -> None:
    import config
    monkeypatch.setattr(app_module, "settings", config.load({"PATHVIZ_ENGINE": engine}))


def _fake_privileges(monkeypatch: pytest.MonkeyPatch, error: BaseException | None) -> None:
    import engine.probe as probe

    def fake() -> None:
        if error:
            raise error
    monkeypatch.setattr(probe, "check_privileges", fake)


def test_healthz_ok_when_the_database_opens(client) -> None:
    r = client.get("/healthz")
    assert r.status_code == 200 and r.get_json() == {"ok": True}


def test_healthz_is_503_when_the_database_fails(client, monkeypatch: pytest.MonkeyPatch) -> None:
    import sqlite3

    def boom() -> None:
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(store, "ping", boom)
    r = client.get("/healthz")
    assert r.status_code == 503 and r.get_json() == {"ok": False}


def test_healthz_is_503_for_a_real_unopenable_path(client, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "blocker").write_text("a file, not a directory")
    monkeypatch.setattr(store, "DB", str(tmp_path / "blocker" / "x.db"))     # parent is a file
    assert client.get("/healthz").status_code == 503


def test_engine_privileged(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _engine_settings(monkeypatch)
    _fake_privileges(monkeypatch, None)
    body = client.get("/api/engine").get_json()
    assert body["configured"] == "auto" and body["raw_sockets"] is True and body["effective"] == "scapy"
    assert body["detail"]


def test_engine_unprivileged_falls_back_in_auto_mode(client, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.errors import PrivilegeError
    _engine_settings(monkeypatch)
    _fake_privileges(monkeypatch, PrivilegeError("Raw sockets need elevated rights"))
    body = client.get("/api/engine").get_json()
    assert body["raw_sockets"] is False and body["effective"] == "fallback"
    assert "elevated rights" in body["detail"]


def test_engine_scapy_missing(client, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    _engine_settings(monkeypatch)
    monkeypatch.setitem(sys.modules, "engine.probe", None)       # `from engine.probe import ...` -> ImportError
    body = client.get("/api/engine").get_json()
    assert body["raw_sockets"] is False and body["effective"] == "fallback"
    assert "Scapy is not installed" in body["detail"]


def test_engine_import_error_raised_by_the_check_itself(client, monkeypatch: pytest.MonkeyPatch) -> None:
    _engine_settings(monkeypatch)
    _fake_privileges(monkeypatch, ImportError("No module named 'scapy'"))
    assert client.get("/api/engine").get_json()["effective"] == "fallback"


def test_engine_forced_modes(client, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.errors import PrivilegeError
    _fake_privileges(monkeypatch, None)
    _engine_settings(monkeypatch, "fallback")
    body = client.get("/api/engine").get_json()
    assert body["configured"] == "fallback" and body["raw_sockets"] is True and body["effective"] == "fallback"
    _fake_privileges(monkeypatch, PrivilegeError("no rights"))
    _engine_settings(monkeypatch, "scapy")
    body = client.get("/api/engine").get_json()
    assert body["effective"] == "scapy" and "503" in body["detail"] and "no rights" in body["detail"]


def test_dockerfile_healthcheck_uses_urllib_not_curl() -> None:
    text = (Path(__file__).resolve().parent.parent / "Dockerfile").read_text(encoding="utf-8")
    code = [l for l in text.splitlines() if not l.lstrip().startswith("#")]      # ignore comments
    line = next(l for l in code if "urlopen" in l)
    assert any(l.startswith("HEALTHCHECK") for l in code) and "/healthz" in line
    assert not any("curl" in l for l in code)


# ------------------------------------------------------------------ destination IP and hop limit
@pytest.mark.parametrize("target_ip, reached", [("8.8.8.8", True), ("192.0.2.1", False), (None, None)])
def test_run_reports_destination_ip_hop_limit_and_whether_it_was_reached(client, monkeypatch, target_ip, reached) -> None:
    from engine.runner import TracedHops
    hops = TracedHops(HOPS)
    hops.target_ip = target_ip
    monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops: hops)
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert (body["target_ip"], body["max_hops"], body["reached"]) == (target_ip, 30, reached)


def test_a_silent_last_hop_is_not_the_destination(client, monkeypatch) -> None:
    from engine.runner import TracedHops
    hops = TracedHops(HOPS + [{"ttl": 3, "ip": None, "rtt": None}])
    hops.target_ip = "192.0.2.1"
    monkeypatch.setattr(app_module, "run_trace", lambda t, max_hops: hops)
    assert client.post("/api/trace", json={"target": "example.com"}).get_json()["reached"] is False
