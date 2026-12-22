"""A trace in which nothing replied is reported as an error, not stored as a route."""
from __future__ import annotations

import dataclasses
from types import SimpleNamespace

import pytest

import app
from engine import fallback, runner, tracer
from engine.errors import TraceError

SILENT = [{"ttl": t, "ip": None, "rtt": None} for t in (1, 2, 3)]
HEARD = [{"ttl": 1, "ip": "192.0.2.1", "rtt": 1.0}]


def use(monkeypatch: pytest.MonkeyPatch, engine: str, scapy_hops: list, os_hops: list) -> None:
    monkeypatch.setattr(runner, "settings", dataclasses.replace(runner.settings, engine=engine))
    monkeypatch.setattr(tracer, "trace",
                        lambda *a, **k: SimpleNamespace(to_hops=lambda: scapy_hops, target_ip="192.0.2.1", flow_id=0))
    monkeypatch.setattr(fallback, "run_trace", lambda *a, **k: os_hops)


def test_auto_tries_the_os_tool_when_scapy_hears_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, "auto", SILENT, HEARD)
    hops = runner.run_trace("example.com")
    assert list(hops) == HEARD and hops.engine == "fallback" and hops.flow_id is None


@pytest.mark.parametrize("engine", ["auto", "scapy", "fallback"])
def test_total_silence_raises(monkeypatch: pytest.MonkeyPatch, engine: str) -> None:
    use(monkeypatch, engine, SILENT, SILENT)
    with pytest.raises(TraceError, match="No replies"):
        runner.run_trace("example.com")


def test_api_answers_503_with_the_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    def silent(*a: object, **k: object) -> None:
        raise TraceError("No replies from any of 20 hops")
    monkeypatch.setattr(app, "run_trace", silent)
    r = app.app.test_client().post("/api/trace", json={"target": "example.com"})
    assert r.status_code == 503 and "No replies" in r.get_json()["error"]


@pytest.mark.parametrize("ips, expected", [
    (["a", "b", "c"], None),
    ([None, "b", None, "d"], None),
    ([None, None, None, "d"], "Only the destination"),
    (["a", None, None, None], "after hop 1"),
    ([None, None], "No hop replied"),
])
def test_path_notice(ips: list, expected: str | None) -> None:
    note = app.path_notice([{"ttl": i + 1, "ip": ip} for i, ip in enumerate(ips)])
    assert note is None if expected is None else expected in note
