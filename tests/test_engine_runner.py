"""engine.runner: engine choice and how the flow id travels with the hops. No network."""
from __future__ import annotations

from typing import Any

import pytest

import config
from engine import fallback, runner, tracer
from engine.errors import PrivilegeError
from engine.probe import Mode, ProbeResult, ReplyKind
from engine.tracer import TraceResult

FALLBACK_HOPS = [{"ttl": 1, "ip": "10.0.0.1", "rtt": 1.0}]


def _result(flow_id: int) -> TraceResult:
    probe = ProbeResult(1, 0, "10.0.0.1", 1.0, ReplyKind.ECHO_REPLY)
    return TraceResult("x.test", "192.0.2.9", Mode.ICMP, 30, 1, 2.0, probes=[probe],
                       reached=True, flow_id=flow_id)


@pytest.fixture()
def use(monkeypatch: pytest.MonkeyPatch):
    """Install settings built from a dict, a fake ``tracer.trace`` and a fake OS tracer."""
    calls: dict[str, Any] = {}

    def install(env: dict[str, str], *, scapy: Any = None) -> dict[str, Any]:
        monkeypatch.setattr(runner, "settings", config.load(env))

        def fake_trace(target: str, **kw: Any) -> TraceResult:
            calls["trace"] = kw
            if isinstance(scapy, BaseException):
                raise scapy
            return _result(kw["flow_id"])

        monkeypatch.setattr(tracer, "trace", fake_trace)
        monkeypatch.setattr(fallback, "run_trace", lambda t, max_hops: calls.setdefault("os", FALLBACK_HOPS))
        return calls

    return install


def test_scapy_run_uses_the_configured_constant_flow_id(use) -> None:
    calls = use({"PATHVIZ_FLOW_ID": "7"})
    hops = runner.run_trace("x.test")
    assert calls["trace"]["flow_id"] == 7
    assert isinstance(hops, list) and hops.flow_id == 7 and hops.engine == "scapy"
    assert hops[0]["ip"] == "10.0.0.1"


def test_explicit_flow_id_overrides_the_setting_even_when_zero(use) -> None:
    calls = use({"PATHVIZ_FLOW_ID": "7"})
    assert runner.run_trace("x.test", flow_id=0).flow_id == 0 and calls["trace"]["flow_id"] == 0


def test_os_fallback_has_no_flow_id(use) -> None:
    use({"PATHVIZ_ENGINE": "fallback"})
    hops = runner.run_trace("x.test")
    assert hops == FALLBACK_HOPS and hops.flow_id is None and hops.engine == "fallback"


def test_privilege_error_falls_back_in_auto_mode_and_the_flow_id_is_unknown(use) -> None:
    use({}, scapy=PrivilegeError("need root"))
    hops = runner.run_trace("x.test")
    assert hops.engine == "fallback" and hops.flow_id is None


def test_privilege_error_propagates_when_scapy_is_forced(use) -> None:
    use({"PATHVIZ_ENGINE": "scapy"}, scapy=PrivilegeError("need root"))
    with pytest.raises(PrivilegeError):
        runner.run_trace("x.test")


def test_on_hop_is_passed_through_to_the_scapy_tracer(use) -> None:
    calls = use({})
    seen = lambda ttl, probes: None          # noqa: E731
    runner.run_trace("x.test", on_hop=seen)
    assert calls["trace"]["on_hop"] is seen


def test_on_hop_defaults_to_none(use) -> None:
    calls = use({})
    runner.run_trace("x.test")
    assert calls["trace"]["on_hop"] is None


def test_the_os_fallback_ignores_on_hop_and_never_calls_it(use) -> None:
    called: list[int] = []
    use({"PATHVIZ_ENGINE": "fallback"})      # fake OS tracer takes (target, max_hops) only: no on_hop leaks to it
    hops = runner.run_trace("x.test", on_hop=lambda ttl, probes: called.append(ttl))
    assert hops == FALLBACK_HOPS and called == []


def test_a_privilege_error_fallback_also_ignores_on_hop(use) -> None:
    called: list[int] = []
    use({}, scapy=PrivilegeError("need root"))
    hops = runner.run_trace("x.test", on_hop=lambda ttl, probes: called.append(ttl))
    assert hops.engine == "fallback" and called == []


def test_the_destination_ip_travels_with_the_hops_of_both_engines(use, monkeypatch: pytest.MonkeyPatch) -> None:
    use({})
    assert runner.run_trace("x.test").target_ip == "192.0.2.9"
    use({"PATHVIZ_ENGINE": "fallback"})
    assert runner.run_trace("x.test").target_ip is None            # the OS tool printed no address
    found = fallback.Hops(FALLBACK_HOPS)
    found.target_ip = "192.0.2.7"
    monkeypatch.setattr(fallback, "run_trace", lambda t, max_hops: found)
    assert runner.run_trace("x.test").target_ip == "192.0.2.7"
