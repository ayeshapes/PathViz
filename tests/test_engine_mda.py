"""engine.flows adaptive discovery (MDA-style): the stopping rule and ``run_adaptive`` on a fake network.

No sockets, no DNS: ``transport_factory`` and ``resolver`` are injected. The fake balancers pick
an interface from a stable function of (salt, ttl, flow id) (``random.Random`` seeded with a
string, which is deterministic across processes, unlike ``hash``), i.e. per-flow, uniform and
independent: exactly the model the stopping rule assumes.
"""
from __future__ import annotations

import json
import random
from typing import Any

import pytest

import config
from engine import flows
from engine.errors import PrivilegeError
from engine.flows import (confidence, discover_hop, failure_probability, probes_needed, run_adaptive,
                          run_flows)
from engine.probe import MAX_FLOW_ID, Flow, ProbeReply, ReplyKind

DEST = "192.0.2.9"


# --------------------------------------------------------------------------- fake network
class Net:
    """``hops`` maps TTL -> interfaces answering there; ``dest_ttl`` is where DEST answers.

    Records every probe in ``calls`` as ``(flow_id, ttl)`` and counts opened/closed transports.
    ``drop(flow_id, ttl, n)`` (optional) returns True to lose a probe; ``n`` counts calls so far.
    """

    def __init__(self, hops: dict[int, list[str]], dest_ttl: int, *, salt: str = "net",
                 drop: Any = None, end_kind: ReplyKind = ReplyKind.ECHO_REPLY) -> None:
        self.hops, self.dest_ttl, self.salt, self.drop, self.end_kind = hops, dest_ttl, salt, drop, end_kind
        self.calls: list[tuple[int, int]] = []
        self.opened = self.closed = 0

    def factory(self, flow: Flow) -> "_Session":
        self.opened += 1
        return _Session(self, flow)

    def answer(self, flow_id: int, ttl: int) -> ProbeReply | None:
        if ttl > self.dest_ttl:
            pytest.fail(f"probed TTL {ttl} beyond the destination at {self.dest_ttl}")
        if self.drop is not None and self.drop(flow_id, ttl, len(self.calls)):
            return None
        if ttl == self.dest_ttl:
            return ProbeReply(DEST, self.end_kind, 9.0)
        ifaces = self.hops.get(ttl)
        if not ifaces:
            return None                                              # a silent hop
        pick = random.Random(f"{self.salt}/{ttl}/{flow_id}").randrange(len(ifaces))
        return ProbeReply(ifaces[pick], ReplyKind.TTL_EXCEEDED, 1.0 + ttl)


class _Session:
    def __init__(self, net: Net, flow: Flow) -> None:
        self.net, self.flow = net, flow

    def __enter__(self) -> "_Session":
        return self

    def __exit__(self, *exc: object) -> None:
        self.net.closed += 1

    def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
        assert key == ttl and timeout > 0
        self.net.calls.append((self.flow.flow_id, ttl))
        return self.net.answer(self.flow.flow_id, ttl)


def go(net: Net, **kw: Any) -> flows.FlowReport:
    kw.setdefault("alpha", 0.05)
    kw.setdefault("max_probes", 300)
    return run_adaptive(DEST, transport_factory=net.factory, resolver=lambda _n: DEST, **kw)


def plain(dest_ttl: int = 4) -> Net:
    return Net({t: [f"10.0.{t}.1"] for t in range(1, dest_ttl)}, dest_ttl)


def balanced(width: int, at: int = 2, dest_ttl: int = 4, **kw: Any) -> Net:
    hops = {t: [f"10.0.{t}.1"] for t in range(1, dest_ttl)}
    hops[at] = [f"10.0.{at}.{i}" for i in range(1, width + 1)]
    return Net(hops, dest_ttl, **kw)


# --------------------------------------------------------------------------- the stopping rule
@pytest.mark.parametrize("k, n", [(1, 6), (2, 11), (3, 16), (4, 21)])
def test_probes_needed_matches_the_mda_table(k: int, n: int) -> None:
    assert probes_needed(k, 0.05) == n


def test_probes_needed_is_the_smallest_n_that_satisfies_the_inequality() -> None:
    for k in range(1, 12):
        for alpha in (0.5, 0.05, 0.01, 0.001):
            n = probes_needed(k, alpha)
            assert (k + 1) * (k / (k + 1)) ** n <= alpha
            assert (k + 1) * (k / (k + 1)) ** (n - 1) > alpha


def test_probes_needed_grows_with_k_and_with_a_smaller_alpha() -> None:
    assert [probes_needed(k) for k in range(1, 8)] == sorted(probes_needed(k) for k in range(1, 8))
    assert probes_needed(2, 0.01) > probes_needed(2, 0.05) > probes_needed(2, 0.5)


@pytest.mark.parametrize("alpha", [0, 1, -0.1, 1.5])
def test_probes_needed_rejects_alpha_outside_the_open_interval(alpha: float) -> None:
    with pytest.raises(ValueError, match="alpha"):
        probes_needed(1, alpha)


def test_failure_probability_and_confidence() -> None:
    assert failure_probability(1, 6) == pytest.approx(2 * 0.5 ** 6)
    assert confidence(1, 6) == pytest.approx(1 - 0.03125)
    assert failure_probability(1, 0) == 1.0                    # no probes: no confidence at all
    assert confidence(3, 16) > 0.95 and confidence(3, 15) < 0.95
    for bad in ((0, 5), (-1, 5), (2, -1)):
        with pytest.raises(ValueError):
            failure_probability(*bad)


def reply(ip: str) -> ProbeReply:
    return ProbeReply(ip, ReplyKind.TTL_EXCEEDED, 1.0)


def scripted(ips: list[str | None]):
    it = iter(ips)
    return lambda flow_id, ttl: (lambda ip: None if ip is None else reply(ip))(next(it))


def test_discover_hop_raises_the_target_when_a_new_interface_appears() -> None:
    # B shows up as the 3rd answer: k=2 -> 11 answers; C is the 11th answer: k=3 -> 16 answers.
    hop, obs = discover_hop(1, list(range(100)), scripted(["A", "A", "B"] + ["A"] * 7 + ["C"] + ["A"] * 20))
    assert hop.interfaces == ("A", "B", "C") and hop.replies == hop.probes_used == 16
    assert not hop.budget_exhausted and hop.confidence == pytest.approx(confidence(3, 16))
    assert [f for f, _ in obs] == list(range(16))               # fresh flow ids, in the given order


def test_discover_hop_with_one_interface_stops_at_n_1() -> None:
    hop, _ = discover_hop(5, list(range(100)), scripted(["A"] * 100))
    assert (hop.probes_used, hop.replies, hop.interfaces) == (6, 6, ("A",))


def test_discover_hop_counts_only_answers_towards_the_rule() -> None:
    hop, _ = discover_hop(1, list(range(100)), scripted([None, "A", None, "A", "A", "A", "A", "A"]))
    assert (hop.probes_used, hop.replies) == (8, 6)             # two lost probes: two more were needed
    assert hop.confidence == pytest.approx(confidence(1, 6))    # confidence is about answers, not sends


def test_discover_hop_gives_up_on_a_silent_hop_after_n_1_probes() -> None:
    hop, _ = discover_hop(3, list(range(300)), scripted([None] * 300))
    assert hop == flows.HopDiscovery(3, (), 6, 0, None, False)


def test_discover_hop_reports_the_budget_it_ran_out_of() -> None:
    hop, obs = discover_hop(1, [10, 11, 12], scripted(["A", "B", "A", "A"]))
    assert hop.probes_used == 3 and hop.budget_exhausted and len(obs) == 3
    assert hop.confidence == pytest.approx(confidence(2, 3)) and hop.confidence < 0.95


def test_a_budget_exactly_equal_to_the_need_is_not_exhausted() -> None:
    hop, _ = discover_hop(1, list(range(6)), scripted(["A"] * 6))
    assert hop.probes_used == 6 and not hop.budget_exhausted


# --------------------------------------------------------------------------- no balancer
def test_no_balancer_stops_fast_with_one_interface_per_hop() -> None:
    net = plain()
    report = go(net)
    assert [h.ttl for h in report.hops] == [1, 2, 3, 4]                 # nothing probed beyond the destination
    assert all(h.probes_used == h.replies == 6 for h in report.hops)     # n_1 each: 24 probes in all
    assert len(net.calls) == 24
    assert [h.interfaces for h in report.hops] == [("10.0.1.1",), ("10.0.2.1",), ("10.0.3.1",), (DEST,)]
    assert all(h.confidence == pytest.approx(1 - 2 * 0.5 ** 6) and not h.budget_exhausted for h in report.hops)
    assert report.load_balanced is False and report.divergences == [] and len(report.paths) == 1
    assert report.budget_exhausted is False and report.confidence == pytest.approx(0.96875)
    assert all(t.reached and t.stop_reason == "destination" for t in report.traces)


def test_every_hop_reuses_the_same_flow_ids_from_the_start_of_the_sequence() -> None:
    net = plain()
    go(net)
    per_hop = {t: [f for f, tt in net.calls if tt == t] for t in (1, 2, 3, 4)}
    assert len({tuple(v) for v in per_hop.values()}) == 1 and len(set(per_hop[1])) == 6
    assert all(0 <= f <= MAX_FLOW_ID for f in per_hop[1])


# --------------------------------------------------------------------------- balancers
def test_two_way_balancer_is_found_and_costs_n_2() -> None:
    net = balanced(2)
    report = go(net)
    hop = report.hops[1]
    assert set(hop.interfaces) == {"10.0.2.1", "10.0.2.2"}
    assert hop.replies == probes_needed(2) == 11 and hop.confidence == pytest.approx(confidence(2, 11))
    assert [h.probes_used for h in report.hops if h.ttl != 2] == [6, 6, 6]
    assert report.load_balanced and report.first_divergence_ttl == 2
    (seg,) = report.segments
    assert (seg.first_ttl, seg.last_ttl, seg.fork_ip, seg.join_ip) == (2, 2, "10.0.1.1", "10.0.3.1")


def test_four_way_balancer_is_found_and_costs_n_4() -> None:
    net = balanced(4)
    report = go(net)
    hop = report.hops[1]
    assert len(hop.interfaces) == 4 and hop.replies == probes_needed(4) == 21
    assert not hop.budget_exhausted and hop.confidence == pytest.approx(confidence(4, 21))
    assert hop.confidence > 0.95
    assert len(report.divergences[0].ips) == 4
    assert [h.probes_used for h in report.hops if h.ttl != 2] == [6, 6, 6]    # the others are not charged for it


@pytest.mark.parametrize("width", [2, 3, 4])
def test_probes_used_always_equals_the_rule_for_the_interfaces_found(width: int) -> None:
    for seed in range(25):
        hop = go(balanced(width), seed=seed).hops[1]
        assert hop.replies == probes_needed(len(hop.interfaces)) and not hop.budget_exhausted


@pytest.mark.parametrize("width, floor", [(2, 0.90), (3, 0.88), (4, 0.88)])
def test_the_balancer_is_fully_discovered_with_probability_about_one_minus_alpha(width: int, floor: float) -> None:
    """The point of the rule, checked by simulation over 200 fixed seeds (deterministic, no flakiness)."""
    complete = sum(len(go(balanced(width), seed=s).hops[1].interfaces) == width for s in range(200))
    assert complete / 200 >= floor


def test_nested_balancers_at_consecutive_hops_are_each_found() -> None:
    net = Net({1: ["r1"], 2: ["a1", "a2"], 3: ["b1", "b2", "b3"], 4: ["r4"]}, 5)
    report = go(net, seed=3)
    assert [len(h.interfaces) for h in report.hops] == [1, 2, 3, 1, 1]
    assert [h.replies for h in report.hops] == [6, 11, 16, 6, 6]
    assert len(report.segments) == 1 and (report.segments[0].first_ttl, report.segments[0].last_ttl) == (2, 3)


# --------------------------------------------------------------------------- budget
def test_budget_exhaustion_is_reported_per_hop_with_the_lower_confidence() -> None:
    net = balanced(4)
    report = go(net, max_probes=8)
    hop = report.hops[1]
    assert hop.budget_exhausted and hop.probes_used == 8 == hop.replies
    assert hop.confidence == pytest.approx(confidence(len(hop.interfaces), 8))
    assert hop.confidence < 0.95
    assert [h.budget_exhausted for h in report.hops] == [False, True, False, False]   # the budget is per hop
    assert report.budget_exhausted is True and report.confidence == pytest.approx(hop.confidence)


def test_a_budget_below_n_1_exhausts_every_hop_and_caps_the_probes() -> None:
    net = plain()
    report = go(net, max_probes=3)
    assert all(h.budget_exhausted and h.probes_used == 3 for h in report.hops) and len(net.calls) == 12


def test_the_budget_is_never_exceeded_whatever_the_network() -> None:
    net = Net({t: [f"x{t}.{i}" for i in range(40)] for t in range(1, 4)}, 4)    # far more interfaces than probes
    report = go(net, max_probes=30)
    assert all(h.probes_used <= 30 for h in report.hops) and report.budget_exhausted
    assert len({f for f, _ in net.calls}) <= 30                                  # at most max_probes distinct flow ids


# --------------------------------------------------------------------------- determinism
def test_same_seed_gives_the_same_probes_and_the_same_report() -> None:
    a, b = balanced(3), balanced(3)
    ra, rb = go(a, seed=42), go(b, seed=42)
    assert a.calls == b.calls and len(a.calls) > 0
    assert json.dumps(ra.to_dict(), sort_keys=True) == json.dumps(rb.to_dict(), sort_keys=True)


def test_default_seed_is_constant_and_another_seed_draws_other_flow_ids() -> None:
    a, b, c = balanced(2), balanced(2), balanced(2)
    go(a)
    go(b, seed=0)
    go(c, seed=1)
    assert a.calls == b.calls
    assert {f for f, _ in a.calls} != {f for f, _ in c.calls}


def test_a_different_seed_does_not_change_what_is_found_on_a_clear_topology() -> None:
    sets = {frozenset(go(balanced(2), seed=s).hops[1].interfaces) for s in (0, 5, 9)}
    assert sets == {frozenset({"10.0.2.1", "10.0.2.2"})}


# --------------------------------------------------------------------------- silence, loss, ends
def test_a_silent_hop_costs_n_1_probes_not_the_whole_budget() -> None:
    net = Net({1: ["r1"], 3: ["r3"]}, 4)                         # TTL 2 never answers
    report = go(net, max_probes=300)
    silent = report.hops[1]
    assert silent.interfaces == () and silent.probes_used == 6 and silent.confidence is None
    assert not silent.budget_exhausted and report.hops[2].interfaces == ("r3",)
    assert report.confidence == pytest.approx(0.96875)           # the silent hop makes no claim


def test_lost_probes_are_not_samples_so_more_are_sent() -> None:
    net = plain()
    net.drop = lambda flow_id, ttl, n: n <= 3                    # the first three probes of the run are lost (n counts from 1)
    hop = go(net).hops[0]
    assert hop.probes_used == 9 and hop.replies == 6 and hop.interfaces == ("10.0.1.1",)


def test_max_ttl_stops_a_trace_that_never_reaches_the_target() -> None:
    net = Net({1: ["r1"], 2: ["r2"], 3: ["r3"], 4: ["r4"], 5: ["r5"]}, 9)
    report = go(net, max_ttl=3)
    assert [h.ttl for h in report.hops] == [1, 2, 3] and all(not t.reached for t in report.traces)
    assert {t.stop_reason for t in report.traces} == {"max_ttl"}


def test_a_dead_end_ends_the_discovery() -> None:
    net = Net({1: ["r1"], 2: ["r2"]}, 3, end_kind=ReplyKind.UNREACHABLE)
    report = go(net)
    assert [h.ttl for h in report.hops] == [1, 2, 3]
    assert {t.stop_reason for t in report.traces} == {"unreachable"} and not any(t.reached for t in report.traces)


def test_one_transport_is_opened_and_closed_per_probe() -> None:
    net = balanced(2)
    go(net)
    assert net.opened == net.closed == len(net.calls) > 0


def test_each_probe_gets_a_flow_derived_from_its_flow_id() -> None:
    seen: list[Flow] = []
    net = plain()

    def factory(flow: Flow) -> _Session:
        seen.append(flow)
        return net.factory(flow)
    run_adaptive(DEST, 0.05, 300, transport_factory=factory, resolver=lambda _n: DEST, mode="udp")
    assert all(f.flow_tuple == Flow.create(f.mode, DEST, flow_id=f.flow_id).flow_tuple for f in seen)
    assert len({f.flow_tuple for f in seen}) == 6                # six distinct flows, reused at every hop


# --------------------------------------------------------------------------- report shape
def test_report_to_dict_is_json_serialisable_and_carries_the_new_fields() -> None:
    d = json.loads(json.dumps(go(balanced(2)).to_dict()))
    assert d["load_balanced"] is True and d["budget_exhausted"] is False and 0.9 < d["confidence"] <= 1
    assert d["hops"][1] == {"ttl": 2, "interfaces": d["hops"][1]["interfaces"], "probes_used": 11, "replies": 11,
                            "confidence": round(confidence(2, 11), 6), "budget_exhausted": False}
    assert len(d["hops"][1]["interfaces"]) == 2 and d["divergences"][0]["ttl"] == 2


def test_run_flows_reports_keep_working_and_just_have_no_hop_data() -> None:
    from tests.test_engine_flows import Recorder
    report = run_flows("example.test", 4, trace_fn=Recorder())
    assert report.hops == [] and report.budget_exhausted is False and report.confidence is None
    d = report.to_dict()
    assert d["hops"] == [] and d["load_balanced"] is True and d["first_divergence_ttl"] == 3
    assert {"flows", "paths", "divergences", "segments", "target", "target_ip"} <= set(d)   # nothing removed


# --------------------------------------------------------------------------- arguments and injection
@pytest.mark.parametrize("kw", [{"alpha": 0}, {"alpha": 1}, {"alpha": -1}, {"max_probes": 0},
                                {"max_probes": MAX_FLOW_ID + 2}, {"max_ttl": 0}, {"max_ttl": 256},
                                {"timeout": 0}, {"mode": "sctp"}])
def test_bad_arguments_are_rejected_before_anything_is_sent(kw: dict[str, Any]) -> None:
    net = plain()
    with pytest.raises(ValueError):
        go(net, **kw)
    assert net.opened == 0


def test_max_probes_may_use_every_flow_id() -> None:
    assert len(random.Random(0).sample(range(MAX_FLOW_ID + 1), MAX_FLOW_ID + 1)) == MAX_FLOW_ID + 1
    go(plain(), max_probes=MAX_FLOW_ID + 1)                      # accepted (no balancer: stops after 6 per hop)


def test_unresolvable_target_is_a_value_error() -> None:
    def nope(_name: str) -> str:
        raise OSError("no such host")
    with pytest.raises(ValueError, match="Cannot resolve"):
        run_adaptive("nope.invalid", 0.05, 10, transport_factory=plain().factory, resolver=nope)


def test_target_is_resolved_once() -> None:
    names: list[str] = []
    run_adaptive("example.test", 0.05, 300, transport_factory=plain().factory,
                 resolver=lambda n: names.append(n) or DEST)
    assert names == ["example.test"]


def test_alpha_and_budget_default_to_the_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(flows, "settings", config.load({"PATHVIZ_MDA_ALPHA": "0.5", "PATHVIZ_MDA_MAX_PROBES": "7"}))
    net = Net({1: ["r1"]}, 2)
    report = run_adaptive(DEST, transport_factory=net.factory, resolver=lambda _n: DEST)
    assert [h.probes_used for h in report.hops] == [2, 2]        # probes_needed(1, 0.5) == 2
    monkeypatch.setattr(flows, "settings", config.load({"PATHVIZ_MDA_MAX_PROBES": "4"}))
    assert all(h.budget_exhausted for h in run_adaptive(DEST, transport_factory=net.factory,
                                                        resolver=lambda _n: DEST).hops)


def test_without_a_factory_privileges_are_checked_before_any_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def denied() -> None:
        raise PrivilegeError("no raw sockets")
    monkeypatch.setattr(flows, "check_privileges", denied)
    with pytest.raises(PrivilegeError):
        run_adaptive(DEST, 0.05, 10, resolver=lambda _n: pytest.fail("resolved before the privilege check"))


def test_without_a_factory_the_raw_transport_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    net = plain()
    monkeypatch.setattr(flows, "check_privileges", lambda: None)
    monkeypatch.setattr(flows, "RawTransport", net.factory)
    report = run_adaptive(DEST, 0.05, 300, resolver=lambda _n: DEST)
    assert net.opened == len(net.calls) == 24 and report.hops[-1].interfaces == (DEST,)
