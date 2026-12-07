"""engine.flows: distinct paths and divergence points, from fake TraceResults.

No network, no sockets: results are hand-built, and ``run_flows`` is driven either by an
injected ``trace_fn`` or by the real ``trace`` over a fake transport that load-balances on
the flow tuple the way an ECMP router would.
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from engine import flows, tracer
from engine.errors import PrivilegeError
from engine.flows import (analyse_flows, find_divergences, group_paths, path_of, run_flows)
from engine.probe import MAX_FLOW_ID, Flow, Mode, ProbeReply, ProbeResult, ReplyKind
from engine.tracer import TraceResult

DEST = "192.0.2.9"


def make_trace(flow_id: int, hops: dict[int, Any], *, reached: bool = True,
               target_ip: str = DEST) -> TraceResult:
    """Fake trace. ``hops`` maps TTL -> ip | None | [ip-or-None per probe]."""
    probes = []
    for ttl, ips in hops.items():
        for idx, ip in enumerate(ips if isinstance(ips, list) else [ips]):
            probes.append(ProbeResult(ttl, idx, ip, None if ip is None else 1.0 + ttl,
                                      None if ip is None else ReplyKind.TTL_EXCEEDED))
    return TraceResult("example.test", target_ip, Mode.UDP, 30, 3, 2.0, probes=probes,
                       reached=reached, flow_id=flow_id)


def diamond(flow_id: int, branch: str) -> TraceResult:
    """src -> A -> (B1|B2) -> C -> dest: the classic one-diamond ECMP topology."""
    return make_trace(flow_id, {1: "10.0.0.1", 2: "10.0.1.1", 3: f"10.0.2.{branch}",
                                4: "10.0.3.1", 5: DEST})


# --------------------------------------------------------------------------- no load balancing
def test_identical_flows_give_one_path_and_no_divergence() -> None:
    report = analyse_flows([diamond(i, "1") for i in range(4)])
    assert len(report.paths) == 1 and report.paths[0].flow_ids == (0, 1, 2, 3)
    assert report.divergences == [] and report.segments == []
    assert report.load_balanced is False and report.first_divergence_ttl is None


# --------------------------------------------------------------------------- one diamond
def test_diamond_gives_two_distinct_paths_and_one_divergence_point() -> None:
    report = analyse_flows([diamond(0, "1"), diamond(1, "2"), diamond(2, "1"), diamond(3, "2")])
    assert [p.flow_ids for p in report.paths] == [(0, 2), (1, 3)]
    assert report.paths[0].path[2] == "10.0.2.1" and report.paths[1].path[2] == "10.0.2.2"
    assert report.load_balanced and report.first_divergence_ttl == 3
    (d,) = report.divergences
    assert d.ttl == 3 and d.responders == (("10.0.2.1", (0, 2)), ("10.0.2.2", (1, 3)))
    assert d.ips == ("10.0.2.1", "10.0.2.2")


def test_segment_names_the_fork_and_the_join_router() -> None:
    report = analyse_flows([diamond(0, "1"), diamond(1, "2")])
    (seg,) = report.segments
    assert (seg.first_ttl, seg.last_ttl) == (3, 3)
    assert seg.fork_ip == "10.0.1.1"      # the balancer: last router all flows share
    assert seg.join_ip == "10.0.3.1"      # where the branches reconverge


def test_divergence_over_several_ttls_is_one_segment_and_separate_diamonds_are_two() -> None:
    def trace(fid: int, a: str, b: str) -> TraceResult:
        return make_trace(fid, {1: "r1", 2: f"a{a}", 3: f"b{a}", 4: "r4", 5: f"c{b}", 6: "r6", 7: DEST})
    report = analyse_flows([trace(0, "1", "1"), trace(1, "2", "2")])
    assert [(s.first_ttl, s.last_ttl) for s in report.segments] == [(2, 3), (5, 5)]
    assert report.segments[0].fork_ip == "r1" and report.segments[0].join_ip == "r4"
    assert report.segments[1].fork_ip == "r4" and report.segments[1].join_ip == "r6"


def test_fork_at_the_first_hop_has_no_common_router_before_it() -> None:
    report = analyse_flows([make_trace(0, {1: "x1", 2: DEST}), make_trace(1, {1: "x2", 2: DEST})])
    assert report.segments[0].fork_ip is None and report.segments[0].join_ip == DEST


# --------------------------------------------------------------------------- false positives
def test_a_silent_hop_is_not_a_divergence_and_not_a_distinct_path() -> None:
    """A rate-limited router answers some flows and not others: that is not ECMP."""
    full = diamond(0, "1")
    silent = make_trace(1, {1: "10.0.0.1", 2: "10.0.1.1", 3: None, 4: "10.0.3.1", 5: DEST})
    report = analyse_flows([full, silent])
    assert report.divergences == [] and len(report.paths) == 1
    assert report.paths[0].path[2] == "10.0.2.1"            # the gap is filled from the peer
    assert report.paths[0].flow_ids == (0, 1)


def test_unreached_trace_that_is_a_prefix_of_another_merges_with_it() -> None:
    short = make_trace(1, {1: "10.0.0.1", 2: "10.0.1.1", 3: None, 4: None}, reached=False)
    report = analyse_flows([diamond(0, "1"), short])
    assert len(report.paths) == 1 and report.divergences == []


def test_silent_hop_next_to_a_real_difference_does_not_hide_it() -> None:
    a = diamond(0, "1")
    b = diamond(1, "2")
    c = make_trace(2, {1: "10.0.0.1", 2: None, 3: "10.0.2.1", 4: "10.0.3.1", 5: DEST})
    report = analyse_flows([a, b, c])
    assert report.first_divergence_ttl == 3
    assert [p.flow_ids for p in report.paths] == [(0, 2), (1,)]


def test_different_lengths_diverge_where_the_answers_differ() -> None:
    short = make_trace(0, {1: "r1", 2: "r2", 3: DEST})
    long_ = make_trace(1, {1: "r1", 2: "r2", 3: "r3", 4: DEST})
    report = analyse_flows([short, long_])
    assert report.first_divergence_ttl == 3                 # destination vs a router
    assert [d.ttl for d in report.divergences] == [3]       # TTL 4 has one answer only: no evidence


# --------------------------------------------------------------------------- inside one trace
def test_path_of_uses_the_most_common_responder_and_flags_ambiguity() -> None:
    fp = path_of(make_trace(2, {1: "r1", 2: ["r2a", "r2b", "r2a"], 3: [None, None, None], 4: "r4"}))
    assert fp.path == ("r1", "r2a", None, "r4")
    assert fp.ambiguous_ttls == (2,) and fp.flow_id == 2


def test_path_of_trims_trailing_silent_hops_and_keeps_reached() -> None:
    fp = path_of(make_trace(0, {1: "r1", 2: None, 3: None}, reached=False))
    assert fp.path == ("r1",) and fp.reached is False


def test_path_of_an_empty_trace_is_the_empty_path() -> None:
    assert path_of(make_trace(0, {})).path == ()


def test_group_paths_never_merges_paths_that_truly_differ() -> None:
    fps = [path_of(diamond(0, "1")), path_of(diamond(1, "2"))]
    assert len(group_paths(fps)) == 2 and len(find_divergences(fps)) == 1


def test_analyse_flows_needs_at_least_one_trace() -> None:
    with pytest.raises(ValueError):
        analyse_flows([])


def test_report_to_dict_is_json_serialisable() -> None:
    d = analyse_flows([diamond(0, "1"), diamond(1, "2")]).to_dict()
    again = json.loads(json.dumps(d))
    assert again["load_balanced"] is True and again["first_divergence_ttl"] == 3
    assert again["divergences"][0]["responders"] == {"10.0.2.1": [0], "10.0.2.2": [1]}
    assert again["paths"][1]["flow_ids"] == [1]


# --------------------------------------------------------------------------- run_flows (stubbed)
class Recorder:
    """A fake ``trace``: records its calls, answers with a diamond chosen by flow parity."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, target: str, **kw: Any) -> TraceResult:
        self.calls.append((target, kw))
        return diamond(kw["flow_id"], str(kw["flow_id"] % 2 + 1))


def test_run_flows_runs_k_traces_with_consecutive_flow_ids() -> None:
    rec = Recorder()
    report = run_flows("example.test", 4, trace_fn=rec, mode="udp", probes_per_hop=2)
    assert [kw["flow_id"] for _, kw in rec.calls] == [0, 1, 2, 3]
    assert all(t == "example.test" and kw["mode"] == "udp" and kw["probes_per_hop"] == 2
               for t, kw in rec.calls)
    assert [p.flow_ids for p in report.paths] == [(0, 2), (1, 3)]
    assert [t.flow_id for t in report.traces] == [0, 1, 2, 3]


def test_run_flows_first_flow_id_offsets_the_range() -> None:
    rec = Recorder()
    run_flows("example.test", 2, first_flow_id=10, trace_fn=rec)
    assert [kw["flow_id"] for _, kw in rec.calls] == [10, 11]


def test_run_flows_pins_the_address_resolved_by_the_first_trace() -> None:
    """Round-robin DNS must not make later flows hit another address (a fake divergence)."""
    rec = Recorder()
    run_flows("example.test", 3, trace_fn=rec)
    assert "resolver" not in rec.calls[0][1]
    assert [kw["resolver"]("anything") for _, kw in rec.calls[1:]] == [DEST, DEST]


def test_run_flows_calls_on_trace_for_each_finished_trace() -> None:
    stored: list[int] = []
    run_flows("example.test", 3, trace_fn=Recorder(), on_trace=lambda t: stored.append(t.flow_id))
    assert stored == [0, 1, 2]


@pytest.mark.parametrize("k, first", [(0, 0), (-1, 0), (3, MAX_FLOW_ID - 1), (1, -1)])
def test_run_flows_rejects_bad_ranges_before_sending_anything(k: int, first: int) -> None:
    rec = Recorder()
    with pytest.raises(ValueError):
        run_flows("example.test", k, first_flow_id=first, trace_fn=rec)
    assert rec.calls == []


@pytest.mark.parametrize("kw", [{"transport": object()}, {"flow_id": 3}])
def test_run_flows_refuses_per_flow_arguments(kw: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="per flow"):
        run_flows("example.test", 2, trace_fn=Recorder(), **kw)


def test_run_flows_lets_privilege_errors_propagate() -> None:
    def denied(target: str, **kw: Any) -> TraceResult:
        raise PrivilegeError("no raw sockets")
    with pytest.raises(PrivilegeError):
        run_flows("example.test", 2, trace_fn=denied)


# --------------------------------------------------------------------------- end to end, fake ECMP
class FakeEcmpNet:
    """Stands in for RawTransport: a router at TTL 2 picks its next hop from the flow tuple.

    Because it receives the real :class:`Flow` that ``trace`` derived from ``flow_id``, the
    test proves that the id reaches the packets: change the id and the branch changes.
    """

    def __init__(self, flow: Flow) -> None:
        self.flow = flow
        self.branch = hash(flow.flow_tuple) % 2

    def __enter__(self) -> "FakeEcmpNet":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
        ips = {1: "10.0.0.1", 2: "10.0.1.1", 3: f"10.0.2.{self.branch}", 4: "10.0.3.1"}
        if ttl in ips:
            return ProbeReply(ips[ttl], ReplyKind.TTL_EXCEEDED, 1.0 + ttl)
        return ProbeReply(DEST, ReplyKind.ECHO_REPLY, 9.0)


@pytest.mark.parametrize("mode", ["icmp", "udp", "tcp"])
def test_end_to_end_flow_ids_reach_the_probes_and_expose_the_balancer(
        mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tracer, "check_privileges", lambda: None)
    monkeypatch.setattr(tracer, "RawTransport", FakeEcmpNet)
    report = run_flows(DEST, 8, mode=mode, probes_per_hop=2)        # IP literal: no DNS lookup
    expected = {Flow.create(Mode(mode), DEST, flow_id=i).flow_tuple for i in range(8)}
    assert len(expected) == 8                                       # eight really different flows
    branches = {hash(Flow.create(Mode(mode), DEST, flow_id=i).flow_tuple) % 2 for i in range(8)}
    assert len(report.paths) == len(branches) == 2                  # both branches were found
    assert report.first_divergence_ttl == 3
    assert report.segments[0].fork_ip == "10.0.1.1" and report.segments[0].join_ip == "10.0.3.1"
    assert [t.flow_id for t in report.traces] == list(range(8))
    assert all(t.reached for t in report.traces)


def test_same_flow_id_follows_the_same_path_every_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """The property that makes route changes between monitored runs mean something."""
    monkeypatch.setattr(tracer, "check_privileges", lambda: None)
    monkeypatch.setattr(tracer, "RawTransport", FakeEcmpNet)
    runs = [flows.path_of(tracer.trace(DEST, mode="icmp", flow_id=5)) for _ in range(3)]
    assert len({r.path for r in runs}) == 1 and all(r.flow_id == 5 for r in runs)
