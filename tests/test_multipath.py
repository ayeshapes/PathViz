"""Multipath Explorer: engine.multipath, its storage and /api/multipath, on simulated networks.

No packets are sent. ``FakeNet`` replaces ``RawTransport`` and routes each probe from the real
:class:`engine.probe.Flow`, as a per-flow balancer would, so everything above the socket is the
production code. These tests show the logic is right, not that a real network behaves this way.
"""
from __future__ import annotations

import json
import re
import socket
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable

import pytest
from scapy.layers.inet import ICMP, IP

import app as app_module
import config
from engine import flows, multipath, probe, tracer
from engine.errors import PrivilegeError, TraceError
from engine.probe import Flow, Mode, ProbeReply, ProbeResult, ReplyKind
from engine.tracer import TraceResult
from storage import db as store
from storage import migrations

DEST = "192.0.2.9"
A, B, C, D, E = "10.0.0.1", "10.0.1.1", "10.0.1.2", "10.0.2.1", "10.0.3.1"
Route = Callable[[int], list[Any]]          # flow id -> answer per TTL: ip, None (silent), or a list (one per probe)


class FakeNet:
    """``route(flow_id)`` gives the answers per TTL; the last one is the destination's."""

    def __init__(self, route: Route) -> None:
        self.route, self.opened, self.sent = route, [], []          # type: ignore[var-annotated]
        self.lock = threading.Lock()

    def __call__(self, flow: Flow) -> "FakeNet._Session":
        self.opened.append(flow)
        return FakeNet._Session(self, flow)

    class _Session:
        def __init__(self, net: "FakeNet", flow: Flow) -> None:
            self.net, self.flow, self.n = net, flow, {}              # type: ignore[var-annotated]

        def __enter__(self) -> "FakeNet._Session":
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
            with self.net.lock:
                self.net.sent.append((self.flow.flow_tuple, self.flow.target_ip, ttl))
            answers = self.net.route(self.flow.flow_id)
            ip = answers[min(ttl, len(answers)) - 1]
            if isinstance(ip, list):
                self.n[ttl] = self.n.get(ttl, 0) + 1
                ip = ip[(self.n[ttl] - 1) % len(ip)]
            if ip is None:
                return None
            return ProbeReply(ip, ReplyKind.ECHO_REPLY if ip == DEST else ReplyKind.TTL_EXCEEDED, 1.0 * ttl)


@pytest.fixture()
def net(monkeypatch: pytest.MonkeyPatch) -> Callable[[Route], FakeNet]:
    def install(route: Route) -> FakeNet:
        n = FakeNet(route)
        monkeypatch.setattr(tracer, "RawTransport", n)
        monkeypatch.setattr(tracer, "check_privileges", lambda: None)
        monkeypatch.setattr(probe, "check_privileges", lambda: None)
        return n
    return install


def diamond(flow_id: int) -> list[Any]:
    """A -> (B | C) -> D -> destination, by the parity of the flow id."""
    return [A, B if flow_id % 2 else C, D, DEST]


def described(*paths: list[Any], reached: bool = True) -> dict[str, Any]:
    """``describe`` of hand-made flows 1, 2, ... (one probe per TTL)."""
    traces = []
    for fid, path in enumerate(paths, start=1):
        probes = [ProbeResult(t, i, ip, None if ip is None else 1.0, None if ip is None else ReplyKind.TTL_EXCEEDED)
                  for t, ips in enumerate(path, start=1) for i, ip in enumerate(ips if isinstance(ips, list) else [ips])]
        traces.append(TraceResult("example.test", DEST, Mode.UDP, 20, 1, 2.0, probes=probes,
                                  reached=reached and path[-1] == DEST, flow_id=fid))
    return multipath.describe(flows.analyse_flows(traces), flows_requested=len(paths))


def links(r: dict[str, Any]) -> set[tuple[str, str]]:
    return {(x["source"], x["target"]) for x in r["topology"]["links"]}


# ------------------------------------------------------------------ flows on the wire
@pytest.mark.parametrize("mode", ["icmp", "udp", "tcp"])
def test_every_flow_is_distinct_constant_within_its_trace_and_aimed_at_one_address(net, mode: str) -> None:
    n = net(diamond)
    r = multipath.discover(DEST, 8, mode=mode)
    ids = [f["flow_id"] for f in r["flows"]]
    assert ids == [f.flow_id for f in n.opened] == list(range(1, 9))
    assert config.settings.flow_id not in ids                            # never the id ordinary traces use
    assert {ip for _, ip, _ in n.sent} == {DEST}
    assert {t for t, _, _ in n.sent} == {f.flow_tuple for f in n.opened} and len({f.flow_tuple for f in n.opened}) == 8
    # and in the packets themselves: what a balancer can hash is the same for every probe of a flow
    for flow in n.opened:
        packets = [IP(bytes(probe.build_probe(flow, ttl, key))) for ttl, key in ((1, 1), (2, 3), (9, 17))]
        hashed = {bytes(p.payload)[:4] for p in packets}
        assert len(hashed) == 1


def test_flow_ids_stay_valid_at_the_end_of_the_range(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(multipath, "settings", config.load({"PATHVIZ_FLOW_ID": str(probe.MAX_FLOW_ID)}))
    assert multipath.first_flow_id(8) == 0


def test_the_name_is_resolved_once_so_all_flows_go_to_one_address(net, monkeypatch: pytest.MonkeyPatch) -> None:
    net(diamond)
    answers = iter([DEST, "198.51.100.1", "198.51.100.2", "198.51.100.3"])
    monkeypatch.setitem(tracer.trace.__kwdefaults__, "resolver", lambda _name: next(answers))
    r = multipath.discover("round.robin.test", 4)
    assert r["target_ip"] == DEST and all(f["reached"] for f in r["flows"])


def test_an_echo_reply_from_another_host_is_not_ours() -> None:
    """Two targets traced with one flow id share the identifier and keys; the address tells them apart."""
    flow = Flow.create(Mode.ICMP, DEST, flow_id=3)
    reply = lambda src: IP(bytes(IP(src=src, dst="10.9.9.9") / ICMP(type=0, id=flow.ident, seq=7)))
    assert probe.match_reply(reply(DEST), flow).key == 7
    assert probe.match_reply(reply("198.51.100.7"), flow) is None
    assert probe.match_reply(reply(DEST), Flow.create(Mode.ICMP, DEST, flow_id=4)) is None


# ------------------------------------------------------------------ divergence and convergence
def test_a_diamond_is_found_with_its_fork_join_and_flows(net) -> None:
    net(diamond)
    r = multipath.discover(DEST, 12)
    assert r["verdict"] == "multiple" and r["interfaces_observed"] == 5
    assert r["segments"] == [{"first_ttl": 2, "last_ttl": 2, "fork_ip": A, "join_ip": D}]
    row = r["ttls"][1]
    assert row["divergent"] and {i["ip"]: i["flow_ids"] for i in row["interfaces"]} == {B: [1, 3, 5, 7, 9, 11], C: [2, 4, 6, 8, 10, 12]}
    assert [t["divergent"] for t in r["ttls"]] == [False, True, False, False]
    assert [(p["path"], p["complete"]) for p in r["paths"]] == [([A, B, D, DEST], True), ([A, C, D, DEST], True)]
    assert links(r) == {("src", f"1|{A}"), (f"1|{A}", f"2|{B}"), (f"1|{A}", f"2|{C}"), (f"2|{B}", f"3|{D}"),
                        (f"2|{C}", f"3|{D}"), (f"3|{D}", "dst")}
    assert r["doubts"] == [] and r["finished"] and not r["budget"]["exhausted"]


def test_one_path_is_reported_as_one_observed_path(net) -> None:
    net(lambda f: [A, B, DEST])
    r = multipath.discover(DEST, 6)
    assert r["verdict"] == "single" and r["segments"] == [] and len(r["paths"]) == 1
    assert [t["confidence"] for t in r["ttls"]] == [0.9688] * 3          # below 1: never "there is only one path"


def test_branches_of_different_length_meet_at_the_destination() -> None:
    r = described([A, B, DEST], [A, C, D, DEST])
    assert r["segments"] == [{"first_ttl": 2, "last_ttl": 3, "fork_ip": A, "join_ip": DEST}]
    assert (f"2|{B}", "dst") in links(r) and (f"3|{D}", "dst") in links(r)


def test_a_router_seen_on_one_branch_only_is_not_a_convergence_point() -> None:
    r = described([A, B, D, None], [A, C, None, None], reached=False)
    assert r["verdict"] == "multiple" and r["segments"][0]["join_ip"] is None


def test_a_hop_silent_on_one_branch_does_not_split_one_divergence_into_two() -> None:
    r = described([A, B, None, "10.0.4.1", DEST], [A, C, D, "10.0.4.2", DEST])
    assert r["segments"] == [{"first_ttl": 2, "last_ttl": 4, "fork_ip": A, "join_ip": DEST}]


# ------------------------------------------------------------------ incomplete observations
def test_a_silent_hop_makes_no_router_no_divergence_and_no_direct_link() -> None:
    r = described([A, None, D, DEST], [A, None, D, DEST])
    assert r["verdict"] == "no_divergence" and not any(t["divergent"] for t in r["ttls"])
    assert r["ttls"][1]["interfaces"] == [] and r["ttls"][1]["confidence"] is None and r["ttls"][1]["silent_flow_ids"] == [1, 2]
    (gap,) = [x for x in r["topology"]["links"] if x["source"] == f"1|{A}"]
    assert gap["target"] == f"3|{D}" and gap["skipped"] == 1
    assert "silent router may still be forwarding" in " ".join(r["doubts"])


def test_a_partial_flow_that_fits_two_branches_is_not_assigned_to_either() -> None:
    r = described([A, B, D, DEST], [A, C, D, DEST], [A, None, D, DEST])
    assert [p["complete"] for p in r["paths"]] == [True, True, False]
    partial = r["paths"][2]
    assert partial["path"] == [A, None, D, DEST] and partial["compatible_with"] == [0, 1]
    assert 3 not in r["paths"][0]["flow_ids"] + r["paths"][1]["flow_ids"]


def test_partial_answers_are_never_joined_into_a_path_nobody_saw() -> None:
    r = described([A, None, D, DEST], [A, B, None, DEST])                # greedy grouping would print A B D
    assert [A, B, D, DEST] not in [p["path"] for p in r["paths"]] and not any(p["complete"] for p in r["paths"])
    assert (f"2|{B}", f"3|{D}") not in links(r)


def test_an_unreached_destination_has_no_link() -> None:
    r = described([A, B, None, None], [A, B, None, None], reached=False)
    dst = next(n for n in r["topology"]["nodes"] if n["id"] == "dst")
    assert dst["flow_ids"] == [] and not any(t == "dst" for _, t in links(r))
    assert r["verdict"] == "no_divergence" and "2 of 2 flows got no answer from the destination" in " ".join(r["doubts"])


def test_two_routers_inside_one_flow_are_shown_but_not_blamed_on_the_flow_id() -> None:
    r = described([A, [B, C, B], DEST], [A, [B, C, B], DEST])
    row = r["ttls"][1]
    assert {i["ip"] for i in row["interfaces"]} == {B, C} and row["ambiguous_flow_ids"] == [1, 2] and not row["divergent"]
    assert r["verdict"] == "no_divergence" and "per-packet" in " ".join(r["doubts"])
    assert all(x["uncertain"] for x in r["topology"]["links"] if f"2|{B}" in (x["source"], x["target"]))


def test_a_final_reply_from_a_firewall_is_not_the_destination() -> None:
    traces = [TraceResult("x.test", DEST, Mode.UDP, 20, 1, 2.0, reached=True, flow_id=i, probes=[
        ProbeResult(1, 0, A, 1.0, ReplyKind.TTL_EXCEEDED), ProbeResult(2, 0, B, 1.0, ReplyKind.PORT_UNREACHABLE)]) for i in (1, 2)]
    r = multipath.describe(flows.analyse_flows(traces), flows_requested=2)
    assert not any(f["reached"] for f in r["flows"]) and r["verdict"] == "no_divergence"
    assert f"came from {B}, not from the destination" in " ".join(r["doubts"])


# ------------------------------------------------------------------ budget, failures, stopping
def test_the_probe_budget_is_respected_and_exhaustion_is_reported(net) -> None:
    n = net(lambda f: [A] + [None] * 30)
    r = multipath.discover(DEST, 3, probes_per_hop=1)
    assert len(n.sent) == r["budget"]["max_probes"] == 3 * config.settings.web_max_hops
    assert r["budget"]["exhausted"] and r["ttls"][0]["flows_needed"] == 6        # 3 answers < 6 needed


def test_a_network_that_never_answers_is_an_error_after_two_flows(net) -> None:
    n = net(lambda f: [None])
    with pytest.raises(TraceError, match="nothing to compare"):
        multipath.discover(DEST, 10, probes_per_hop=1)
    assert len(n.opened) == 2


def fails_at(flow_id: int, error: BaseException) -> Route:
    def route(f: int) -> list[Any]:
        if f == flow_id:
            raise error
        return diamond(f)
    return route


def test_a_failure_later_on_keeps_the_finished_flows_and_says_so(net) -> None:
    net(fails_at(4, OSError("network is down")))
    r = multipath.discover(DEST, 6)
    assert r["flows_tested"] == 3 and not r["finished"] and "network is down" in r["error"] and r["error"] in r["doubts"]


def test_a_failure_at_the_start_is_an_error(net) -> None:
    net(fails_at(2, OSError("network is down")))
    with pytest.raises(TraceError, match="network is down"):
        multipath.discover(DEST, 6)


def test_stopping_keeps_the_finished_flows(net) -> None:
    net(diamond)
    stop = threading.Event()
    r = multipath.discover(DEST, 9, stop=stop, progress=lambda p: stop.set() if p["flow"] == 3 and p.get("finished") else None)
    assert r["flows_tested"] == 3 and not r["finished"] and "Stopped" in r["error"]


# ------------------------------------------------------------------ storage
def test_v6_database_gets_the_multipath_table_and_keeps_its_runs(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    for number, _name, step in migrations.MIGRATIONS[:6]:
        step(c)
    c.execute("PRAGMA user_version = 6")
    c.execute("INSERT INTO runs(target, ts, hops, flow_id) VALUES('a.com', 1.0, '[]', 0)")
    c.commit(), c.close()
    monkeypatch.setattr(store, "DB", str(path))
    eid = store.save_multipath("b.com", {"target": "b.com", "flows": []})
    assert store.get_multipath(eid)["target"] == "b.com" and store.get_multipath(99) is None
    assert store.targets() == ["a.com"] and len(store.history("a.com")) == 1     # experiments stay out of the run history


# ------------------------------------------------------------------ the web API
@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, net):
    net(diamond)
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(app_module, "experiments", app_module.JobRegistry(1, 300))
    return app_module.app.test_client()


def events(client, job: str) -> list[tuple[str, dict]]:
    text = client.get(f"/api/multipath/jobs/{job}/events").get_data(as_text=True)
    return [(n, json.loads(d)) for n, d in re.findall(r"event: (\w+)\ndata: (.*)\n", text)]


def test_api_runs_reports_progress_stores_and_lists_an_experiment(client) -> None:
    r = client.post("/api/multipath", json={"target": DEST, "flows": 4, "mode": "udp"})
    assert r.status_code == 202
    ev = events(client, r.get_json()["job"])
    assert [d["flow"] for n, d in ev if n == "progress" and d.get("finished")] == [1, 2, 3, 4] and ev[-1][0] == "done"
    full = client.get(f"/api/multipath/{ev[-1][1]['run']}").get_json()
    assert full["verdict"] == "multiple" and full["mode"] == "udp" and full["flows_tested"] == 4
    listed = client.get("/api/multipath").get_json()
    assert listed["limits"] == {"min_flows": 2, "max_flows": 32, "default_flows": 12, "default_mode": "icmp"}
    assert [(e["id"], e["target"], e["divergence_points"]) for e in listed["experiments"]] == [(full["id"], DEST, 1)]
    assert client.get("/api/targets").get_json()["targets"] == []


@pytest.mark.parametrize("body", [
    {}, [], None, {"target": "-x"}, {"target": 5}, {"target": DEST, "flows": 1}, {"target": DEST, "flows": 33}, {"target": DEST, "flows": "8"},
    {"target": DEST, "flows": 2.5}, {"target": DEST, "flows": True}, {"target": DEST, "mode": "gre"}, {"target": DEST, "mode": []}, {"target": DEST, "probes": 0}])
def test_api_rejects_bad_input_before_starting(client, body: Any) -> None:
    r = client.post("/api/multipath", json=body)
    assert r.status_code == 400 and r.get_json()["error"] and len(app_module.experiments) == 0


def test_api_reports_an_unknown_name(client, monkeypatch: pytest.MonkeyPatch) -> None:
    def unknown(_name: str) -> str:
        raise socket.gaierror("Name or service not known")
    monkeypatch.setitem(tracer.trace.__kwdefaults__, "resolver", unknown)
    job = client.post("/api/multipath", json={"target": "no.such.test", "flows": 2}).get_json()["job"]
    (name, data), = events(client, job)
    assert name == "error" and "Cannot resolve" in data["error"]
    assert client.get("/api/multipath").get_json()["experiments"] == []


def test_api_needs_the_scapy_engine(client, monkeypatch: pytest.MonkeyPatch) -> None:
    def denied() -> None:
        raise PrivilegeError("Raw sockets need elevated rights.")
    monkeypatch.setattr(probe, "check_privileges", denied)
    r = client.post("/api/multipath", json={"target": DEST})
    assert r.status_code == 503 and "cannot control the flow" in r.get_json()["error"] and "elevated" in r.get_json()["error"]
    monkeypatch.setattr(app_module, "settings", config.load({"PATHVIZ_ENGINE": "fallback"}))
    assert client.post("/api/multipath", json={"target": DEST}).status_code == 503


def test_api_runs_one_experiment_at_a_time_and_can_stop_it(client, net) -> None:
    gate, reached = threading.Event(), threading.Event()

    def route(f: int) -> list[Any]:
        if f == 3:
            reached.set()
            assert gate.wait(5)
        return diamond(f)
    net(route)
    job = client.post("/api/multipath", json={"target": DEST, "flows": 8}).get_json()["job"]
    assert reached.wait(5)
    assert client.post("/api/multipath", json={"target": DEST}).status_code == 429
    assert client.delete(f"/api/multipath/jobs/{job}").status_code == 200
    gate.set()
    name, data = events(client, job)[-1]
    assert name == "done"
    r = client.get(f"/api/multipath/{data['run']}").get_json()
    assert r["flows_tested"] == 2 and not r["finished"]
    assert client.post("/api/multipath", json={"target": DEST, "flows": 2}).status_code == 202      # the slot is free again


def test_api_404s(client) -> None:
    assert client.get("/api/multipath/7").status_code == 404
    assert client.get("/api/multipath/jobs/nope/events").status_code == 404
    assert client.delete("/api/multipath/jobs/nope").status_code == 404
