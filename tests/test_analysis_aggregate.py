"""analysis/aggregate.py: pure functions, no database, no network."""
from __future__ import annotations

import json

import pytest

from analysis import aggregate as agg
from intel.asn import AsBlock


def run(*pairs: tuple[str, float | None]) -> list[agg.Step]:
    return [(ip, ip, rtt) for ip, rtt in pairs]


def edge(g: dict, a: str, b: str) -> dict:
    return next(e for e in g["edges"] if (e["source"], e["target"]) == (a, b))


def node(g: dict, k: str) -> dict:
    return next(n for n in g["nodes"] if n["id"] == k)


def test_edge_frequency_counts_runs_and_median_latency_ignores_outliers() -> None:
    routes = [run(("A", 1.0), ("B", 10.0)), run(("A", 1.0), ("B", 12.0)), run(("A", 1.0), ("B", 500.0)),
              run(("A", 1.0), ("C", 9.0))]
    g = agg.aggregate(routes)
    assert g["n_runs"] == 4
    assert edge(g, "A", "B")["count"] == 3 and edge(g, "A", "B")["frequency"] == 0.75
    assert edge(g, "A", "B")["median_rtt"] == 12.0                      # 500 ms outlier does not move it
    assert edge(g, "A", "C")["frequency"] == 0.25
    assert edge(g, "src", "A")["count"] == 4 and edge(g, "src", "A")["median_rtt"] == 1.0


def test_nodes_have_frequency_layer_and_label_and_a_source() -> None:
    g = agg.aggregate([run(("A", 1.0), ("B", 2.0))] * 2)
    assert node(g, "src") == {"id": "src", "label": "You", "count": 2, "frequency": 1.0, "layer": 0, "median_rtt": 0.0}
    assert (node(g, "B")["layer"], node(g, "B")["count"], node(g, "B")["median_rtt"]) == (2, 2, 2.0)


def test_a_node_used_twice_in_one_run_counts_once_per_edge_but_layer_is_the_median() -> None:
    g = agg.aggregate([run(("A", 1.0), ("B", 2.0), ("A", 3.0))])   # a (bad) loop
    assert node(g, "A")["layer"] == 2.0                              # median of positions 1 and 3


def test_missing_rtts_are_left_out_of_the_median_and_none_when_all_missing() -> None:
    g = agg.aggregate([run(("A", None), ("B", None)), run(("A", 4.0), ("B", None))])
    assert edge(g, "src", "A")["median_rtt"] == 4.0
    assert edge(g, "A", "B")["median_rtt"] is None and node(g, "B")["median_rtt"] is None


def test_no_runs_gives_an_empty_graph() -> None:
    assert agg.aggregate([]) == {"n_runs": 0, "nodes": [], "edges": []}


def test_result_is_json_serialisable_and_deterministic() -> None:
    routes = [run(("A", 1.0), ("B", 2.0)), run(("A", 1.0), ("C", 2.0))]
    assert json.dumps(agg.aggregate(routes)) == json.dumps(agg.aggregate(list(routes)))


def test_hop_steps_key_by_ttl_and_drop_trailing_silent_hops() -> None:
    hops = [{"ttl": 2, "ip": None, "rtt": None}, {"ttl": 1, "ip": "1.1.1.1", "rtt": 3.0},
            {"ttl": 3, "ip": "2.2.2.2", "rtt": 5.0}, {"ttl": 4, "ip": None, "rtt": None}]
    assert agg.hop_steps(hops) == [("1|1.1.1.1", "1.1.1.1", 3.0), ("2|*", "*", None), ("3|2.2.2.2", "2.2.2.2", 5.0)]


def test_same_router_at_two_positions_stays_two_nodes() -> None:
    a = agg.hop_steps([{"ttl": 1, "ip": "9.9.9.9", "rtt": 1.0}])
    b = agg.hop_steps([{"ttl": 2, "ip": "9.9.9.9", "rtt": 1.0}])
    assert {n["id"] for n in agg.aggregate([a, b])["nodes"]} == {"src", "1|9.9.9.9", "2|9.9.9.9"}


def block(kind: str, asn: int | None, entry: int, rtt: float | None, label: str = "x") -> AsBlock:
    return AsBlock(kind, asn, None, label, entry, entry, 1, (), rtt, rtt, None, None)


def test_as_steps_use_the_exit_rtt_and_number_repeated_keys() -> None:
    blocks = [block("private", None, 1, 1.0, "Private network"), block("as", 100, 2, 5.0, "AS100 X"),
              block("private", None, 3, 6.0, "Private network"), block("silent", None, 4, None, "No reply")]
    assert agg.as_steps(blocks) == [("private", "Private network", 1.0), ("AS100", "AS100 X", 5.0),
                                    ("private#2", "Private network", 6.0), ("silent@4", "No reply", None)]


def test_aggregating_as_level_routes_that_differ_in_the_middle() -> None:
    r1 = [block("as", 100, 1, 5.0), block("as", 200, 3, 20.0), block("as", 300, 5, 30.0)]
    r2 = [block("as", 100, 1, 6.0), block("as", 400, 3, 25.0), block("as", 300, 5, 31.0)]
    g = agg.aggregate([agg.as_steps(r1), agg.as_steps(r2), agg.as_steps(r1)])
    assert edge(g, "AS100", "AS200")["frequency"] == pytest.approx(2 / 3)
    assert edge(g, "AS100", "AS400")["count"] == 1
    assert node(g, "AS300")["count"] == 3
