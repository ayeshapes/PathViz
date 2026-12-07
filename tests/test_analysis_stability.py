"""Tests for analysis/stability.py: merged route graph, modal path, stability score."""
from __future__ import annotations

import pytest

from analysis.stability import SOURCE, analyze, build_graph, matches, modal_path, normalize

ABC = ["A", "B", "C"]


# ------------------------------------------------------------------ score and paths
def test_identical_routes_are_perfectly_stable() -> None:
    s = analyze([ABC] * 5)
    assert s.score == 1.0 and s.modal_path == ("A", "B", "C") and s.n_runs == 5
    assert [(p.path, p.count, p.fraction) for p in s.paths] == [(("A", "B", "C"), 5, 1.0)]


def test_three_of_four_runs_on_the_modal_path() -> None:
    s = analyze([ABC, ABC, ["A", "X", "C"], ABC])
    assert s.modal_path == ("A", "B", "C")
    assert s.score == 0.75
    assert [(p.path, p.count) for p in s.paths] == [(("A", "B", "C"), 3), (("A", "X", "C"), 1)]
    assert s.paths[1].fraction == 0.25


def test_paths_are_sorted_by_frequency_then_alphabetically() -> None:
    s = analyze([["B"], ["A"], ["C"], ["C"]])
    assert [p.path for p in s.paths] == [("C",), ("A",), ("B",)]


def test_frequencies_sum_to_the_number_of_runs() -> None:
    s = analyze([ABC, ["A", "X", "C"], ["A", "X", "C"], ["A", "B"], ABC])
    assert sum(p.count for p in s.paths) == s.n_runs == 5
    assert sum(p.fraction for p in s.paths) == pytest.approx(1.0)


def test_a_route_flap_back_and_forth() -> None:
    s = analyze([ABC, ["A", "X", "C"]] * 3)
    assert s.score == 0.5 and len(s.paths) == 2


def test_no_runs_means_no_score_not_zero() -> None:
    s = analyze([])
    assert s.score is None and s.modal_path == () and s.paths == () and s.n_runs == 0


def test_empty_routes_are_valid_runs() -> None:
    s = analyze([[], [], ABC])
    assert s.modal_path == () and s.score == pytest.approx(2 / 3)


# ------------------------------------------------------------------ the graph
def test_graph_weights_count_runs_per_node_and_edge() -> None:
    g = build_graph([normalize(r) for r in ([ABC, ABC, ["A", "X", "C"]])])
    assert g.nodes[(1, "A")] == 3 and g.nodes[(2, "B")] == 2 and g.nodes[(2, "X")] == 1
    assert g.edges[((1, "A"), (2, "B"))] == 2 and g.edges[((1, "A"), (2, "X"))] == 1
    assert g.edges[((2, "B"), (3, "C"))] == 2 and g.edges[((2, "X"), (3, "C"))] == 1
    assert g.edges[(SOURCE, (1, "A"))] == 3 and g.ends == {(3, "C"): 3}


def test_a_router_seen_at_two_positions_does_not_make_a_cycle() -> None:
    g = build_graph([("A", "B", "A")])
    assert (1, "A") in g.nodes and (3, "A") in g.nodes and len(g.nodes) == 4   # source + 3 hops


def test_as_dict_lists_nodes_and_edges() -> None:
    d = analyze([ABC, ABC]).as_dict()
    assert d["score"] == 1.0 and d["modal_path"] == ["A", "B", "C"] and d["n_runs"] == 2
    assert {"hop": 2, "ip": "B", "weight": 2} in d["nodes"]
    assert {"from": {"hop": 1, "ip": "A"}, "to": {"hop": 2, "ip": "B"}, "weight": 2} in d["edges"]
    assert d["paths"] == [{"path": ["A", "B", "C"], "count": 2, "fraction": 1.0}]


# ------------------------------------------------------------------ the modal path
def test_modal_path_is_not_fooled_by_a_longer_rare_route() -> None:
    # 6 runs stop at C, 4 carry on to G. A sum of edge weights would choose the 4-run route.
    s = analyze([ABC] * 6 + [list("ABCDEFG")] * 4)
    assert s.modal_path == ("A", "B", "C") and s.score == 0.6


def test_modal_path_follows_the_heavier_branch() -> None:
    s = analyze([["A", "B", "D"]] * 4 + [["A", "C", "D"]] * 3 + [["A", "B", "E"]] * 3)
    assert s.modal_path == ("A", "B", "D")


def test_modal_path_of_a_single_run_is_that_run() -> None:
    assert analyze([["A", "B"]]).modal_path == ("A", "B")


def test_modal_path_is_deterministic_on_a_tie() -> None:
    runs = [["A", "X"], ["A", "Y"]]
    assert analyze(runs).modal_path == analyze(runs[::-1]).modal_path == ("A", "X")


def test_modal_path_of_an_empty_graph() -> None:
    assert modal_path(build_graph([])) == ()


# ------------------------------------------------------------------ stars
def test_trailing_stars_are_ignored() -> None:
    s = analyze([["A", "B", "*", "*"], ["A", "B", "*", "*", "*"], ["A", "B"]])
    assert s.score == 1.0 and len(s.paths) == 1 and s.modal_path == ("A", "B")


def test_none_is_a_star() -> None:
    assert normalize(["A", None, "C", None]) == ("A", "*", "C")
    assert normalize(["A", None], strip_trailing_stars=False) == ("A", "*")


def test_a_silent_hop_does_not_count_as_a_route_change() -> None:
    runs = [["A", "B", "C"], ["A", "*", "C"], ["A", "B", "C"], ["A", "B", "C"]]
    assert analyze(runs).score == 1.0                              # wildcard (default)
    assert analyze(runs, star_wildcard=False).score == 0.75        # literal definition
    assert len(analyze(runs).paths) == 2                           # the path list stays exact


def test_matches_rules() -> None:
    assert matches(("A", "*"), ("A", "B")) and matches(("A", "B"), ("A", "*"))
    assert not matches(("A", "X"), ("A", "B"))
    assert not matches(("A",), ("A", "B"))                         # different length
    assert not matches(("A", "*"), ("A", "B"), star_wildcard=False)
