"""Tests for analysis/align.py: edit-distance alignment of two routes. Pure, no I/O."""
from __future__ import annotations

import pytest

from analysis.align import STAR, Alignment, align, ips


def kinds(a: Alignment) -> list[str]:
    return [o.kind for o in a.ops]


def reconstruct(a: Alignment) -> tuple[list, list]:
    """Rebuild both routes from the ops: proves the alignment loses nothing."""
    old = [o.old for o in a.ops if o.old_index is not None]
    new = [o.new for o in a.ops if o.new_index is not None]
    return old, new


# ------------------------------------------------------------------ the four required cases
def test_one_inserted_hop() -> None:
    a = align(["A", "B", "C", "D"], ["A", "X", "B", "C", "D"])
    assert a.cost == 1.0
    assert kinds(a) == ["same", "inserted", "same", "same", "same"]
    ins = a.ops[1]
    assert (ins.old_index, ins.new_index, ins.old, ins.new) == (None, 1, None, "X")
    # the old positional diff reported three changed hops here; the alignment reports one
    assert len(a.changes()) == 1


def test_one_removed_hop() -> None:
    a = align(["A", "X", "B", "C"], ["A", "B", "C"])
    assert a.cost == 1.0
    assert kinds(a) == ["same", "removed", "same", "same"]
    rem = a.ops[1]
    assert (rem.old_index, rem.new_index, rem.old, rem.new) == (1, None, "X", None)


def test_one_replaced_hop() -> None:
    a = align(["A", "B", "C"], ["A", "X", "C"])
    assert a.cost == 1.0
    assert kinds(a) == ["same", "replaced", "same"]
    rep = a.ops[1]
    assert (rep.old_index, rep.new_index, rep.old, rep.new) == (1, 1, "B", "X")


def test_all_stars() -> None:
    same = align([STAR, STAR, STAR], [STAR, STAR, STAR])
    assert same.cost == 0.0 and same.identical and kinds(same) == ["same"] * 3
    shorter = align([STAR, STAR, STAR], [STAR, STAR])             # one silent hop dropped
    assert shorter.cost == pytest.approx(0.2)
    assert kinds(shorter).count("removed") == 1 and shorter.changes() == []   # not a real change
    assert len(shorter.changes(include_star=True)) == 1
    longer = align([STAR, STAR], [STAR] * 5)
    assert longer.cost == pytest.approx(0.6) and kinds(longer).count("inserted") == 3


# ------------------------------------------------------------------ costs
@pytest.mark.parametrize("old,new,cost", [
    (["A", "B"], ["A", "B"], 0.0),
    (["A", STAR, "C"], ["A", "B", "C"], 0.2),                    # star -> real hop: cheap substitution
    (["A", "B", "C"], ["A", STAR, "C"], 0.2),                    # real hop -> star
    (["A", "B", "C"], ["A", "X", "C"], 1.0),
    (["A", "B"], ["X", "Y"], 2.0),
    ([], ["A", "B", "C"], 3.0),
    (["A", "B", "C"], [], 3.0),
    ([], [], 0.0),
    ([], [STAR, STAR], 0.4),
])
def test_total_cost_table(old: list, new: list, cost: float) -> None:
    assert align(old, new).cost == pytest.approx(cost)


def test_a_star_replaced_by_a_real_hop_is_not_a_route_change() -> None:
    a = align(["A", STAR, "C"], ["A", "B", "C"])
    assert kinds(a) == ["same", "replaced", "same"]
    assert a.changes() == [] and len(a.changes(include_star=True)) == 1


def test_a_real_replacement_is_a_route_change() -> None:
    assert [o.new for o in align(["A", "B"], ["A", "X"]).changes()] == ["X"]


def test_none_is_treated_as_a_star() -> None:
    a = align(["A", None, "C"], ["A", STAR, "C"])
    assert a.identical and a.cost == 0.0
    assert a.ops[1].old == STAR


def test_ips_helper_maps_timeouts_to_stars() -> None:
    assert ips([{"ttl": 1, "ip": "A"}, {"ttl": 2, "ip": None}, {"ttl": 3}]) == ["A", STAR, STAR]


# ------------------------------------------------------------------ structure
def test_identical_routes_are_all_same_with_matching_indices() -> None:
    a = align(["A", "B", "C"], ["A", "B", "C"])
    assert a.identical and a.cost == 0.0
    assert [(o.old_index, o.new_index) for o in a.ops] == [(0, 0), (1, 1), (2, 2)]


def test_indices_after_an_insertion_are_shifted_on_the_new_side() -> None:
    a = align(["A", "B"], ["X", "A", "B"])
    assert [(o.kind, o.old_index, o.new_index) for o in a.ops] == [
        ("inserted", None, 0), ("same", 0, 1), ("same", 1, 2)]


def test_swapped_hops_cost_two_replacements() -> None:
    a = align(["A", "B", "C"], ["A", "C", "B"])
    assert a.cost == 2.0 and kinds(a) == ["same", "replaced", "replaced"]


def test_two_separate_edits_are_both_found() -> None:
    a = align(["A", "B", "C", "D", "E"], ["A", "X", "C", "D", "E", "F"])
    assert a.cost == 2.0
    assert sorted(kinds(a)) == sorted(["same", "replaced", "same", "same", "same", "inserted"])


def test_tie_prefers_replacement_over_delete_plus_insert() -> None:
    a = align(["A", "B"], ["B", "C"])
    assert a.cost == 2.0 and kinds(a) == ["replaced", "replaced"]


def test_result_is_deterministic() -> None:
    args = (["A", "B", STAR, "D"], ["B", "A", "D", STAR])
    assert align(*args) == align(*args)


@pytest.mark.parametrize("old,new", [
    (["A", "B", "C", "D"], ["A", "X", "B", "C", "D"]),
    (["A", STAR, "C"], ["C", "A"]),
    (["A"], ["B", "C", "D"]),
    ([], ["A"]),
    (["A", "B", "C"], []),
])
def test_ops_reconstruct_both_routes_and_costs_add_up(old: list, new: list) -> None:
    a = align(old, new)
    assert reconstruct(a) == (old, new)
    assert sum(o.cost for o in a.ops) == pytest.approx(a.cost)


def test_cost_is_symmetric() -> None:
    x, y = ["A", STAR, "C", "D"], ["A", "B", "D", "E"]
    assert align(x, y).cost == pytest.approx(align(y, x).cost)


def test_as_dict_is_json_friendly() -> None:
    d = align(["A"], ["B"]).ops[0].as_dict()
    assert d == {"kind": "replaced", "old_index": 0, "new_index": 0, "old": "A", "new": "B", "cost": 1.0}
