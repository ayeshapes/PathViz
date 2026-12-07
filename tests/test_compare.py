"""Characterisation tests for the CURRENT positional diff in compare.py.

``diff`` and ``latency_spikes`` zip the old and new hop lists by *position*. These
tests document that behaviour exactly as it is today, including its main weakness
(one inserted/removed hop shifts everything after it). They are not a statement of
what is correct: the LCS/edit-distance diff planned for analysis/ should be compared
against them, and the QUIRK tests are expected to change when it replaces this.
"""
import pytest

from compare import diff, latency_spikes


def route(*specs: str | tuple[str | None, float | None] | None):
    """Build hops from ``"ip"`` (rtt 10), ``(ip, rtt)`` or ``None`` (timeout); ttl = position + 1."""
    out = []
    for i, s in enumerate(specs, start=1):
        ip, rtt = (None, None) if s is None else (s, 10.0) if isinstance(s, str) else s
        out.append({"ttl": i, "ip": ip, "rtt": rtt})
    return out


# --------------------------------------------------------------------------- diff
def test_identical_routes_have_no_changes() -> None:
    assert diff(route("A", "B", "C"), route("A", "B", "C")) == []


def test_both_empty() -> None:
    assert diff([], []) == []


def test_single_replaced_hop_is_reported_with_the_old_ttl() -> None:
    assert diff(route("A", "B", "C"), route("A", "X", "C")) == [(2, "B", "X")]


def test_changes_are_plain_tuples_and_length_marker_is_a_string() -> None:
    # index.html relies on this shape: c[0] === "length" -> "Path length a -> b hops".
    changes = diff(route("A", "B"), route("A", "X", "C"))
    assert changes == [(2, "B", "X"), ("length", 2, 3)]
    assert all(isinstance(c, tuple) for c in changes)


def test_swapped_hops_are_two_changes() -> None:
    assert diff(route("A", "B", "C"), route("A", "C", "B")) == [(2, "B", "C"), (3, "C", "B")]


def test_extra_hops_at_the_end_only_show_up_as_a_length_change() -> None:
    assert diff(route("A", "B", "C"), route("A", "B", "C", "D")) == [("length", 3, 4)]
    assert diff(route("A", "B", "C", "D"), route("A", "B", "C")) == [("length", 4, 3)]


# ------------------------------------------------------------- the positional-diff weakness
def test_quirk_one_inserted_hop_makes_every_later_hop_look_changed() -> None:
    # Real change: a single new router X appeared after A.   old: A B C D   new: A X B C D
    # Positional zip pairs B-X, C-B, D-C, so three hops are reported although B, C, D
    # are all still on the path in the same order.
    old, new = route("A", "B", "C", "D"), route("A", "X", "B", "C", "D")
    assert diff(old, new) == [(2, "B", "X"), (3, "C", "B"), (4, "D", "C"), ("length", 4, 5)]


def test_quirk_one_removed_hop_makes_every_later_hop_look_changed() -> None:
    # Mirror image: B disappears.  old: A B C D   new: A C D
    assert diff(route("A", "B", "C", "D"), route("A", "C", "D")) == [
        (2, "B", "C"), (3, "C", "D"), ("length", 4, 3)]


def test_quirk_insertion_position_decides_how_bad_the_report_is() -> None:
    # The same single new router is 1 entry at the end, but N entries near the start.
    old = route(*"ABCDEF")
    at_end = route(*"ABCDEFX")
    near_start = route("A", "X", *"BCDEF")
    assert len(diff(old, at_end)) == 1
    assert len(diff(old, near_start)) == 6          # 5 shifted hops + the length entry


def test_quirk_a_hop_that_starts_or_stops_answering_is_invisible() -> None:
    # Only pairs where BOTH sides have an IP are compared, so a timeout hides a real change.
    assert diff(route("A", None, "C"), route("A", "B", "C")) == []
    assert diff(route("A", "B", "C"), route("A", None, "C")) == []
    assert diff(route("A", None, "C"), route("A", "X", "C")) == []


def test_quirk_ttl_in_a_change_comes_from_the_old_route() -> None:
    old = [{"ttl": 7, "ip": "A", "rtt": 1.0}]
    new = [{"ttl": 9, "ip": "B", "rtt": 1.0}]
    assert diff(old, new) == [(7, "A", "B")]


# --------------------------------------------------------------------------- latency_spikes
def test_spike_requires_strictly_more_than_double() -> None:
    assert latency_spikes(route(("A", 10.0)), route(("A", 20.0))) == []
    assert latency_spikes(route(("A", 10.0)), route(("A", 20.1))) == [(1, 10.0, 20.1)]


def test_custom_factor_and_ttl_comes_from_the_new_route() -> None:
    old = [{"ttl": 1, "ip": "A", "rtt": 10.0}]
    new = [{"ttl": 4, "ip": "A", "rtt": 35.0}]
    assert latency_spikes(old, new, factor=3) == [(4, 10.0, 35.0)]
    assert latency_spikes(old, new, factor=4) == []


def test_improvements_are_not_spikes() -> None:
    assert latency_spikes(route(("A", 100.0)), route(("A", 5.0))) == []


def test_timeouts_and_zero_rtt_are_never_compared() -> None:
    # None means timeout; 0.0 is falsy, so an old RTT of exactly 0 can never be "exceeded".
    assert latency_spikes(route(("A", None)), route(("A", 500.0))) == []
    assert latency_spikes(route(("A", 10.0)), route(("A", None))) == []
    assert latency_spikes(route(("A", 0.0)), route(("A", 500.0))) == []


def test_spikes_compare_only_overlapping_positions() -> None:
    assert latency_spikes(route(("A", 1.0)), route(("A", 1.0), ("B", 999.0))) == []


def test_quirk_removed_hop_creates_a_false_spike_at_an_unchanged_hop() -> None:
    # old: A(10) B(20) C(45) D(90)    new: A(10) C(45) D(90) -- B left the path, and no
    # remaining router got slower. Position 2 now holds C(45), compared with B(20): 45 > 2*20.
    old = route(("A", 10.0), ("B", 20.0), ("C", 45.0), ("D", 90.0))
    new = route(("A", 10.0), ("C", 45.0), ("D", 90.0))
    assert latency_spikes(old, new) == [(2, 20.0, 45.0)]
    assert diff(old, new)[0] == (2, "B", "C")            # the same shift also shows up as a "change"


@pytest.mark.parametrize("old,new", [([], []), (route("A"), []), ([], route("A"))])
def test_empty_inputs_are_safe(old, new) -> None:
    assert latency_spikes(old, new) == [] and diff(old, new)[:1] in ([], [("length", len(old), len(new))])
