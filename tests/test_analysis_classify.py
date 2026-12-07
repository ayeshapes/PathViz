"""Tests for analysis/classify.py. Pure functions: no network, no database, no clock.

Scenarios are written as one loss-percentage per hop (hop 1 first, ``None`` = unknown) and
the expected label string per hop. N = normal, R = rate_limited, S = silent, L = real_loss.
"""
from __future__ import annotations

import pytest

from analysis.classify import (DEFAULT_THRESHOLD_PCT, HopClass, Label, classify_trace,
                               classify_traces)

N, R, S, L = "normal", "rate_limited", "silent", "real_loss"


def trace(*losses: float | None) -> list[dict]:
    """Hop dicts with ttl = position + 1 and the given ``loss_pct``."""
    return [{"ttl": i, "ip": f"10.0.0.{i}", "loss_pct": x} for i, x in enumerate(losses, start=1)]


def labels(classes: list[HopClass]) -> list[str]:
    return [c.label.value for c in classes]


# ------------------------------------------------------------------ one trace, table-driven
SINGLE = [
    # id, losses, threshold, expected
    ("clean_path",                    [0, 0, 0, 0],               5.0, [N, N, N, N]),
    ("mid_hop_rate_limited",          [0, 0, 67, 0, 0],           5.0, [N, N, R, N, N]),
    ("mid_hop_silent",                [0, 100, 0, 0],             5.0, [N, S, N, N]),
    ("first_hop_silent",              [100, 0, 0],                5.0, [S, N, N]),
    ("real_loss_persists_to_the_end", [0, 0, 33, 33, 33, 33],     5.0, [N, N, L, L, L, L]),
    ("real_loss_with_varying_rate",   [0, 0, 33, 67, 33],         5.0, [N, N, L, L, L]),
    ("loss_that_clears_is_rate_limiting", [0, 33, 33, 0],         5.0, [N, R, R, N]),
    ("silent_hop_is_not_evidence_clean", [0, 33, 100, 0],         5.0, [N, R, S, N]),
    ("silent_hop_is_not_evidence_lossy", [0, 33, 100, 33],        5.0, [N, L, S, L]),
    ("destination_drops_all_icmp",    [0, 0, 0, 100, 100, 100],   5.0, [N, N, N, S, S, S]),
    ("destination_drops_icmp_single_hop_tail", [0, 0, 0, 100],    5.0, [N, N, N, S]),
    ("destination_rate_limits_icmp",  [0, 0, 0, 0, 67],           5.0, [N, N, N, N, R]),
    ("lossy_last_replier_before_dead_tail", [0, 0, 33, 100, 100], 5.0, [N, N, R, S, S]),
    ("whole_trace_silent",            [100, 100, 100],            5.0, [S, S, S]),
    ("below_threshold_is_normal",     [0, 4.9, 0],                5.0, [N, N, N]),
    ("exactly_at_threshold_is_normal", [0, 5.0, 0],               5.0, [N, N, N]),
    ("custom_threshold_ignores_10pct", [0, 10, 0],                20.0, [N, N, N]),
    ("custom_threshold_flags_10pct",  [0, 10, 0],                 5.0, [N, R, N]),
    ("zero_threshold_flags_any_loss", [0, 1, 0],                  0.0, [N, R, N]),
    ("unknown_loss_is_skipped",       [0, None, 0],               5.0, [N, N, N]),
    ("unknown_loss_does_not_break_persistence", [0, 33, None, 33], 5.0, [N, L, N, L]),
    ("empty_trace",                   [],                         5.0, []),
]


@pytest.mark.parametrize("name,losses,threshold,expected", SINGLE, ids=[s[0] for s in SINGLE])
def test_single_trace_scenarios(name: str, losses: list, threshold: float, expected: list[str]) -> None:
    assert labels(classify_trace(trace(*losses), threshold)) == expected


def test_default_threshold_is_five_percent() -> None:
    assert DEFAULT_THRESHOLD_PCT == 5.0
    assert labels(classify_trace(trace(0, 5.0, 5.1, 0))) == [N, N, R, N]


def test_ttl_numbers_are_kept_sorted_and_gaps_allowed() -> None:
    hops = [{"ttl": 7, "loss_pct": 0}, {"ttl": 2, "loss_pct": 100}, {"ttl": 4, "loss_pct": 0}]
    out = classify_trace(hops)
    assert [(c.ttl, c.label.value) for c in out] == [(2, S), (4, N), (7, N)]


def test_every_verdict_explains_itself() -> None:
    for _, losses, thr, _ in SINGLE:
        for c in classify_trace(trace(*losses), thr):
            assert isinstance(c.label, Label) and c.reason.endswith((".", ")"))


def test_the_dropping_destination_is_not_called_real_loss() -> None:
    out = classify_trace(trace(0, 0, 100, 100, 100))
    assert all(c.label is not Label.REAL_LOSS for c in out)
    assert "ICMP" in out[-1].reason


def test_as_dict_is_json_friendly() -> None:
    assert classify_trace(trace(100, 0))[0].as_dict() == {
        "ttl": 1, "label": "silent", "reason": classify_trace(trace(100, 0))[0].reason}


@pytest.mark.parametrize("bad", [-1.0, float("nan")])
def test_bad_threshold_is_rejected(bad: float) -> None:
    with pytest.raises(ValueError, match="threshold_pct"):
        classify_trace(trace(0), bad)
    with pytest.raises(ValueError, match="threshold_pct"):
        classify_traces([trace(0)], bad)


# ------------------------------------------------------------------ input shapes
def test_loss_is_derived_from_sent_and_received_when_loss_pct_is_missing() -> None:
    hops = [{"ttl": 1, "sent": 3, "received": 3}, {"ttl": 2, "sent": 3, "received": 2},
            {"ttl": 3, "sent": 3, "received": 3}]
    assert labels(classify_trace(hops)) == [N, R, N]


def test_legacy_tracert_hops_can_only_be_silent_or_normal() -> None:
    hops = [{"ttl": 1, "ip": "a", "rtt": 1.0}, {"ttl": 2, "ip": None, "rtt": None},
            {"ttl": 3, "ip": "c", "rtt": 9.0}]
    assert labels(classify_trace(hops)) == [N, S, N]


def test_explicit_none_loss_pct_means_unknown_not_legacy() -> None:
    assert labels(classify_trace([{"ttl": 1, "loss_pct": None, "rtt": None}])) == [N]


# ------------------------------------------------------------------ several traces
CLEAN, RATE = trace(0, 0, 0), trace(0, 67, 0)
REAL, SIL = trace(0, 33, 33), trace(0, 100, 0)

MULTI = [
    # id, traces oldest -> newest, expected labels for the newest trace's hops
    ("two_of_three_same_pattern",   [RATE, CLEAN, RATE],  [N, R, N]),
    ("one_of_three_is_not_enough",  [CLEAN, CLEAN, RATE], [N, N, N]),
    ("pattern_not_in_newest_still_counts_if_two_of_last_three", [RATE, RATE, CLEAN], [N, R, N]),
    ("three_of_three",              [RATE, RATE, RATE],   [N, R, N]),
    ("only_last_three_count",       [RATE, RATE, CLEAN, CLEAN, CLEAN], [N, N, N]),
    ("older_than_window_ignored_but_recent_two_count", [RATE, CLEAN, RATE, RATE], [N, R, N]),
    ("two_traces_need_both",        [RATE, RATE],         [N, R, N]),
    ("two_traces_one_bad_is_normal", [CLEAN, RATE],       [N, N, N]),
    ("single_trace_acts_alone",     [RATE],               [N, R, N]),
    ("three_different_labels_cancel", [RATE, SIL, REAL],  [N, N, N]),
    ("silent_two_of_three",         [SIL, SIL, CLEAN],    [N, S, N]),
    ("real_loss_two_of_three",      [REAL, CLEAN, REAL],  [N, L, L]),
]


@pytest.mark.parametrize("name,traces,expected", MULTI, ids=[m[0] for m in MULTI])
def test_multi_trace_scenarios(name: str, traces: list, expected: list[str]) -> None:
    assert labels(classify_traces(traces)) == expected


def test_three_different_labels_on_one_hop_cancel_out() -> None:
    # hop 2 is rate_limited, silent, real_loss in turn: 1 of 3 each -> normal (hop 3 is a separate case)
    a, b, c = trace(0, 67, 0), trace(0, 100, 0), trace(0, 33, 33)
    assert classify_traces([a, b, c])[1].label is Label.NORMAL


def test_multi_trace_reason_mentions_the_count() -> None:
    out = classify_traces([RATE, CLEAN, RATE])
    assert "2 of the last 3" in out[1].reason
    miss = classify_traces([CLEAN, CLEAN, RATE])
    assert "1 of the last 3" in miss[1].reason and "need 2" in miss[1].reason


def test_output_follows_the_newest_trace_and_missing_ttls_do_not_count() -> None:
    old = trace(0, 67)                        # no hop 3
    mid = trace(0, 67, 67, 0)
    new = trace(0, 67, 67, 0)                 # hop 4 exists in mid and new
    out = classify_traces([old, mid, new])
    assert [c.ttl for c in out] == [1, 2, 3, 4]
    assert labels(out) == [N, R, R, N]        # hop 3: mid + new = 2 hits, old has no hop 3
    assert labels(classify_traces([old, old, new]))[2] == N     # hop 3 seen lossy in only 1 trace


def test_custom_window_and_min_hits() -> None:
    traces = [RATE, CLEAN, CLEAN, RATE]
    assert labels(classify_traces(traces, window=4, min_hits=2)) == [N, R, N]
    assert labels(classify_traces(traces, window=3, min_hits=2)) == [N, N, N]
    assert labels(classify_traces(traces, window=1, min_hits=1)) == [N, R, N]
    assert labels(classify_traces(traces, window=4, min_hits=3)) == [N, N, N]


def test_threshold_is_passed_through_to_every_trace() -> None:
    t = trace(0, 10, 0)
    assert labels(classify_traces([t, t, t], threshold_pct=20)) == [N, N, N]
    assert labels(classify_traces([t, t, t], threshold_pct=5)) == [N, R, N]


def test_no_traces_gives_no_labels() -> None:
    assert classify_traces([]) == []
    assert classify_traces([[], []]) == []


@pytest.mark.parametrize("window,min_hits", [(0, 1), (3, 0), (2, 3), (-1, 1)])
def test_bad_window_arguments_are_rejected(window: int, min_hits: int) -> None:
    with pytest.raises(ValueError, match="window"):
        classify_traces([CLEAN], window=window, min_hits=min_hits)


def test_one_trace_has_no_seen_in_suffix() -> None:
    assert classify_traces([RATE]) == classify_trace(RATE)
