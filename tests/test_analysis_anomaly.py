"""Tests for analysis/anomaly.py: three detectors on one series, and bottleneck detection."""
from __future__ import annotations

import pytest

from analysis.anomaly import (Method, classic_z, compare_methods, detect, find_bottleneck, robust_z,
                              scan, series_by_ttl, typical_rtts)
from compare import latency_spikes

BASE = [10.0, 10.2, 9.8, 10.1, 9.9, 10.3, 9.7, 10.0, 10.2, 9.9, 10.1, 9.8]   # 12 quiet runs


def flags(points) -> list[bool]:
    return [p.flagged for p in points]


# ------------------------------------------------------------------ the two z-scores
def test_robust_z_matches_the_formula_by_hand() -> None:
    # median 3, |deviations| = 2 1 0 1 2 -> MAD 1;  0.6745 * (10 - 3) / 1
    assert robust_z(10, [1, 2, 3, 4, 5]) == pytest.approx(0.6745 * 7)
    assert robust_z(3, [1, 2, 3, 4, 5]) == 0.0
    assert robust_z(0, [1, 2, 3, 4, 5]) == pytest.approx(-0.6745 * 3)


def test_one_wild_baseline_value_destroys_plain_z_but_not_robust_z() -> None:
    dirty = BASE + [500.0]
    assert robust_z(30, dirty) > 3.5 > classic_z(30, dirty)      # 30 ms is still obviously slow


def test_mad_zero_falls_back_to_mean_absolute_deviation() -> None:
    base = [10.0] * 6 + [11.0, 11.0]            # median 10, MAD 0, meanAD 0.25
    assert robust_z(12, base) == pytest.approx(2 / (1.253314 * 0.25))


def test_flat_window_uses_the_floor_instead_of_dividing_by_zero() -> None:
    assert robust_z(14, [10.0] * 10) == pytest.approx(4.0)               # (14 - 10) / 1 ms
    assert robust_z(14, [10.0] * 10, floor_ms=2.0) == pytest.approx(2.0)
    assert robust_z(10, [10.0] * 10) == 0.0
    assert classic_z(14, [10.0] * 10) == pytest.approx(4.0)


def test_classic_z_matches_the_formula_by_hand() -> None:
    # mean 3, sample stddev sqrt(2.5)
    assert classic_z(10, [1, 2, 3, 4, 5]) == pytest.approx(7 / 2.5 ** 0.5)


# ------------------------------------------------------------------ MAD detection on a series
def test_one_slow_run_exceeds_but_is_not_flagged() -> None:
    pts = detect(BASE + [30.0] + BASE)
    assert pts[12].exceeds and not pts[12].flagged
    assert not any(flags(pts))


def test_two_consecutive_slow_runs_flag_the_second() -> None:
    pts = detect(BASE + [30.0, 31.0, 10.0])
    assert [p.exceeds for p in pts[12:]] == [True, True, False]
    assert [p.flagged for p in pts[12:]] == [False, True, False]


def test_three_slow_runs_stay_flagged() -> None:
    pts = detect(BASE + [30.0, 31.0, 32.0])
    assert [p.flagged for p in pts[12:]] == [False, True, True]


def test_a_non_consecutive_pair_is_not_flagged() -> None:
    assert not any(flags(detect(BASE + [30.0, 10.0, 30.0])))


def test_a_faster_hop_is_not_an_anomaly() -> None:
    assert not any(p.exceeds for p in detect(BASE + [1.0, 1.0, 1.0]))


def test_not_enough_history_gives_unknown_not_normal() -> None:
    pts = detect(BASE[:9] + [99.0])
    assert all(p.score is None and not p.exceeds for p in pts)
    assert detect(BASE[:10] + [99.0])[10].score is not None


def test_lost_runs_are_skipped_in_the_baseline_and_break_the_streak() -> None:
    series = BASE + [None, None, 30.0, None, 30.0]
    pts = detect(series)
    assert pts[12].score is None and not pts[12].exceeds
    assert pts[14].exceeds and pts[16].exceeds and not any(flags(pts))     # None in between resets


def test_baseline_is_only_the_previous_window_runs() -> None:
    series = [10.0, 10.1] * 6 + [50.0, 50.1] * 6 + [50.0]                   # level shift, then steady
    short = detect(series, window=12)
    assert short[-1].baseline == pytest.approx(50.05) and not short[-1].exceeds
    assert short[12].exceeds                                                # the shift itself is seen


def test_baseline_excludes_the_run_being_judged() -> None:
    p = detect(BASE + [30.0])[12]
    assert p.baseline == pytest.approx(10.0, abs=0.1) and p.value == 30.0


def test_custom_threshold_and_consecutive() -> None:
    series = BASE + [30.0]
    assert detect(series, threshold=1e6)[12].exceeds is False
    assert detect(series, consecutive=1)[12].flagged is True


@pytest.mark.parametrize("kwargs", [{"window": 1}, {"min_samples": 1}, {"window": 5, "min_samples": 6},
                                    {"consecutive": 0}])
def test_bad_arguments_are_rejected(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        detect(BASE, **kwargs)


def test_point_as_dict() -> None:
    d = detect(BASE + [30.0])[12].as_dict()
    assert d["index"] == 12 and d["exceeds"] is True and set(d) == {
        "index", "value", "score", "baseline", "exceeds", "flagged"}


# ------------------------------------------------------------------ comparing the three
def test_plain_z_is_masked_by_its_own_first_slow_run_but_mad_is_not() -> None:
    series = BASE + [30.0, 30.0]                       # a sustained jump: 10 ms -> 30 ms
    res = compare_methods(series)
    mad, z = res[Method.MAD], res[Method.ZSCORE]
    assert mad[12].exceeds and z[12].exceeds           # the first slow run is obvious to both
    assert mad[13].exceeds and not z[13].exceeds       # ...but it inflated the stddev: z now says normal
    assert mad[13].flagged and not z[13].flagged       # so only MAD completes the 2-run pattern
    assert z[13].score < 3.5 < mad[13].score


def test_ratio_rule_is_the_old_compare_rule() -> None:
    series = [10.0, 21.0, 10.0, 20.0, 5.0, 11.0, 0.0, 3.0, None, 9.0, 18.5, 40.0]
    ratio = detect(series, Method.RATIO)
    for i in range(1, len(series)):
        old = latency_spikes([{"ttl": 1, "rtt": series[i - 1]}], [{"ttl": 1, "rtt": series[i]}])
        assert ratio[i].exceeds == bool(old), (i, series[i - 1], series[i])
    assert ratio[0].score is None


def test_ratio_flags_a_single_run_by_default_unlike_mad() -> None:
    series = BASE + [30.0]
    r = compare_methods(series)
    assert r[Method.RATIO][12].flagged and not r[Method.MAD][12].flagged


def test_ratio_needs_no_history() -> None:
    p = detect([10.0, 25.0], Method.RATIO)
    assert p[1].score == 2.5 and p[1].baseline == 10.0 and p[1].flagged


def test_compare_methods_returns_all_three_and_rejects_shared_thresholds() -> None:
    assert set(compare_methods(BASE)) == set(Method)
    with pytest.raises(ValueError):
        compare_methods(BASE, threshold=2.0)


def test_method_accepts_its_string_value() -> None:
    assert detect(BASE, "mad") == detect(BASE, Method.MAD)


# ------------------------------------------------------------------ from stored hops
def test_series_by_ttl_prefers_median_then_rtt_and_pads_missing_hops() -> None:
    t1 = [{"ttl": 1, "rtt": 5.0, "median": 4.0}, {"ttl": 2, "rtt": 9.0}]
    t2 = [{"ttl": 1, "rtt": 6.0, "median": 5.0}]
    t3 = [{"ttl": 1, "rtt": None, "median": None}, {"ttl": 2, "rtt": 8.0}, {"ttl": 3, "rtt": 1.0}]
    assert series_by_ttl([t1, t2, t3]) == {1: [4.0, 5.0, None], 2: [9.0, None, 8.0], 3: [None, None, 1.0]}


def test_scan_runs_the_detector_for_every_ttl() -> None:
    traces = [[{"ttl": 1, "rtt": v}, {"ttl": 2, "rtt": v * 2}] for v in BASE + [30.0, 31.0]]
    res = scan(traces)
    assert set(res) == {1, 2} and res[1][-1].flagged and res[2][-1].flagged
    assert not res[1][5].flagged


# ------------------------------------------------------------------ bottleneck
@pytest.mark.parametrize("name,rtts,expected", [
    ("clear_persistent_step",    {1: 1, 2: 2, 3: 3, 4: 80, 5: 82, 6: 85}, 4),
    ("slow_responder_not_a_bottleneck", {1: 1, 2: 2, 3: 60, 4: 4, 5: 5}, None),
    ("gradual_growth_has_no_step", {1: 1, 2: 10, 3: 19, 4: 28, 5: 37},    None),
    ("largest_of_two_steps",     {1: 1, 2: 25, 3: 27, 4: 100, 5: 102},    4),
    ("step_only_at_last_hop",    {1: 1, 2: 2, 3: 3, 4: 90},               None),
    ("silent_hop_is_skipped",    {1: 1, 2: None, 3: 50, 4: 52},           3),
    ("small_dip_is_tolerated",   {1: 1, 2: 50, 3: 42},                    2),
    ("first_hop_cannot_be_a_step", {1: 80, 2: 81, 3: 82},                 None),
    ("step_below_minimum",       {1: 1, 2: 8, 3: 9},                      None),
    ("one_hop",                  {1: 5},                                  None),
    ("empty",                    {},                                      None),
    ("unsorted_keys",            {4: 80, 1: 1, 3: 3, 2: 2, 5: 82},        4),
])
def test_bottleneck_scenarios(name: str, rtts: dict, expected: int | None) -> None:
    b = find_bottleneck(rtts)
    assert (b.ttl if b else None) == expected


def test_bottleneck_reports_the_step() -> None:
    b = find_bottleneck({1: 1.0, 2: 2.0, 3: 3.0, 4: 80.0, 5: 82.0})
    assert (b.ttl, b.step_ms, b.before_ms, b.after_ms) == (4, 77.0, 3.0, 80.0)
    assert b.as_dict() == {"ttl": 4, "step_ms": 77.0, "before_ms": 3.0, "after_ms": 80.0}


def test_persist_and_min_step_are_configurable() -> None:
    rtts = {1: 1, 2: 50, 3: 42}
    assert find_bottleneck(rtts, persist=1.0) is None
    assert find_bottleneck(rtts, min_step_ms=60) is None
    assert find_bottleneck(rtts, persist=0.5).ttl == 2


@pytest.mark.parametrize("kwargs", [{"min_step_ms": 0}, {"persist": 0}, {"persist": 1.5}])
def test_bottleneck_bad_arguments(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        find_bottleneck({1: 1, 2: 2}, **kwargs)


def test_typical_rtts_is_a_median_over_the_last_runs() -> None:
    traces = [[{"ttl": 1, "rtt": v}, {"ttl": 2, "rtt": None}] for v in (1000.0, 5.0, 6.0, 7.0, 90.0, 8.0)]
    # last 5 runs: 5 6 7 90 8 -> median 7: one wild run does not move it
    assert typical_rtts(traces, last=5) == {1: 7.0, 2: None}
