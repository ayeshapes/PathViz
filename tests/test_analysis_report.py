"""Tests for analysis/report.py: events that start with a run, and the per-run report."""
from __future__ import annotations

from analysis.report import build_report, detect_events

QUIET = [10.0, 10.2, 9.8, 10.1, 9.9, 10.3, 9.7, 10.0, 10.2, 9.9, 10.1, 9.8]
FLAT = [1.0, 2.0, 3.0, 4.0]                      # no step: no bottleneck


def run(rtts: list[float | None], ips: list[str | None] | None = None) -> dict:
    """A stored-run dict; hop i has ttl i+1, the given RTT and a default ip 10.0.0.<ttl>."""
    ips = ips or [f"10.0.0.{i}" for i in range(1, len(rtts) + 1)]
    return {"hops": [{"ttl": i, "ip": ip, "rtt": r} for i, (r, ip) in enumerate(zip(rtts, ips), start=1)]}


def kinds(events) -> list[str]:
    return [e.kind for e in events]


# ------------------------------------------------------------------ events
def test_no_runs_no_events() -> None:
    assert detect_events([]) == []


def test_first_run_has_no_route_change() -> None:
    assert detect_events([run(FLAT)]) == []


def test_identical_runs_raise_nothing() -> None:
    assert detect_events([run(FLAT)] * 6) == []


def test_an_inserted_hop_is_one_route_change_event() -> None:
    old = run([1, 2, 3], ["A", "B", "C"])
    new = run([1, 2, 2.5, 3], ["A", "X", "B", "C"])
    ev = detect_events([old, new])
    assert kinds(ev) == ["route_change"] and ev[0].ttl == 2 and "X" in ev[0].message
    assert ev[0].detail == {"op": "inserted", "old": None, "new": "X"}


def test_a_replaced_hop_and_a_removed_hop() -> None:
    rep = detect_events([run([1, 2, 3], ["A", "B", "C"]), run([1, 2, 3], ["A", "X", "C"])])
    assert rep[0].message == "Hop 2: B -> X"
    rem = detect_events([run([1, 2, 3], ["A", "B", "C"]), run([1, 3], ["A", "C"])])
    assert rem[0].kind == "route_change" and rem[0].detail["op"] == "removed" and rem[0].ttl == 2


def test_a_hop_that_goes_silent_is_not_a_route_change() -> None:
    old, new = run([1, 2, 3], ["A", "B", "C"]), run([1, None, 3], ["A", None, "C"])
    assert detect_events([old, new]) == []


def test_anomaly_event_appears_once_on_the_second_slow_run() -> None:
    runs = [run([v, 5.0]) for v in QUIET]
    assert detect_events(runs) == []
    runs.append(run([30.0, 5.0]))
    assert detect_events(runs) == []                         # one slow run is not yet an event
    runs.append(run([31.0, 5.0]))
    ev = detect_events(runs)
    assert kinds(ev) == ["anomaly"] and ev[0].ttl == 1 and ev[0].detail["method"] == "mad"
    assert ev[0].detail["value"] == 31.0 and "robust z" in ev[0].message
    runs.append(run([32.0, 5.0]))
    assert detect_events(runs) == []                         # still anomalous, but not new


def test_a_recovered_hop_can_raise_again_later() -> None:
    runs = [run([v]) for v in QUIET] + [run([30.0]), run([31.0]), run([10.0])]
    assert detect_events(runs) == []                         # recovered: nothing new
    runs += [run([40.0]), run([41.0])]
    assert kinds(detect_events(runs)) == ["anomaly"]


def test_bottleneck_event_is_raised_when_it_first_appears_and_not_again() -> None:
    step = [1.0, 2.0, 3.0, 80.0, 82.0, 85.0]
    assert kinds(detect_events([run(step)])) == ["bottleneck"]
    ev = detect_events([run(step)] * 3)
    assert ev == []                                          # same bottleneck as the run before
    moved = [1.0, 2.0, 3.0, 4.0, 5.0, 90.0, 92.0]
    # the "typical" RTT is a median over the last 5 runs, so the bottleneck only moves
    # once most of those runs show the new shape
    assert detect_events([run(step)] * 5 + [run(moved)] * 2) == []
    later = detect_events([run(step)] * 5 + [run(moved)] * 3)
    assert [(e.kind, e.ttl) for e in later] == [("bottleneck", 6)]


def test_events_are_json_ready_for_the_database() -> None:
    e = detect_events([run([1, 2, 3], ["A", "B", "C"]), run([1, 2, 3], ["A", "X", "C"])])[0]
    assert set(e.as_dict()) == {"kind", "ttl", "message", "detail"}


def test_custom_threshold_and_window_are_honoured() -> None:
    runs = [run([v]) for v in QUIET] + [run([30.0]), run([31.0])]
    assert detect_events(runs, threshold=1e6) == []
    assert kinds(detect_events(runs, window=12, threshold=3.5)) == ["anomaly"]


# ------------------------------------------------------------------ report
def test_report_for_no_runs_is_empty_but_complete() -> None:
    r = build_report([])
    assert r["stability"]["score"] is None and r["route_diff"] == [] and r["detectors"] == {}
    assert r["bottleneck"] is None


def test_report_stability_and_route_diff() -> None:
    abc, axc = run([1, 2, 3], ["A", "B", "C"]), run([1, 2, 3], ["A", "X", "C"])
    r = build_report([abc, abc, abc, axc])
    assert r["stability"]["score"] == 0.75 and r["stability"]["modal_path"] == ["A", "B", "C"]
    assert "nodes" not in r["stability"]
    assert [(o["kind"], o["old"], o["new"]) for o in r["route_diff"]] == [("replaced", "B", "X")]


def test_report_route_diff_includes_silent_hop_edits() -> None:
    r = build_report([run([1, 2, 3], ["A", "B", "C"]), run([1, None, 3], ["A", None, "C"])])
    assert [o["kind"] for o in r["route_diff"]] == ["replaced"] and r["route_diff"][0]["cost"] == 0.2


def test_report_lists_all_three_detectors_per_hop() -> None:
    runs = [run([v, 5.0]) for v in QUIET] + [run([30.0, 5.0]), run([30.0, 5.0])]
    d = build_report(runs)["detectors"]
    assert set(d) == {1, 2} and set(d[1]) == {"mad", "zscore", "ratio"}
    assert d[1]["mad"]["flagged"] is True and d[1]["zscore"]["flagged"] is False   # the masking effect
    # the old 2x rule only fires on the step itself; on the second 30 ms run (30 / 30) it has forgotten it
    assert d[1]["ratio"]["flagged"] is False and d[1]["ratio"]["score"] == 1.0
    assert d[2]["mad"]["flagged"] is False
    assert d[1]["mad"]["score"] > 3.5


def test_report_detectors_are_unknown_not_normal_with_little_history() -> None:
    d = build_report([run([1.0]), run([50.0])])["detectors"][1]
    assert d["mad"]["score"] is None and d["zscore"]["score"] is None
    assert d["ratio"]["score"] == 50.0 and d["ratio"]["flagged"] is True


def test_report_bottleneck() -> None:
    r = build_report([run([1.0, 2.0, 3.0, 80.0, 82.0])] * 3)
    assert r["bottleneck"]["ttl"] == 4 and build_report([run(FLAT)])["bottleneck"] is None


def test_report_works_on_legacy_hops_without_statistics() -> None:
    legacy = {"hops": [{"ttl": 1, "ip": "A", "rtt": 3.0}, {"ttl": 2, "ip": None, "rtt": None}]}
    r = build_report([legacy, legacy])
    assert r["stability"]["score"] == 1.0 and r["route_diff"] == []
