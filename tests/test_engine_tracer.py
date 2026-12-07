"""engine.tracer: flow_id behaviour (Paris-style flow control) and the ``on_hop`` stream. No network."""
from __future__ import annotations

import json
import threading
from typing import Callable

import pytest

from engine import tracer
from engine.probe import ProbeReply, ProbeResult, ReplyKind


class OneHop:
    """Fake transport: the destination answers the first probe."""

    def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
        return ProbeReply("192.0.2.9", ReplyKind.ECHO_REPLY, 1.0)


def test_trace_records_the_flow_id_it_used() -> None:
    result = tracer.trace("192.0.2.9", probes_per_hop=1, transport=OneHop(), flow_id=3,
                          resolver=lambda t: t)
    assert result.flow_id == 3 and result.reached


def test_flow_id_defaults_to_zero() -> None:
    assert tracer.trace("192.0.2.9", probes_per_hop=1, transport=OneHop(), resolver=lambda t: t).flow_id == 0


def test_out_of_range_flow_id_is_a_value_error_not_a_crash_mid_trace() -> None:
    with pytest.raises(ValueError, match="flow_id"):
        tracer.trace("192.0.2.9", transport=OneHop(), flow_id=-1, resolver=lambda t: t)


def test_cli_json_includes_the_flow_id(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    real = tracer.trace
    monkeypatch.setattr(tracer, "trace", lambda *a, **k: real(*a, transport=OneHop(), resolver=lambda t: t, **k))
    assert tracer.main(["192.0.2.9", "--json", "-q", "1", "-f", "4"]) == 0
    assert json.loads(capsys.readouterr().out)["flow_id"] == 4


# ------------------------------------------------------------------ on_hop streaming (T6)
WAIT = 5.0      # a safety net only: a test that needs it has already failed (deadlock = no streaming)


class Scripted:
    """Fake transport. ``kinds[ttl]`` is the reply kind (default: TTL exceeded from 10.0.0.<ttl>).

    ``before[ttl]`` runs inside the probe, in the pool thread, so a test can make hops finish in
    any order it likes (by blocking one on an Event that another sets).
    """

    def __init__(self, kinds: dict[int, ReplyKind] | None = None,
                 before: dict[int, Callable[[], None]] | None = None) -> None:
        self.kinds, self.before = kinds or {}, before or {}
        self.probed: list[int] = []
        self._lock = threading.Lock()

    def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
        with self._lock:
            self.probed.append(ttl)
        if ttl in self.before:
            self.before[ttl]()
        return ProbeReply(f"10.0.0.{ttl}", self.kinds.get(ttl, ReplyKind.TTL_EXCEEDED), float(ttl))


def _wait(ev: threading.Event) -> Callable[[], None]:
    def go() -> None:
        assert ev.wait(WAIT), "deadlock: the event this hop waits for was never set"
    return go


def _trace(transport: Scripted, **kw: object) -> tuple[tracer.TraceResult, list[tuple[int, list[ProbeResult]]]]:
    seen: list[tuple[int, list[ProbeResult]]] = []
    kw.setdefault("parallelism", 8)
    result = tracer.trace("192.0.2.9", probes_per_hop=2, transport=transport, resolver=lambda t: t,
                          on_hop=lambda ttl, probes: seen.append((ttl, list(probes))), **kw)  # type: ignore[arg-type]
    return result, seen


def test_parallel_trace_reports_hops_in_ttl_order_even_when_they_finish_out_of_order() -> None:
    done5 = threading.Event()
    # hop 5 (the destination) answers first; hops 1 and 2 are held back until it has.
    transport = Scripted({5: ReplyKind.ECHO_REPLY},
                         before={1: _wait(done5), 2: _wait(done5), 3: _wait(done5), 4: _wait(done5)})
    real = transport.probe

    def probe(ttl: int, key: int, timeout: float) -> ProbeReply | None:
        reply = real(ttl, key, timeout)
        if ttl == 5:
            done5.set()
        return reply
    transport.probe = probe                                  # type: ignore[method-assign]
    result, seen = _trace(transport)
    assert [ttl for ttl, _ in seen] == [1, 2, 3, 4, 5]
    assert all(len(p) == 2 and {x.ttl for x in p} == {t} for t, p in seen)    # whole hop, once
    assert result.ttls() == [1, 2, 3, 4, 5] and result.reached


def test_parallel_hops_are_streamed_as_they_complete_not_after_the_whole_trace() -> None:
    seen: list[int] = []
    first_reported = threading.Event()
    # hop 3 cannot even finish until hop 1 has been reported: with an end-of-trace batch this deadlocks.
    transport = Scripted({3: ReplyKind.ECHO_REPLY}, before={3: _wait(first_reported)})
    result = tracer.trace("192.0.2.9", probes_per_hop=1, parallelism=8, transport=transport,
                          resolver=lambda t: t,
                          on_hop=lambda ttl, probes: (seen.append(ttl), first_reported.set()))
    assert seen == [1, 2, 3] and result.reached


def test_on_hop_runs_in_the_calling_thread_never_in_a_pool_worker() -> None:
    threads: set[str] = set()
    tracer.trace("192.0.2.9", probes_per_hop=1, parallelism=4, transport=Scripted({3: ReplyKind.ECHO_REPLY}),
                 resolver=lambda t: t, on_hop=lambda ttl, probes: threads.add(threading.current_thread().name))
    assert threads == {threading.current_thread().name}


@pytest.mark.parametrize("end", [ReplyKind.ECHO_REPLY, ReplyKind.UNREACHABLE])
def test_streaming_stops_after_the_first_hop_that_ends_the_trace(end: ReplyKind) -> None:
    done6 = threading.Event()
    # hops 6 and 7 also "end the trace" (a second, later destination reply) and hop 6 finishes
    # *before* hop 4 does: it must still be discarded, never reported.
    transport = Scripted({4: end, 6: ReplyKind.ECHO_REPLY, 7: ReplyKind.ECHO_REPLY},
                         before={4: _wait(done6)})
    real = transport.probe

    def probe(ttl: int, key: int, timeout: float) -> ProbeReply | None:
        reply = real(ttl, key, timeout)
        if ttl == 6:
            done6.set()
        return reply
    transport.probe = probe                                  # type: ignore[method-assign]
    result, seen = _trace(transport)
    assert [ttl for ttl, _ in seen] == [1, 2, 3, 4]          # the ending hop is reported, nothing after it
    assert result.ttls() == [1, 2, 3, 4]                     # and the result agrees with the stream
    assert result.stop_reason == ("destination" if end is ReplyKind.ECHO_REPLY else "unreachable")


def test_parallel_stream_and_result_match_the_sequential_trace() -> None:
    kinds = {6: ReplyKind.ECHO_REPLY, 9: ReplyKind.ECHO_REPLY}
    seq, seen_seq = _trace(Scripted(kinds), parallelism=1)
    par, seen_par = _trace(Scripted(kinds), parallelism=8)
    assert seen_par == seen_seq and [t for t, _ in seen_par] == [1, 2, 3, 4, 5, 6]
    assert par.to_hops() == seq.to_hops() and par.stop_reason == seq.stop_reason == "destination"


def test_parallel_trace_without_an_end_streams_every_hop_up_to_max_ttl() -> None:
    result, seen = _trace(Scripted(), max_ttl=6)
    assert [t for t, _ in seen] == [1, 2, 3, 4, 5, 6] and result.stop_reason == "max_ttl"


def test_a_failing_callback_stops_the_parallel_trace_and_propagates() -> None:
    def boom(ttl: int, probes: list[ProbeResult]) -> None:
        raise RuntimeError("client went away")
    with pytest.raises(RuntimeError, match="client went away"):
        tracer.trace("192.0.2.9", probes_per_hop=1, parallelism=4, transport=Scripted({9: ReplyKind.ECHO_REPLY}),
                     resolver=lambda t: t, on_hop=boom)


def test_hop_dict_is_exactly_what_to_hops_stores_for_that_ttl() -> None:
    result, seen = _trace(Scripted({3: ReplyKind.ECHO_REPLY}), parallelism=1)
    assert [tracer.hop_dict(ttl, probes) for ttl, probes in seen] == result.to_hops()
    lost = [ProbeResult(2, 0, None, None), ProbeResult(2, 1, "10.0.0.2", 4.0, ReplyKind.TTL_EXCEEDED)]
    h = tracer.hop_dict(2, lost[::-1])                        # probe order must not matter
    assert h["ip"] == "10.0.0.2" and h["rtts"] == [None, 4.0] and h["loss_pct"] == 50.0
    json.dumps(h)                                             # JSON-safe: the SSE stream sends it as is
