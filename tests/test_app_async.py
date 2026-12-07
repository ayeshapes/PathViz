"""Async traces: POST /api/trace?async=1, the job registry and the SSE stream. No network, no real probes.

Tracing is replaced by a scripted stand-in for ``engine.runner.run_trace`` that reports hops through
``on_hop`` exactly as the Scapy engine does; one test runs the real ``engine.tracer`` over a fake transport.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Callable

import pytest

import app as app_module
import config
from engine import tracer
from engine.errors import PrivilegeError
from engine.probe import ProbeReply, ProbeResult, ReplyKind
from engine.runner import TracedHops
from intel import geo as geo_module
from storage import db as store

WAIT = 5.0      # safety net so a broken test fails instead of hanging; never reached by a passing one


def _probes(ttl: int, ip: str | None = None, rtt: float = 1.0) -> list[ProbeResult]:
    ip = ip or f"10.0.0.{ttl}"
    return [ProbeResult(ttl, 0, ip, rtt, ReplyKind.TTL_EXCEEDED), ProbeResult(ttl, 1, ip, rtt + 1, ReplyKind.TTL_EXCEEDED)]


class Engine:
    """Stand-in for ``run_trace``: reports ``ttls`` through ``on_hop`` (like the Scapy engine) and returns the hops.

    ``gate``: if set, the trace reports hop 1, then blocks until the test sets it, then reports the rest.
    ``fail``: an exception to raise after the first hop. ``live``: False behaves like the OS fallback (no ``on_hop``).
    """

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.ttls = [1, 2, 3]
        self.gate: threading.Event | None = None
        self.fail: BaseException | None = None
        self.live = True

    def __call__(self, target: str, max_hops: int, on_hop: Callable[..., None] | None = None) -> TracedHops:
        self.calls.append({"target": target, "max_hops": max_hops, "on_hop": on_hop})
        for n, ttl in enumerate(self.ttls):
            if self.live and on_hop:
                on_hop(ttl, _probes(ttl))
            if n == 0:
                if self.gate is not None:
                    assert self.gate.wait(WAIT), "the test never opened the gate"
                if self.fail is not None:
                    raise self.fail
        hops = TracedHops(tracer.hop_dict(t, _probes(t)) for t in self.ttls)
        hops.flow_id, hops.engine = 0, "scapy"
        return hops


@pytest.fixture()
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(geo_module.urllib.request, "urlopen",
                        lambda *a, **k: pytest.fail("live network call attempted"))
    monkeypatch.setattr(geo_module, "geo_cache", {})                     # all test IPs are private: labelled locally
    eng = Engine()
    monkeypatch.setattr(app_module, "run_trace", eng)
    monkeypatch.setattr(app_module, "jobs", app_module.JobRegistry(4, 300))
    monkeypatch.setattr(app_module, "settings", config.load({"PATHVIZ_SSE_HEARTBEAT_SECONDS": "0.1"}))
    return eng


@pytest.fixture()
def client(engine: Engine):
    return app_module.app.test_client()


def start(client, target: str = "example.com"):
    return client.post("/api/trace?async=1", json={"target": target})


def read(client, job: str, **headers: str) -> list[tuple[int | None, str, dict]]:
    """Open the event stream, read it to its end and parse it into ``(id, event, data)``."""
    r = client.get(f"/api/trace/{job}/events", headers=headers)
    assert r.status_code == 200
    return parse(r.get_data(as_text=True))


def parse(text: str) -> list[tuple[int | None, str, dict]]:
    out = []
    for block in text.split("\n\n"):
        lines = [ln for ln in block.split("\n") if ln and not ln.startswith(":")]    # ':' lines are comments
        if lines:
            f = {k: v for k, _, v in (ln.partition(": ") for ln in lines)}
            out.append((int(f["id"]), f["event"], json.loads(f["data"])))
    return out


# ------------------------------------------------------------------ starting a job
def test_async_post_returns_a_job_id_and_runs_the_trace_in_the_background(client, engine: Engine) -> None:
    r = start(client)
    body = r.get_json()
    assert r.status_code == 202 and set(body) == {"job"} and isinstance(body["job"], str)
    read(client, body["job"])                                            # wait for it to end
    assert [c["target"] for c in engine.calls] == ["example.com"] and engine.calls[0]["max_hops"] == 20


def test_async_flag_accepts_the_usual_truthy_spellings_and_nothing_else(client, engine: Engine) -> None:
    for value in ("1", "true", "YES"):
        assert client.post(f"/api/trace?async={value}", json={"target": "a.test"}).status_code == 202
    for value in ("0", "", "no"):
        body = client.post(f"/api/trace?async={value}", json={"target": "a.test"}).get_json()
        assert "hops" in body and "job" not in body                      # the ordinary synchronous answer


def test_plain_post_is_unchanged_and_does_not_pass_on_hop(client, engine: Engine) -> None:
    body = client.post("/api/trace", json={"target": "example.com"}).get_json()
    assert {"id", "target", "ts", "flow_id", "hops", "stability", "route_diff", "bottleneck",
            "events", "changes", "spikes"} <= set(body)
    assert engine.calls[0]["on_hop"] is None


@pytest.mark.parametrize("bad", ["", "-flag", "a b", "x;rm -rf /"])
def test_async_post_validates_the_target_before_starting_anything(client, engine: Engine, bad: str) -> None:
    assert start(client, bad).status_code == 400
    assert engine.calls == [] and len(app_module.jobs) == 0


# ------------------------------------------------------------------ the event stream
def test_stream_has_the_hop_events_in_order_then_done_with_the_run_id(client) -> None:
    job = start(client).get_json()["job"]
    r = client.get(f"/api/trace/{job}/events")
    assert r.mimetype == "text/event-stream" and "no-cache" in r.headers["Cache-Control"]
    events = parse(r.get_data(as_text=True))
    assert [(i, name) for i, name, _ in events] == [(0, "hop"), (1, "hop"), (2, "hop"), (3, "done")]
    assert [d["ttl"] for _, name, d in events if name == "hop"] == [1, 2, 3]
    hop = events[0][2]
    assert hop["ip"] == "10.0.0.1" and hop["rtts"] == [1.0, 2.0] and hop["sent"] == 2 and "loss_pct" in hop
    rid = events[-1][2]["run"]
    assert client.get(f"/api/run/{rid}").status_code == 200              # the full view the UI loads next
    assert store.get(rid)["target"] == "example.com"


def test_the_wire_format_is_plain_sse() -> None:
    assert app_module.sse_frame(3, "hop", {"a": "x\ny"}) == 'id: 3\nevent: hop\ndata: {"a":"x\\ny"}\n\n'


def test_hops_are_delivered_while_the_trace_is_still_running(client, engine: Engine) -> None:
    engine.gate = threading.Event()
    job = start(client).get_json()["job"]
    r = client.get(f"/api/trace/{job}/events", buffered=False)
    chunks = iter(r.response)
    first = next(chunks).decode()
    assert "event: hop" in first and '"ttl":1' in first and "event: done" not in first
    assert app_module.jobs.get(job).finished_at is None                  # ...and the trace has not ended
    engine.gate.set()
    rest = b"".join(chunks).decode()
    assert "event: done" in rest and '"ttl":3' in rest
    r.close()


def test_a_late_reader_gets_the_whole_log_replayed(client) -> None:
    job = start(client).get_json()["job"]
    first, second = read(client, job), read(client, job)                 # job long finished by the second read
    assert first == second and first[-1][1] == "done"


def test_last_event_id_resumes_after_that_event(client) -> None:
    job = start(client).get_json()["job"]
    full = read(client, job)
    assert [i for i, _, _ in read(client, job, **{"Last-Event-ID": "1"})] == [2, 3]
    assert read(client, job, **{"Last-Event-ID": "3"}) == []             # already saw the end: stream just closes
    assert read(client, job, **{"Last-Event-ID": "junk"}) == full


@pytest.mark.parametrize("header,expected", [(None, 0), ("", 0), ("x", 0), ("-7", 0), ("0", 1), (" 4", 5), ("12", 13)])
def test_resume_index(header: str | None, expected: int) -> None:
    assert app_module.resume_index(header) == expected


def test_an_idle_stream_sends_keepalive_comments(client, engine: Engine) -> None:
    engine.gate = threading.Event()
    engine.ttls = [1]
    job = start(client).get_json()["job"]
    r = client.get(f"/api/trace/{job}/events", buffered=False)
    chunks = iter(r.response)
    assert "event: hop" in next(chunks).decode()                         # hop 1 first
    assert b": keepalive\n\n" in next(chunks)                            # then silence -> heartbeat (0.1 s here)
    engine.gate.set()
    assert "event: done" in b"".join(chunks).decode()
    r.close()


def test_unknown_job_is_404(client) -> None:
    r = client.get("/api/trace/nope/events")
    assert r.status_code == 404 and r.get_json() == {"error": "Job not found"}


def test_the_os_fallback_job_has_no_hop_events_only_the_final_one(client, engine: Engine) -> None:
    engine.live = False
    events = read(client, start(client).get_json()["job"])
    assert [name for _, name, _ in events] == ["done"]


# ------------------------------------------------------------------ errors
@pytest.mark.parametrize("exc,message", [
    (ValueError("Cannot resolve 'x' to an IPv4 address"), "Cannot resolve 'x' to an IPv4 address"),
    (PrivilegeError("need root"), "need root"),
    (RuntimeError("secret internals: /etc/passwd"), "Trace failed"),     # not user-facing: never leaked
])
def test_a_failing_trace_ends_the_stream_with_an_error_event(client, engine: Engine, exc: BaseException,
                                                             message: str) -> None:
    engine.fail = exc
    events = read(client, start(client).get_json()["job"])
    assert [name for _, name, _ in events] == ["hop", "error"]           # the hop reported before the failure is kept
    assert events[-1][2] == {"error": message}
    assert store.targets() == []                                         # nothing half-saved


# ------------------------------------------------------------------ concurrency limit
def test_more_than_the_limit_is_refused_with_429_and_the_slot_is_free_again_at_done(client, engine: Engine,
                                                                                    monkeypatch) -> None:
    monkeypatch.setattr(app_module, "jobs", app_module.JobRegistry(1, 300))
    engine.gate = threading.Event()
    first = start(client).get_json()["job"]
    refused = start(client)
    assert refused.status_code == 429 and "limit 1" in refused.get_json()["error"]
    assert len(app_module.jobs) == 1 and len(engine.calls) == 1          # the refused request started nothing
    engine.gate.set()
    assert read(client, first)[-1][1] == "done"
    assert start(client).status_code == 202                              # no race: the slot is released before 'done'


def test_a_failed_trace_also_gives_its_slot_back(client, engine: Engine, monkeypatch) -> None:
    monkeypatch.setattr(app_module, "jobs", app_module.JobRegistry(1, 300))
    engine.fail = RuntimeError("boom")
    assert read(client, start(client).get_json()["job"])[-1][1] == "error"
    engine.fail = None
    assert start(client).status_code == 202


def test_at_most_the_limit_run_at_once() -> None:
    reg = app_module.JobRegistry(2, 300)
    gate, inside, lock = threading.Event(), [0, 0], threading.Lock()     # [current, peak]

    def run(emit: Callable[..., None]) -> int:
        with lock:
            inside[0] += 1
            inside[1] = max(inside[1], inside[0])
        assert gate.wait(WAIT)
        with lock:
            inside[0] -= 1
        return 1
    started = [reg.start(run) for _ in range(5)]
    assert sum(j is not None for j in started) == 2
    gate.set()
    for j in started:
        if j:
            with j.cond:
                assert j.cond.wait_for(lambda: j.finished_at is not None, WAIT)
    assert inside[1] == 2


def test_the_slot_is_not_leaked_when_a_thread_cannot_be_started(monkeypatch: pytest.MonkeyPatch) -> None:
    reg = app_module.JobRegistry(1, 300)

    class NoThreads:
        def __init__(self, *a: Any, **k: Any) -> None: ...
        def start(self) -> None:
            raise RuntimeError("can't start new thread")
    with monkeypatch.context() as m:
        m.setattr(app_module.threading, "Thread", NoThreads)
        with pytest.raises(RuntimeError):
            reg.start(lambda emit: 1)
    assert len(reg) == 0 and reg.start(lambda emit: 1) is not None       # the single slot is still usable


# ------------------------------------------------------------------ expiry
class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _finished(reg: app_module.JobRegistry, run: Callable[..., int] = lambda emit: 7) -> app_module.Job:
    job = reg.start(run)
    assert job is not None
    with job.cond:
        assert job.cond.wait_for(lambda: job.finished_at is not None, WAIT)
    return job


def test_finished_jobs_expire_after_the_ttl() -> None:
    clock = Clock()
    reg = app_module.JobRegistry(4, 300, clock)
    job = _finished(reg)
    clock.t += 299
    assert reg.get(job.id) is job
    clock.t += 1
    assert reg.get(job.id) is None and len(reg) == 0


def test_expiry_is_measured_from_the_final_event_and_never_touches_running_jobs() -> None:
    clock, gate = Clock(), threading.Event()
    reg = app_module.JobRegistry(4, 300, clock)
    running = reg.start(lambda emit: (gate.wait(WAIT), 1)[1])
    clock.t += 10_000
    assert reg.get(running.id) is running                                # a long-running trace is not "expired"
    gate.set()
    with running.cond:
        assert running.cond.wait_for(lambda: running.finished_at is not None, WAIT)
    clock.t += 299
    assert reg.get(running.id) is running                                # the TTL started when it finished
    clock.t += 1
    assert reg.get(running.id) is None


def test_starting_a_job_sweeps_the_expired_ones() -> None:
    clock = Clock()
    reg = app_module.JobRegistry(4, 300, clock)
    _finished(reg)
    _finished(reg)
    clock.t += 300
    _finished(reg)
    assert len(reg) == 1


def test_an_expired_job_is_404_over_http(client, monkeypatch) -> None:
    clock = Clock()
    monkeypatch.setattr(app_module, "jobs", app_module.JobRegistry(4, 300, clock))
    job = start(client).get_json()["job"]
    read(client, job)
    clock.t += 301
    assert client.get(f"/api/trace/{job}/events").status_code == 404


def test_nothing_can_be_emitted_after_the_final_event() -> None:
    job = app_module.Job("x", Clock())
    job.emit("done", {"run": 1})
    job.emit("hop", {"ttl": 9})
    job.emit("error", {"error": "late"})
    assert job.events == [("done", {"run": 1})]


# ------------------------------------------------------------------ the real tracer behind the stream
class Path3:
    """Fake transport: 10.0.0.<ttl> at every hop, the destination answers at hop 3 (slow early hops finish last)."""

    def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
        kind = ReplyKind.ECHO_REPLY if ttl == 3 else ReplyKind.TTL_EXCEEDED
        return ProbeReply(f"10.0.0.{ttl}", kind, float(ttl))


def test_parallel_scapy_trace_streams_the_same_hops_it_finally_saves(client, engine: Engine, monkeypatch) -> None:
    def real_engine(target: str, max_hops: int, on_hop: Callable[..., None] | None = None) -> TracedHops:
        result = tracer.trace(target, max_ttl=max_hops, probes_per_hop=2, parallelism=8, transport=Path3(),
                              resolver=lambda t: t, on_hop=on_hop)
        hops = TracedHops(result.to_hops())
        hops.flow_id, hops.engine = result.flow_id, "scapy"
        return hops
    monkeypatch.setattr(app_module, "run_trace", real_engine)
    events = read(client, start(client).get_json()["job"])
    streamed = [d for _, name, d in events if name == "hop"]
    assert [d["ttl"] for d in streamed] == [1, 2, 3]                     # parallelism 8, 20 TTLs probed, 3 reported
    assert streamed == store.get(events[-1][2]["run"])["hops"]           # live hops == the stored hops


def test_hop_event_is_the_stored_hop_dict_and_json_safe() -> None:
    d = app_module.hop_event(2, _probes(2))
    assert d == tracer.hop_dict(2, _probes(2)) and json.loads(json.dumps(d)) == d


# ------------------------------------------------------------------ the UI (both copies)
def test_both_uis_stream_hops_with_eventsource_and_fall_back_to_the_plain_request() -> None:
    root = Path(__file__).resolve().parent.parent
    pages = [(root / p).read_text(encoding="utf-8") for p in ("static/index.html", "vercel/public/index.html")]
    for html in pages:
        assert "new EventSource(" in html and "/api/trace?async=1" in html and "/events" in html
        assert 'addEventListener("hop"' in html and 'addEventListener("done"' in html
        assert 'typeof EventSource === "undefined" ? "/api/trace"' in html           # no EventSource: plain request
        assert 'r.job ? await api("/api/run/"' in html and ": r)" in html           # old backend: show its answer as before
        assert "TBL_HEAD" in html and "drawTable(d.hops, d.bottleneck)" in html      # full view still drawn by show()
    assert pages[0] == pages[1]
