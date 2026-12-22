"""PathViz web app: the Flask routes, the monitor thread and the async-trace job registry.

Async traces and live hops (``POST /api/trace?async=1`` + ``GET /api/trace/<job>/events``)
-----------------------------------------------------------------------------------------
* **The job is an append-only event log.** The trace thread appends ``hop`` events and one final
  ``done`` (``{"run": id}``) or ``error`` (``{"error": msg}``); every reader replays the log from
  where it asks and then follows it. A client that connects late, or reconnects, therefore misses
  nothing: the SSE ``id`` of an event is its index, which is what the browser sends back as
  ``Last-Event-ID`` when EventSource reconnects on its own.
* **A semaphore caps concurrent traces and is taken without waiting.** A full house answers
  HTTP 429 at once instead of parking an unbounded number of threads behind it. The slot is
  released *before* the final event is published, so a client that reacts to ``done`` by
  starting the next trace is never refused for a slot the finished one still holds.
* **Finished jobs expire** ``PATHVIZ_JOB_TTL_SECONDS`` after their final event; running jobs
  never do. Expiry is lazy (swept on start/lookup): no timer thread, and the registry cannot grow
  without requests to grow it.
* **Live hops are the raw engine hops** (``engine.tracer.hop_dict``): no geo/AS lookups, so the
  stream never waits on the network. The client loads ``/api/run/<id>`` for the full, enriched view.
* The OS fallback engine reports no live hops: such a job sends only its final event.
* **Multipath Explorer experiments** (``/api/multipath``, :mod:`engine.multipath`) use the same job
  and stream machinery in a registry of their own with a single slot: two experiments at once would
  use the same flow ids, hence could take each other's replies, and would double the probe rate.
* Streams keep one server thread each. Under gunicorn keep ``PATHVIZ_MAX_CONCURRENT_TRACES`` below
  ``--threads`` so streams cannot starve the other routes.
"""
import json, logging, re, shutil, sys, time, threading, uuid, webbrowser
from typing import Any, Callable, Iterator
from flask import Flask, Response, jsonify, request, send_from_directory
from config import settings
from engine.errors import PrivilegeError, TraceError
from engine.runner import run_trace   # Scapy engine, falling back to the OS tracert
from intel import asn
from intel.geo import enrich
from analysis import aggregate
from analysis.align import align, ips
from analysis.classify import classify_traces
from analysis.report import build_report, detect_events
from compare import diff, latency_spikes
import export
from storage import db as store

log = logging.getLogger(__name__)
app = Flask(__name__, static_folder="static")
VALID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")   # blocks "-flag" and shell tricks
monitors, lock = {}, threading.Lock()                      # monitors: target -> {"every": sec, "next": ts}


def context(run):
    """``run`` preceded by the earlier runs of the same target *and flow id*, oldest first.

    Runs of another flow id may legitimately take another path, so they are never mixed in
    (``NULL`` flow ids, i.e. OS tracert runs, only meet each other).
    """
    earlier = [r for r in store.history(run["target"]) if r["id"] < run["id"] and r["flow_id"] == run["flow_id"]]
    return earlier + [run]


def record_events(rid):
    """Run the analysis for a freshly saved run and store the events it raises.

    Analysis must never cost the user a trace that was already saved, so a failure is
    logged and swallowed.
    """
    try:
        run = store.get(rid)
        events = detect_events(context(run), settings.anomaly_window, settings.anomaly_z)
        store.save_events(rid, [e.as_dict() for e in events])
    except Exception:
        log.exception("event detection failed for run %s", rid)


def do_trace(target, on_hop=None):
    """Trace, save and analyse ``target``; returns ``(run id, hops)``.

    ``on_hop(ttl, probes)`` streams live hops from the Scapy engine (see ``engine.runner``).
    """
    extra = {} if on_hop is None else {"on_hop": on_hop}   # plain calls keep the exact pre-streaming call
    hops = run_trace(target, max_hops=settings.web_max_hops, **extra)
    rid = store.save(target, hops, flow_id=getattr(hops, "flow_id", None),   # None for the OS tracert
                     engine=getattr(hops, "engine", None),                   # None for a plain list
                     target_ip=getattr(hops, "target_ip", None), max_hops=settings.web_max_hops)
    record_events(rid)
    return rid, hops


def classify_run(ctx):
    """Label the hops of the newest run in ``ctx`` (see :func:`context`). Returns ``{ttl: HopClass}``."""
    # classify_traces keeps only the last DEFAULT_WINDOW traces itself
    return {c.ttl: c for c in classify_traces([r["hops"] for r in ctx], settings.loss_threshold_pct)}


def destination_reached(run):
    """Whether the last hop is the destination itself; ``None`` if its address was not recorded."""
    if not run["target_ip"]:
        return None
    return bool(run["hops"]) and run["hops"][-1].get("ip") == run["target_ip"]


def path_notice(hops):
    """One sentence about gaps that could be mistaken for a fault, or ``None``."""
    replied = [i for i, h in enumerate(hops) if h.get("ip")]
    if not replied:
        return "No hop replied in this run, so it says nothing about the route."
    if len(hops) >= 3 and replied == [len(hops) - 1]:
        return ("Only the destination replied. Replies from the routers in between are not reaching "
                "the server, so the path itself is unknown.")
    if len(hops) - 1 - replied[-1] >= 3:
        return (f"Nothing replied after hop {hops[replied[-1]]['ttl']}: the destination was not confirmed "
                "reachable (a firewall may be dropping the probes).")
    return None


def view(rid):
    run = store.get(rid)
    old = store.prev(run["target"], rid)
    ctx = context(run)
    cls = classify_run(ctx)
    report = build_report(ctx, settings.anomaly_window, settings.anomaly_z)
    hops = [{**h, "label": cls[h["ttl"]].label.value, "label_reason": cls[h["ttl"]].reason,
             "detectors": report["detectors"].get(h["ttl"], {})}
            for h in enrich(run["hops"])]
    return {"id": rid, "target": run["target"], "ts": run["ts"], "flow_id": run["flow_id"],
            "engine": run["engine"], "target_ip": run["target_ip"], "max_hops": run["max_hops"],
            "reached": destination_reached(run), "hops": hops, "notice": path_notice(run["hops"]),
            "stability": report["stability"], "route_diff": report["route_diff"],
            "bottleneck": report["bottleneck"], "events": store.run_events(rid),
            "changes": diff(old["hops"], run["hops"]) if old else [],
            "spikes": latency_spikes(old["hops"], run["hops"]) if old else []}


def engine_status() -> dict:
    """What ``/api/engine`` reports: the configured engine, raw-socket ability, and the result.

    ``engine.probe`` imports Scapy at module level, so it is imported here, lazily: a machine
    without Scapy must still be able to ``import app``. ``effective`` is the engine a trace
    would use right now. With ``PATHVIZ_ENGINE=scapy`` and no raw sockets it stays ``scapy``
    (that is what will be attempted, and ``detail`` says it will fail with a 503).
    """
    configured = settings.engine
    try:
        from engine.probe import check_privileges
        check_privileges()
        raw, why = True, "Raw sockets are available."
    except PrivilegeError as e:
        raw, why = False, str(e)
    except ImportError as e:
        raw, why = False, f"Scapy is not installed: {e}"
    if configured == "fallback":
        effective, detail = "fallback", "PATHVIZ_ENGINE=fallback forces the OS traceroute."
    elif configured == "scapy":
        effective = "scapy"
        detail = why if raw else f"PATHVIZ_ENGINE=scapy but traces will fail (HTTP 503): {why}"
    else:
        effective = "scapy" if raw else "fallback"
        detail = why if raw else f"Using the OS traceroute: {why}"
    tool = "tracert" if sys.platform == "win32" else "traceroute"
    return {"configured": configured, "raw_sockets": raw, "effective": effective, "detail": detail,
            "os_traceroute": shutil.which(tool) is not None}


def monitor_loop():
    while True:
        time.sleep(settings.monitor_poll_seconds)
        with lock:
            due = [t for t, m in monitors.items() if m["next"] <= time.time()]
            for t in due:
                monitors[t]["next"] = time.time() + monitors[t]["every"]
        for t in due:
            try:
                do_trace(t)
            except Exception as e:
                print("monitor error:", t, e)


def clean(t):
    t = (t or "").strip()
    if not VALID.match(t):
        raise ValueError("Enter a valid hostname or IP address")
    return t


# ---------------------------------------------------------------- async traces (see module docstring)
FINAL_EVENTS = ("done", "error")
Emit = Callable[[str, dict], None]


class Job:
    """One async trace: an append-only event log that SSE readers replay and then follow."""

    def __init__(self, job_id: str, clock: Callable[[], float]) -> None:
        self.id = job_id
        self.events: list[tuple[str, dict]] = []     # (name, data); an event's SSE id is its index
        self.finished_at: float | None = None        # set together with the final event
        self.cond = threading.Condition()            # guards both fields above; readers wait on it
        self.stop = threading.Event()                # set to ask the work to end early (only experiments look at it)
        self._clock = clock

    def emit(self, name: str, data: dict) -> None:
        """Append an event and wake the readers. Nothing is accepted after the final event."""
        with self.cond:
            if self.finished_at is not None:
                return
            self.events.append((name, data))
            if name in FINAL_EVENTS:
                self.finished_at = self._clock()
            self.cond.notify_all()


class JobRegistry:
    """Runs jobs in threads, at most ``limit`` at a time, and forgets finished ones after ``ttl`` seconds."""

    def __init__(self, limit: int, ttl: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self._ttl, self._clock = limit, ttl, clock
        self._slots = threading.BoundedSemaphore(limit)
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._jobs)

    def start(self, run: Callable[[Emit], int]) -> Job | None:
        """Start ``run(emit)`` in a daemon thread; ``None`` (nothing started) if no slot is free.

        ``run`` returns the run id for the final ``done`` event; whatever it raises becomes ``error``.
        """
        if not self._slots.acquire(blocking=False):
            return None
        job = Job(uuid.uuid4().hex, self._clock)
        with self._lock:
            self._sweep()
            self._jobs[job.id] = job
        try:
            threading.Thread(target=self._work, args=(job, run), daemon=True, name=f"trace-{job.id[:8]}").start()
        except BaseException:                         # cannot start a thread: do not leak the slot or the job
            self._slots.release()
            with self._lock:
                self._jobs.pop(job.id, None)
            raise
        return job

    def get(self, job_id: str) -> Job | None:
        """The job, or ``None`` if unknown or expired."""
        with self._lock:
            self._sweep()
            return self._jobs.get(job_id)

    def _sweep(self) -> None:
        """Forget finished jobs older than the TTL. Call with ``self._lock`` held."""
        now = self._clock()
        for jid in [j for j, job in self._jobs.items()
                    if job.finished_at is not None and now - job.finished_at >= self._ttl]:
            del self._jobs[jid]

    def _work(self, job: Job, run: Callable[[Emit], int]) -> None:
        try:
            final = self._outcome(job, run)
        finally:
            self._slots.release()                     # before announcing the end: see the module docstring
        job.emit(*final)

    @staticmethod
    def _outcome(job: Job, run: Callable[[Emit], int]) -> tuple[str, dict]:
        try:
            return "done", {"run": run(job.emit)}
        except (ValueError, PrivilegeError, TraceError) as e:     # worded for users, like the sync route's error handlers
            return "error", {"error": str(e)}
        except Exception:
            log.exception("async trace %s failed", job.id)
            return "error", {"error": "Trace failed"}


jobs = JobRegistry(settings.max_concurrent_traces, settings.job_ttl_seconds)
experiments = JobRegistry(1, settings.job_ttl_seconds)     # one at a time: see the module docstring


def hop_event(ttl: int, probes: list[Any]) -> dict:
    """JSON form of one live hop. Imported lazily: ``engine.tracer`` needs Scapy and only the Scapy engine calls this."""
    from engine.tracer import hop_dict
    return hop_dict(ttl, probes)


def trace_job(target: str) -> Callable[[Emit], int]:
    """The work of one async trace: ``do_trace`` with every live hop published as a ``hop`` event."""
    def run(emit: Emit) -> int:
        rid, _ = do_trace(target, on_hop=lambda ttl, probes: emit("hop", hop_event(ttl, probes)))
        return rid
    return run


def sse_frame(event_id: int, name: str, data: dict) -> str:
    """One Server-Sent Event. ``json.dumps`` never emits a raw newline, so ``data`` is always one line."""
    return f"id: {event_id}\nevent: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


def resume_index(last_event_id: str | None) -> int:
    """Index of the first event to send: the one after ``Last-Event-ID`` (0 if absent or not a number)."""
    try:
        return max(0, int(last_event_id) + 1)         # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def sse_stream(job: Job, start: int, heartbeat: float) -> Iterator[str]:
    """Replay ``job``'s events from index ``start``, then follow it until its final event.

    Waits at most ``heartbeat`` seconds for news; on silence it yields a comment line, which
    keeps proxies from closing an idle connection and makes a vanished client show up as a
    failed write (the generator is then closed).
    """
    i = start
    while True:
        with job.cond:
            if i >= len(job.events) and job.finished_at is None:
                job.cond.wait(timeout=heartbeat)
            batch, over = job.events[i:], job.finished_at is not None   # one snapshot: 'over' implies the batch holds the final event
        if not batch:
            if over:
                return                                # reconnected after the end, nothing missed
            yield ": keepalive\n\n"
            continue
        for name, data in batch:
            yield sse_frame(i, name, data)
            i += 1
        if over:
            return


@app.errorhandler(ValueError)
def bad(e):
    return jsonify(error=str(e)), 400


@app.errorhandler(PrivilegeError)
def no_rights(e):   # only reachable with PATHVIZ_ENGINE=scapy (auto mode falls back instead)
    return jsonify(error=str(e)), 503


@app.errorhandler(TraceError)
def no_result(e):
    return jsonify(error=str(e)), 503


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/healthz")
def healthz():
    """Liveness for Docker/load balancers: 200 if the database opens, 503 if not."""
    try:
        store.ping()
    except Exception:
        log.exception("health check: database unavailable")
        return jsonify(ok=False), 503
    return jsonify(ok=True)


@app.get("/api/engine")
def api_engine():
    """Which traceroute engine is configured and which one would actually run."""
    return jsonify(engine_status())


@app.post("/api/trace")
def api_trace():
    """Trace a target. Plain: answers with the full run view. ``?async=1``: starts a job and answers ``{"job": id}``.

    An async job's progress is read from ``GET /api/trace/<job>/events``. HTTP 429 when
    ``PATHVIZ_MAX_CONCURRENT_TRACES`` jobs are already running.
    """
    t = clean((request.json or {}).get("target"))
    if request.args.get("async", "").lower() in ("1", "true", "yes", "on"):
        job = jobs.start(trace_job(t))
        if job is None:
            return jsonify(error=f"Too many traces running (limit {jobs.limit}); try again shortly"), 429
        return jsonify(job=job.id), 202
    rid, _ = do_trace(t)
    return jsonify(view(rid))


@app.get("/api/trace/<job_id>/events")
def api_trace_events(job_id):
    """Server-Sent Events of an async trace: ``hop`` events, then one ``done`` (``{"run": id}``) or ``error``.

    Reconnecting with ``Last-Event-ID`` resumes after that event. 404 if the job is unknown or expired.
    """
    return event_stream(jobs.get(job_id))


def event_stream(job: Job | None):
    """The SSE response that follows ``job`` (404 if there is none)."""
    if job is None:
        return jsonify(error="Job not found"), 404
    body = sse_stream(job, resume_index(request.headers.get("Last-Event-ID")), settings.sse_heartbeat_seconds)
    return Response(body, mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache, no-transform",   # no-transform: proxies must not compress/buffer it
                             "X-Accel-Buffering": "no"})                   # nginx: do not buffer


# ---------------------------------------------------------------- Multipath Explorer (engine.multipath)
PROBE_MODES = ("icmp", "udp", "tcp")


def whole(value: Any, name: str, low: int, high: int) -> int:
    """``value`` as an integer in ``low..high``, or ``ValueError`` (HTTP 400)."""
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{name} must be a whole number from {low} to {high}")
    return value


def require_flow_control() -> None:
    """Raise unless the Scapy engine can run: the OS traceroute cannot choose a flow id."""
    why = "Multipath Explorer needs the Scapy engine, because the operating system's traceroute cannot control the flow. "
    if settings.engine == "fallback":
        raise TraceError(why + "PATHVIZ_ENGINE=fallback turns it off.")
    try:
        from engine.probe import check_privileges
        check_privileges()
    except PrivilegeError as e:
        raise PrivilegeError(why + str(e)) from e
    except ImportError as e:
        raise TraceError(why + "Scapy is not installed on the server.") from e


def flow_limits() -> dict:
    """What the form needs: default and allowed flow samples, and the default probe type."""
    top = settings.multipath_max_flows
    return {"min_flows": 2, "max_flows": top, "default_flows": min(settings.multipath_flows, top),
            "default_mode": settings.trace_mode}


@app.post("/api/multipath")
def api_multipath_start():
    """Start an experiment: ``{"target", "flows"?, "mode"?, "probes"?}``; answers 202 ``{"job": id}``.

    ``flows`` is the number of flow ids to trace, ``mode`` icmp/udp/tcp, ``probes`` the probes per hop
    (1-5, default 2: with one, two routers inside a flow could not be noticed). 400 for bad input, 503 without
    raw-packet rights, 429 while another experiment runs.
    """
    d = request.get_json(silent=True)
    if not isinstance(d, dict):
        raise ValueError("Send a JSON object with a target")
    target, limits = clean(d.get("target") if isinstance(d.get("target"), str) else ""), flow_limits()
    flows = whole(d.get("flows", limits["default_flows"]), "flows", limits["min_flows"], limits["max_flows"])
    probes = whole(d.get("probes", 2), "probes", 1, 5)
    mode = d.get("mode", limits["default_mode"])
    if mode not in PROBE_MODES:
        raise ValueError(f"mode must be one of: {', '.join(PROBE_MODES)}")
    require_flow_control()
    stop = threading.Event()

    def run(emit: Emit) -> int:
        from engine import multipath
        result = multipath.discover(target, flows, mode=mode, probes_per_hop=probes, stop=stop,
                                    progress=lambda p: emit("progress", p))
        return store.save_multipath(target, result)

    job = experiments.start(run)
    if job is None:
        return jsonify(error="Another multipath experiment is running; try again when it has finished"), 429
    job.stop = stop
    return jsonify(job=job.id), 202


@app.get("/api/multipath/jobs/<job_id>/events")
def api_multipath_events(job_id):
    """Server-Sent Events of an experiment: ``progress`` events, then ``done`` (``{"run": experiment id}``) or ``error``."""
    return event_stream(experiments.get(job_id))


@app.delete("/api/multipath/jobs/<job_id>")
def api_multipath_stop(job_id):
    """Ask a running experiment to stop. It ends within about one flow and keeps the flows already finished."""
    job = experiments.get(job_id)
    if job is None:
        return jsonify(error="Job not found"), 404
    job.stop.set()
    return jsonify(ok=True)


@app.get("/api/multipath")
def api_multipath_list():
    """The form's limits and the latest 20 stored experiments (summaries, newest first)."""
    keys = ("id", "ts", "target", "target_ip", "mode", "verdict", "flows_tested", "interfaces_observed", "finished")
    rows = [{**{k: e[k] for k in keys}, "divergence_points": len(e["segments"])} for e in store.multipath_history(20)]
    return jsonify(limits=flow_limits(), experiments=rows)


@app.get("/api/multipath/<int:experiment_id>")
def api_multipath_get(experiment_id):
    """One stored experiment, complete (see ``engine.multipath.describe``)."""
    e = store.get_multipath(experiment_id)
    return jsonify(e) if e else (jsonify(error="Experiment not found"), 404)


@app.get("/api/run/<int:rid>")
def api_run(rid):
    if not store.get(rid):
        return jsonify(error="Run not found"), 404
    return jsonify(view(rid))


def attachment(body: str, mimetype: str, filename: str) -> Response:
    """``body`` as a download. ``filename`` is built only from ids and validated targets (no quotes/slashes)."""
    return Response(body, mimetype=mimetype,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def export_format(allowed: tuple[str, ...], default: str) -> str:
    """The ``?format=`` value, or ``ValueError`` (HTTP 400) if it is not one of ``allowed``."""
    fmt = request.args.get("format", default).lower()
    if fmt not in allowed:
        raise ValueError(f"format must be one of: {', '.join(allowed)}")
    return fmt


@app.get("/api/run/<int:rid>/export")
def api_run_export(rid):
    """Download one run: ``format=json`` (default; the same body as ``/api/run/<id>``) or ``csv`` (one row per hop).

    400 for any other format, 404 for an unknown run. Absent statistics are blank in the CSV, never 0.
    """
    fmt = export_format(("json", "csv"), "json")
    run = store.get(rid)
    if not run:
        return jsonify(error="Run not found"), 404
    if fmt == "csv":
        return attachment(export.run_export_csv(run), "text/csv", f"pathviz-run-{rid}.csv")
    return attachment(json.dumps(view(rid), indent=2), "application/json", f"pathviz-run-{rid}.json")


@app.get("/api/history/<target>/export")
def api_history_export(target):
    """Download every stored run of ``target`` (any flow id, like ``/api/history``) as CSV: one row per run and hop.

    Only ``format=csv`` exists (also the default); anything else is a 400. A target without runs yields just the header.
    """
    export_format(("csv",), "csv")
    t = clean(target)
    return attachment(export.history_csv(store.history(t)), "text/csv", f"pathviz-history-{t}.csv")


def hop_side(hops: list[dict], index: int | None) -> dict | None:
    """``{ttl, ip, rtt}`` of the hop at ``index`` (``None`` where the alignment has no hop; ``ip`` is ``None`` for a timeout)."""
    if index is None:
        return None
    h = hops[index]
    return {"ttl": h["ttl"], "ip": h.get("ip"), "rtt": h.get("rtt")}


def compare_runs(a: dict, b: dict) -> dict:
    """Align run ``a`` (old) with run ``b`` (new): every operation plus a summary.

    ``real_changes`` counts operations that touch a real hop (cost >= 1; cheap ``*`` edits are
    not route changes), ``total_cost`` is the whole edit distance.
    """
    al = align(ips(a["hops"]), ips(b["hops"]))
    ops = [{"kind": o.kind, "cost": o.cost, "old": hop_side(a["hops"], o.old_index),
            "new": hop_side(b["hops"], o.new_index)} for o in al.ops]
    return {"a": {"id": a["id"], "ts": a["ts"]}, "b": {"id": b["id"], "ts": b["ts"]}, "target": a["target"],
            "summary": {"real_changes": len(al.changes()), "total_cost": al.cost}, "ops": ops}


@app.get("/api/compare")
def api_compare():
    """Compare two runs of one target: ``?a=<id>&b=<id>`` (``a`` is the older side). 400 on a missing/bad id or different targets, 404 if a run does not exist."""
    ids = [request.args.get(k, type=int) for k in ("a", "b")]
    if None in ids:
        raise ValueError("a and b must be run ids")
    a, b = (store.get(i) for i in ids)
    if not a or not b:
        return jsonify(error="Run not found"), 404
    if a["target"] != b["target"]:
        raise ValueError("Runs belong to different targets")
    return jsonify(compare_runs(a, b))


@app.get("/api/run/<int:rid>/aspath")
def api_aspath(rid):
    """The run's hops collapsed to one block per AS (see ``intel.asn.collapse_to_as_path``).

    Kept apart from ``/api/run/<id>`` on purpose: it may do DNS lookups on a cold cache, and the
    main view must stay fast and work offline.
    """
    run = store.get(rid)
    if not run:
        return jsonify(error="Run not found"), 404
    blocks = asn.collapse_to_as_path(asn.annotate(run["hops"]))
    return jsonify(id=rid, target=run["target"], blocks=[b.as_dict() for b in blocks])


@app.get("/api/graph/<target>")
def api_graph(target):
    """Aggregated stability graph over the newest runs of one target and one flow id.

    Query: ``level=as`` (default) or ``hop``; ``runs=N`` (default 50, 1-200). Edge ``frequency``
    is the share of runs that used it, ``median_rtt`` the median RTT at its far end.
    """
    level = request.args.get("level", "as")
    if level not in ("as", "hop"):
        raise ValueError("level must be 'as' or 'hop'")
    n = min(max(1, request.args.get("runs", 50, type=int)), 200)
    runs = store.history(clean(target))
    if runs:   # like context(): only runs of the newest run's flow id are comparable
        runs = [r for r in runs if r["flow_id"] == runs[-1]["flow_id"]][-n:]
    if level == "hop":
        routes = [aggregate.hop_steps(r["hops"]) for r in runs]
    else:      # one lookup for every distinct IP of every run, then annotate each run from it
        infos = asn.lookup_many(h["ip"] for r in runs for h in r["hops"])
        routes = [aggregate.as_steps(asn.collapse_to_as_path(asn.annotate(r["hops"], infos))) for r in runs]
    return jsonify(target=target, level=level, **aggregate.aggregate(routes))


@app.get("/api/history/<target>")
def api_history(target):
    out, last = [], None
    for r in store.history(clean(target)):
        path = [h["ip"] for h in r["hops"] if h["ip"]]
        rtt = next((h["rtt"] for h in reversed(r["hops"]) if h["rtt"] is not None), None)
        out.append({"id": r["id"], "ts": r["ts"], "rtt": rtt, "changed": last is not None and path != last})
        last = path
    return jsonify(out)


@app.get("/api/events")
@app.get("/api/events/<target>")
def api_events(target=None):
    """Latest detected events (newest first), for one target or for all of them."""
    limit = min(max(1, request.args.get("limit", 50, type=int)), 500)
    return jsonify(store.events(clean(target) if target else None, limit))


@app.get("/api/targets")
def api_targets():
    return jsonify(targets=store.targets(), monitoring={t: m["every"] for t, m in monitors.items()})


@app.post("/api/monitor")
def api_monitor():
    d = request.json or {}
    t, mins = clean(d.get("target")), max(1, int(d.get("minutes", settings.default_monitor_minutes)))
    with lock:
        monitors[t] = {"every": mins * 60, "next": time.time()}
    return jsonify(ok=True)


@app.delete("/api/monitor/<target>")
def api_unmonitor(target):
    with lock:
        monitors.pop(target, None)
    return jsonify(ok=True)


threading.Thread(target=monitor_loop, daemon=True).start()

if __name__ == "__main__":
    if settings.open_browser:
        threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{settings.port}")).start()
    app.run(host=settings.host, port=settings.port, threaded=True)
