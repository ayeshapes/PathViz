import re, json, time, threading, ipaddress, urllib.request
from flask import Flask, jsonify, request, send_from_directory
from tracer import run_trace
from compare import diff, latency_spikes
import store

app = Flask(__name__, static_folder="static")
VALID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")   # blocks "-flag" and shell tricks
geo_cache, monitors, lock = {}, {}, threading.Lock()       # monitors: target -> {"every": sec, "next": ts}
UNKNOWN = {"country": "?", "isp": "?"}


def geo(ips):
    """Country/ISP per IP (ip-api.com batch, cached). Private IPs are labelled locally."""
    todo = []
    for ip in {i for i in ips if i and i not in geo_cache}:
        if ipaddress.ip_address(ip).is_private:
            geo_cache[ip] = {"country": "Private", "isp": "Local network"}
        else:
            todo.append(ip)
    if todo:
        try:
            req = urllib.request.Request("http://ip-api.com/batch?fields=query,country,isp",
                                         data=json.dumps(todo[:100]).encode(),
                                         headers={"Content-Type": "application/json"})
            for r in json.load(urllib.request.urlopen(req, timeout=8)):
                geo_cache[r["query"]] = {"country": r.get("country", "?"), "isp": r.get("isp", "?")}
        except Exception:
            pass   # offline or rate-limited: show "?" and retry next time
    return {ip: geo_cache.get(ip, UNKNOWN) for ip in ips if ip}


def enrich(hops):
    g = geo([h["ip"] for h in hops])
    return [{**h, "geo": g.get(h["ip"])} for h in hops]


def do_trace(target):
    hops = run_trace(target, max_hops=20)
    rid = store.save(target, hops)
    return rid, hops


def view(rid):
    run = store.get(rid)
    old = store.prev(run["target"], rid)
    return {"id": rid, "target": run["target"], "ts": run["ts"], "hops": enrich(run["hops"]),
            "changes": diff(old["hops"], run["hops"]) if old else [],
            "spikes": latency_spikes(old["hops"], run["hops"]) if old else []}


def monitor_loop():
    while True:
        time.sleep(5)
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


@app.errorhandler(ValueError)
def bad(e):
    return jsonify(error=str(e)), 400


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.post("/api/trace")
def api_trace():
    t = clean((request.json or {}).get("target"))
    rid, _ = do_trace(t)
    return jsonify(view(rid))


@app.get("/api/run/<int:rid>")
def api_run(rid):
    if not store.get(rid):
        return jsonify(error="Run not found"), 404
    return jsonify(view(rid))


@app.get("/api/history/<target>")
def api_history(target):
    out, last = [], None
    for r in store.history(clean(target)):
        path = [h["ip"] for h in r["hops"] if h["ip"]]
        rtt = next((h["rtt"] for h in reversed(r["hops"]) if h["rtt"] is not None), None)
        out.append({"id": r["id"], "ts": r["ts"], "rtt": rtt, "changed": last is not None and path != last})
        last = path
    return jsonify(out)


@app.get("/api/targets")
def api_targets():
    return jsonify(targets=store.targets(), monitoring={t: m["every"] for t, m in monitors.items()})


@app.post("/api/monitor")
def api_monitor():
    d = request.json or {}
    t, mins = clean(d.get("target")), max(1, int(d.get("minutes", 5)))
    with lock:
        monitors[t] = {"every": mins * 60, "next": time.time()}
    return jsonify(ok=True)


@app.delete("/api/monitor/<target>")
def api_unmonitor(target):
    with lock:
        monitors.pop(target, None)
    return jsonify(ok=True)


import webbrowser

threading.Thread(target=monitor_loop, daemon=True).start()

if __name__ == "__main__":
    threading.Timer(1.5, lambda: webbrowser.open("http://localhost:5000")).start()
    app.run(port=5000, threaded=True)