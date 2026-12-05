import time, sys
from tracer import run_trace
from store import save, history
from viz import draw
from compare import diff, latency_spikes

target = sys.argv[1] if len(sys.argv) > 1 else "google.com"

while True:
    hops = run_trace(target)
    prev = history(target)
    save(target, hops)
    draw(hops, "path")
    if prev:
        old = prev[-1][1]
        print("Route changes:", diff(old, hops))
        print("Latency spikes:", latency_spikes(old, hops))
    time.sleep(300)   # repeat every 5 minutes