"""LEGACY command-line loop (PathViz 1.0), kept for reference. Run: python legacy/main.py [target]

Unchanged apart from the sys.path line, the two import paths below (modules moved to
engine/ and storage/) and one fix: ``store.history()`` returns dicts, so the previous run's
hops are read with ``prev[-1]["hops"]`` (the 1.0 code's ``prev[-1][1]`` raised KeyError).
"""
import time, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))   # project root
from engine.fallback import run_trace
from storage.db import save, history
from viz import draw
from compare import diff, latency_spikes

target = sys.argv[1] if len(sys.argv) > 1 else "google.com"

while True:
    hops = run_trace(target)
    prev = history(target)
    save(target, hops)
    draw(hops, "path")
    if prev:
        old = prev[-1]['hops']
        print("Route changes:", diff(old, hops))
        print("Latency spikes:", latency_spikes(old, hops))
    time.sleep(300)   # repeat every 5 minutes