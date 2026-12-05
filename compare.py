def diff(old, new):
    changes = []
    for a, b in zip(old, new):
        if a["ip"] and b["ip"] and a["ip"] != b["ip"]:
            changes.append((a["ttl"], a["ip"], b["ip"]))
    if len(old) != len(new):
        changes.append(("length", len(old), len(new)))
    return changes

def latency_spikes(old, new, factor=2):
    return [(b["ttl"], a["rtt"], b["rtt"]) for a, b in zip(old, new)
            if a["rtt"] and b["rtt"] and b["rtt"] > factor * a["rtt"]]