"""Fallback traceroute engine: run the OS ``tracert``/``traceroute`` and parse its text.

Kept as the safety net behind the Scapy engine planned for 2.0. Design: the parser is
a pure function over text so it can be tested from fixture files with no subprocess.
"""
from __future__ import annotations

import platform
import re
import subprocess
from typing import Any

from config import settings

IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
RTT = re.compile(r'<?(\d+(?:\.\d+)?)\s*ms')
HOP = re.compile(r'^\s*(\d+)\s')

Hop = dict[str, Any]   # {"ttl": int, "ip": str | None, "rtt": float | None}


def run_trace(target: str, max_hops: int = settings.default_max_hops) -> list[Hop]:
    """Run the platform's trace command against ``target`` and return parsed hops."""
    if platform.system() == "Windows":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", str(settings.tracert_wait_ms), target]
    else:
        cmd = ["traceroute", "-n", "-m", str(max_hops), target]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=settings.trace_timeout).stdout
    return parse(out)


def parse(text: str) -> list[Hop]:
    """Parse tracert/traceroute output into hops.

    A hop is any line starting with a number. ``ip`` is the first IPv4 address on the
    line (``None`` for a full timeout); ``rtt`` is the mean of every ``<n> ms`` figure
    on the line (``None`` if there is none).
    """
    hops = []
    for line in text.splitlines():
        m = HOP.match(line)
        if not m:
            continue
        rest = line[m.end():]
        ips  = IP.findall(rest)
        rtts = [float(x) for x in RTT.findall(rest)]
        hops.append({
            "ttl": int(m.group(1)),
            "ip": ips[0] if ips else None,          # None = timeout (* * *)
            "rtt": sum(rtts)/len(rtts) if rtts else None
        })
    return hops
