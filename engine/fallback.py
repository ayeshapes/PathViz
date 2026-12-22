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
from engine.errors import TraceError

IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
RTT = re.compile(r'<?(\d+(?:\.\d+)?)\s*ms')
HOP = re.compile(r'^\s*(\d+)\s')

# What traceroute / tracert print when the name itself cannot be looked up.
UNRESOLVED = re.compile(r"name or service not known|temporary failure in name resolution|"
                        r"no address associated with hostname|unable to resolve target", re.I)

# The address in the header line: "Tracing route to a.com [192.0.2.1]" / "traceroute to a.com (192.0.2.1)".
HEADER_IP = re.compile(r'[\[(]((?:\d{1,3}\.){3}\d{1,3})[\])]')

Hop = dict[str, Any]   # {"ttl": int, "ip": str | None, "rtt": float | None}


class Hops(list):  # type: ignore[type-arg]
    """The parsed hops plus the destination address the OS tool said it was tracing."""

    target_ip: str | None = None


def run_trace(target: str, max_hops: int = settings.default_max_hops) -> Hops:
    """Run the platform's trace command against ``target`` and return parsed hops.

    ``-4`` because only IPv4 addresses are parsed: on a dual-stack host an IPv6 trace
    would otherwise read as a column of timeouts.

    Raises ``ValueError`` if the name does not resolve and :class:`TraceError` if the
    command is missing, times out or produces no hops at all.
    """
    if platform.system() == "Windows":
        cmd = ["tracert", "-4", "-d", "-h", str(max_hops), "-w", str(settings.tracert_wait_ms), target]
    else:
        cmd = ["traceroute", "-4", "-n", "-m", str(max_hops), target]
    try:
        # subprocess.run kills the child itself when the timeout expires
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=settings.trace_timeout)
    except subprocess.TimeoutExpired as e:
        raise TraceError(f"{cmd[0]} did not finish within {settings.trace_timeout} s and was stopped.") from e
    except FileNotFoundError as e:
        raise TraceError(f"{cmd[0]!r} is not installed on the server.") from e
    except OSError as e:
        raise TraceError(f"{cmd[0]} could not be run on the server: {e}") from e
    hops = Hops(parse(proc.stdout))
    hops.target_ip = destination(proc.stdout)
    if not hops:
        said = f"{proc.stderr}\n{proc.stdout}".strip()
        if UNRESOLVED.search(said):
            raise ValueError(f"Cannot resolve {target!r} to an IPv4 address.")
        reason = said.splitlines()[0] if said else "no output"
        raise TraceError(f"{cmd[0]} failed (exit code {proc.returncode}): {reason}")
    return hops


def destination(text: str) -> str | None:
    """The destination IPv4 address from the tool's header, or ``None`` if it printed none.

    Only text before the first hop is read, so a router can never be mistaken for the
    destination. The wording is ignored because Windows translates it. A target typed as an
    address is printed without brackets, hence the second try.
    """
    lines = text.splitlines()
    first_hop = next((i for i, line in enumerate(lines) if HOP.match(line)), len(lines))
    header = "\n".join(lines[:first_hop])
    m = HEADER_IP.search(header)
    if m:
        return m.group(1)
    plain = IP.search(header)
    return plain.group(0) if plain else None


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
