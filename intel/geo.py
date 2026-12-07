"""IP enrichment via ip-api.com (moved out of app.py).

Design: results are cached in a process-wide dict, private addresses are labelled
locally (never sent to a third party), and any network failure degrades to "?" and is
retried on the next call because failures are not cached.
"""
from __future__ import annotations

import ipaddress
import json
import urllib.request
from typing import Any, Iterable

from config import settings

geo_cache: dict[str, dict[str, str]] = {}
UNKNOWN: dict[str, str] = {"country": "?", "isp": "?"}


def geo(ips: Iterable[str | None]) -> dict[str, dict[str, str]]:
    """Country/ISP per IP (ip-api.com batch, cached). Private IPs are labelled locally."""
    ips = list(ips)
    todo = []
    for ip in {i for i in ips if i and i not in geo_cache}:
        if ipaddress.ip_address(ip).is_private:
            geo_cache[ip] = {"country": "Private", "isp": "Local network"}
        else:
            todo.append(ip)
    if todo:
        try:
            req = urllib.request.Request(settings.geo_url,
                                         data=json.dumps(todo[:settings.geo_batch_limit]).encode(),
                                         headers={"Content-Type": "application/json"})
            for r in json.load(urllib.request.urlopen(req, timeout=settings.geo_timeout)):
                geo_cache[r["query"]] = {"country": r.get("country", "?"), "isp": r.get("isp", "?")}
        except Exception:
            pass   # offline or rate-limited: show "?" and retry next time
    return {ip: geo_cache.get(ip, UNKNOWN) for ip in ips if ip}


def enrich(hops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return copies of ``hops`` with a ``geo`` key (``None`` for timeout hops)."""
    g = geo([h["ip"] for h in hops])
    return [{**h, "geo": g.get(h["ip"])} for h in hops]
