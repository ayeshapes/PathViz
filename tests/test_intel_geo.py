"""Tests for intel/geo.py. urlopen is always faked, so no test can reach ip-api.com."""
import io
import json
import urllib.error
from dataclasses import replace
from typing import Any, Callable

import pytest

from intel import geo as geo_mod

Calls = list[dict[str, Any]]


@pytest.fixture(autouse=True)
def fresh_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geo_mod, "geo_cache", {})


def fake_urlopen(monkeypatch: pytest.MonkeyPatch, payload: Any = None, error: Exception | None = None) -> Calls:
    """Replace urlopen; record each request and answer with ``payload`` (or raise ``error``)."""
    calls: Calls = []

    def _open(req: Any, timeout: float | None = None) -> io.BytesIO:
        calls.append({"url": req.full_url, "body": json.loads(req.data), "timeout": timeout,
                      "ctype": req.get_header("Content-type")})
        if error:
            raise error
        sent = calls[-1]["body"]   # like ip-api: answer only for the IPs actually requested
        reply = [r for r in payload if r["query"] in sent] if isinstance(payload, list) else payload
        return io.BytesIO(json.dumps(reply).encode())

    monkeypatch.setattr(geo_mod.urllib.request, "urlopen", _open)
    return calls


def row(ip: str, country: str = "US", isp: str = "Example ISP") -> dict[str, str]:
    return {"query": ip, "country": country, "isp": isp}


def test_private_addresses_are_labelled_locally_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_urlopen(monkeypatch, error=AssertionError("network used"))
    out = geo_mod.geo(["192.168.1.1", "10.0.0.1", "172.16.0.1"])
    assert calls == []
    assert set(out) == {"192.168.1.1", "10.0.0.1", "172.16.0.1"}
    assert all(v == {"country": "Private", "isp": "Local network"} for v in out.values())


def test_public_ips_are_sent_in_one_batch_request(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_urlopen(monkeypatch, [row("8.8.8.8", "United States", "Google"), row("1.1.1.1", "AU", "Cloudflare")])
    out = geo_mod.geo(["8.8.8.8", "10.0.0.1", "1.1.1.1"])
    assert len(calls) == 1
    assert calls[0]["url"] == "http://ip-api.com/batch?fields=query,country,isp"
    assert sorted(calls[0]["body"]) == ["1.1.1.1", "8.8.8.8"]          # private IP never leaves the machine
    assert calls[0]["timeout"] == 8 and calls[0]["ctype"] == "application/json"
    assert out["8.8.8.8"] == {"country": "United States", "isp": "Google"}
    assert out["10.0.0.1"]["country"] == "Private"


def test_results_are_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_urlopen(monkeypatch, [row("8.8.8.8")])
    geo_mod.geo(["8.8.8.8"])
    assert geo_mod.geo(["8.8.8.8"])["8.8.8.8"]["country"] == "US"
    assert len(calls) == 1


def test_none_entries_are_skipped_and_duplicates_sent_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_urlopen(monkeypatch, [row("8.8.8.8")])
    out = geo_mod.geo(["8.8.8.8", None, "8.8.8.8"])
    assert calls[0]["body"] == ["8.8.8.8"] and list(out) == ["8.8.8.8"]


def test_network_failure_gives_unknown_and_is_retried_next_time(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_urlopen(monkeypatch, error=urllib.error.URLError("offline"))
    assert geo_mod.geo(["8.8.8.8"]) == {"8.8.8.8": {"country": "?", "isp": "?"}}
    assert "8.8.8.8" not in geo_mod.geo_cache                          # failure is not cached
    calls = fake_urlopen(monkeypatch, [row("8.8.8.8", "US", "Google")])
    assert geo_mod.geo(["8.8.8.8"])["8.8.8.8"]["isp"] == "Google" and len(calls) == 1


def test_malformed_reply_is_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_urlopen(monkeypatch, {"status": "fail"})                      # a dict, not a list of rows
    assert geo_mod.geo(["8.8.8.8"])["8.8.8.8"] == geo_mod.UNKNOWN


def test_missing_fields_default_to_question_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_urlopen(monkeypatch, [{"query": "8.8.8.8"}])
    assert geo_mod.geo(["8.8.8.8"])["8.8.8.8"] == {"country": "?", "isp": "?"}


def test_quirk_ips_beyond_the_batch_limit_are_silently_left_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    # QUIRK: todo[:limit] drops the rest; they show "?" until a later call picks them up.
    monkeypatch.setattr(geo_mod, "settings", replace(geo_mod.settings, geo_batch_limit=2))
    calls = fake_urlopen(monkeypatch, [row("8.8.8.8"), row("1.1.1.1"), row("9.9.9.9")])
    out = geo_mod.geo(["8.8.8.8", "1.1.1.1", "9.9.9.9"])
    assert len(calls[0]["body"]) == 2
    assert sum(v == geo_mod.UNKNOWN for v in out.values()) == 1


def test_quirk_out_of_range_ip_from_the_parser_raises_valueerror() -> None:
    # QUIRK: the parser accepts "999.1.1.1"; ipaddress rejects it, outside the try block.
    with pytest.raises(ValueError):
        geo_mod.geo(["999.1.1.1"])


def test_enrich_adds_geo_without_mutating_input(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_urlopen(monkeypatch, [row("8.8.8.8", "US", "Google")])
    hops = [{"ttl": 1, "ip": "10.0.0.1", "rtt": 1.0}, {"ttl": 2, "ip": None, "rtt": None},
            {"ttl": 3, "ip": "8.8.8.8", "rtt": 9.0}]
    out = geo_mod.enrich(hops)
    assert [h["geo"] and h["geo"]["country"] for h in out] == ["Private", None, "US"]
    assert all("geo" not in h for h in hops)
    assert [h["ttl"] for h in out] == [1, 2, 3]
