"""Tests for intel/asn.py. DNS is always faked: no test can reach Team Cymru or any resolver."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver
import pytest

from intel import asn
from storage import db as store

REAL_QUERY_TXT = asn.query_txt   # captured before the autouse fixture booby-traps it
ORIGIN_GOOGLE = '15169 | 8.8.8.0/24 | US | arin | 1992-12-01'
NAME_GOOGLE = '15169 | US | arin | 2000-03-30 | GOOGLE, US'


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fresh database and name cache per test; the real resolver is booby-trapped."""
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(asn, "_name_cache", {})
    monkeypatch.setattr(asn, "query_txt", lambda *a, **k: pytest.fail("live DNS query attempted"))


class FakeDns:
    """Canned TXT answers; records every query. A value that is an Exception is raised."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers, self.calls = answers, []

    def __call__(self, name: str, timeout: float) -> list[str]:
        self.calls.append((name, timeout))
        value = self.answers.get(name, [])          # unknown name = NXDOMAIN = []
        if isinstance(value, Exception):
            raise value
        return value


def google_dns(**extra: Any) -> FakeDns:
    return FakeDns({"8.8.8.8.origin.asn.cymru.com": [ORIGIN_GOOGLE],
                    "AS15169.asn.cymru.com": [NAME_GOOGLE], **extra})


# --------------------------------------------------------------------------- classify
@pytest.mark.parametrize("ip, expected", [
    ("10.1.2.3", "private"), ("172.16.0.1", "private"), ("192.168.1.1", "private"),
    ("127.0.0.1", "private"), ("169.254.1.1", "private"),
    ("100.64.0.1", "cgnat"), ("100.127.255.254", "cgnat"),
    ("100.63.255.255", "public"), ("100.128.0.1", "public"),
    ("8.8.8.8", "public"), ("1.1.1.1", "public"),
    ("not-an-ip", "invalid"), ("2001:db8::1", "invalid"), ("08.8.8.8", "invalid"), ("", "invalid"),
])
def test_classify(ip: str, expected: str) -> None:
    assert asn.classify(ip) == expected


# --------------------------------------------------------------------------- parsing
def test_parse_origin_takes_the_first_asn_of_a_multi_origin_prefix() -> None:
    assert asn._parse_origin(ORIGIN_GOOGLE) == 15169
    assert asn._parse_origin("23456 64512 | 1.2.3.0/24 | US | x | y") == 23456
    assert asn._parse_origin("NA | x") is None and asn._parse_origin("") is None


def test_parse_name_keeps_commas_and_pipes_in_the_name() -> None:
    assert asn._parse_name(NAME_GOOGLE) == "GOOGLE, US"
    assert asn._parse_name("1 | US | arin | 2000-01-01 | A | B") == "A | B"
    assert asn._parse_name("15169 | US") is None


# --------------------------------------------------------------------------- lookup
def test_lookup_makes_the_two_cymru_queries_with_the_reversed_ip() -> None:
    fake = google_dns()
    info = asn.lookup("8.8.8.8", txt=fake, timeout=1.5)
    assert (info.asn, info.as_name, info.category, info.failed) == (15169, "GOOGLE, US", "public", False)
    assert info.label == "AS15169 GOOGLE, US"
    assert fake.calls == [("8.8.8.8.origin.asn.cymru.com", 1.5), ("AS15169.asn.cymru.com", 1.5)]


def test_reversal_is_octet_wise() -> None:
    fake = FakeDns({})
    asn.lookup("1.2.3.4", txt=fake)
    assert fake.calls[0][0] == "4.3.2.1.origin.asn.cymru.com"


def test_timeout_defaults_to_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace
    monkeypatch.setattr(asn, "settings", replace(asn.settings, asn_timeout=0.7))
    fake = google_dns()
    asn.lookup("8.8.8.8", txt=fake)
    assert {t for _, t in fake.calls} == {0.7}


def test_private_cgnat_and_invalid_addresses_are_labelled_without_any_query() -> None:
    fake = FakeDns({})
    out = asn.lookup_many(["192.168.0.1", "100.64.5.5", "bogus"], txt=fake)
    assert fake.calls == []
    assert [out[i].category for i in out] == ["private", "cgnat", "invalid"]
    assert out["192.168.0.1"].label == "Private network" and out["100.64.5.5"].label == "Carrier-grade NAT"
    assert out["192.168.0.1"].asn is None and not out["192.168.0.1"].failed


def test_unannounced_address_is_unknown_and_cached_as_such() -> None:
    fake = FakeDns({})                                  # NXDOMAIN for everything
    info = asn.lookup("5.5.5.5", txt=fake)
    assert (info.asn, info.category, info.failed, info.label) == (None, "unknown", False, "Unknown AS")
    assert len(fake.calls) == 1                         # no name query without an ASN
    again = FakeDns({})
    assert asn.lookup("5.5.5.5", txt=again).category == "unknown" and again.calls == []


def test_dns_failure_is_graceful_and_not_cached() -> None:
    boom = FakeDns({"8.8.8.8.origin.asn.cymru.com": asn.DnsFailure("timeout")})
    info = asn.lookup("8.8.8.8", txt=boom)
    assert (info.asn, info.category, info.failed) == (None, "unknown", True)
    assert store.ip_cache_get(["8.8.8.8"], 1e9) == {}
    ok = google_dns()                                   # the next call retries, and now succeeds
    assert asn.lookup("8.8.8.8", txt=ok).asn == 15169 and ok.calls


def test_unexpected_exception_from_the_resolver_is_also_swallowed() -> None:
    info = asn.lookup("8.8.8.8", txt=FakeDns({"8.8.8.8.origin.asn.cymru.com": OSError("boom")}))
    assert info.failed and info.asn is None


def test_name_failure_keeps_the_asn_but_is_not_cached() -> None:
    fake = google_dns(**{"AS15169.asn.cymru.com": asn.DnsFailure("timeout")})
    info = asn.lookup("8.8.8.8", txt=fake)
    assert (info.asn, info.as_name, info.failed, info.label) == (15169, None, True, "AS15169")
    assert store.ip_cache_get(["8.8.8.8"], 1e9) == {}


def test_missing_name_record_is_definitive() -> None:
    fake = FakeDns({"8.8.8.8.origin.asn.cymru.com": [ORIGIN_GOOGLE]})   # AS record -> NXDOMAIN
    info = asn.lookup("8.8.8.8", txt=fake)
    assert (info.asn, info.as_name, info.failed) == (15169, None, False)
    assert "8.8.8.8" in store.ip_cache_get(["8.8.8.8"], 1e9)


def test_as_name_is_looked_up_once_per_asn() -> None:
    fake = FakeDns({"8.8.8.8.origin.asn.cymru.com": [ORIGIN_GOOGLE],
                    "9.8.8.8.origin.asn.cymru.com": [ORIGIN_GOOGLE],
                    "AS15169.asn.cymru.com": [NAME_GOOGLE]})
    asn.lookup("8.8.8.8", txt=fake, use_db=False)
    second = asn.lookup("8.8.8.9", txt=fake, use_db=False)
    assert second.as_name == "GOOGLE, US"
    assert [n for n, _ in fake.calls].count("AS15169.asn.cymru.com") == 1


def test_ip_cache_hit_needs_no_dns() -> None:
    asn.lookup("8.8.8.8", txt=google_dns())
    silent = FakeDns({})
    info = asn.lookup("8.8.8.8", txt=silent)
    assert (info.asn, info.as_name) == (15169, "GOOGLE, US") and silent.calls == []


def test_expired_row_is_a_miss() -> None:
    store.ip_cache_put([{"ip": "8.8.8.8", "asn": 1, "as_name": "STALE", "category": "public"}], now=1.0)
    assert store.ip_cache_get(["8.8.8.8"], 3600, now=1.0 + 3601) == {}
    assert store.ip_cache_get(["8.8.8.8"], 3600, now=1.0 + 3599)["8.8.8.8"]["as_name"] == "STALE"
    info = asn.lookup("8.8.8.8", txt=google_dns())
    assert info.as_name == "GOOGLE, US"                 # the stale row (1970) was ignored
    assert store.ip_cache_get(["8.8.8.8"], 3600)["8.8.8.8"]["as_name"] == "GOOGLE, US"


def test_a_broken_cache_does_not_break_lookups(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*a: Any, **k: Any) -> Any:
        raise RuntimeError("db is gone")
    monkeypatch.setattr(store, "ip_cache_get", broken)
    monkeypatch.setattr(store, "ip_cache_put", broken)
    assert asn.lookup("8.8.8.8", txt=google_dns()).asn == 15169


def test_lookup_many_dedupes_skips_empty_and_keeps_order() -> None:
    fake = google_dns()
    out = asn.lookup_many(["8.8.8.8", None, "10.0.0.1", "8.8.8.8", ""], txt=fake)
    assert list(out) == ["8.8.8.8", "10.0.0.1"]
    assert [n for n, _ in fake.calls].count("8.8.8.8.origin.asn.cymru.com") == 1


def test_use_db_false_never_touches_the_database(monkeypatch: pytest.MonkeyPatch) -> None:
    trap = lambda *a, **k: pytest.fail("database used")      # noqa: E731
    monkeypatch.setattr(store, "ip_cache_get", trap)
    monkeypatch.setattr(store, "ip_cache_put", trap)
    assert asn.lookup("8.8.8.8", txt=google_dns(), use_db=False).asn == 15169


# --------------------------------------------------------------------------- query_txt (dnspython mocked)
class FakeAnswer(list):
    pass


class RR:
    def __init__(self, *parts: bytes) -> None:
        self.strings = parts


def fake_resolver(monkeypatch: pytest.MonkeyPatch, result: Any) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    class R:
        def resolve(self, name: str, rtype: str) -> Any:
            seen.update(name=name, rtype=rtype, timeout=self.timeout, lifetime=self.lifetime)
            if isinstance(result, Exception):
                raise result
            return result

    monkeypatch.setattr(dns.resolver, "Resolver", R)
    return seen


def test_query_txt_joins_character_strings_and_sets_the_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = fake_resolver(monkeypatch, FakeAnswer([RR(b"15169 | 8.8.8.0/24 | ", b"US | arin | 1992-12-01")]))
    out = REAL_QUERY_TXT("8.8.8.8.origin.asn.cymru.com", 2.5)
    assert out == ["15169 | 8.8.8.0/24 | US | arin | 1992-12-01"]
    assert seen == {"name": "8.8.8.8.origin.asn.cymru.com", "rtype": "TXT", "timeout": 2.5, "lifetime": 2.5}


@pytest.mark.parametrize("exc", [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()])
def test_query_txt_no_such_record_is_an_empty_list(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    fake_resolver(monkeypatch, exc)
    assert REAL_QUERY_TXT("x", 1.0) == []


@pytest.mark.parametrize("exc", [dns.exception.Timeout(), dns.resolver.NoNameservers()])
def test_query_txt_resolver_trouble_is_a_dns_failure(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    fake_resolver(monkeypatch, exc)
    with pytest.raises(asn.DnsFailure):
        REAL_QUERY_TXT("x", 1.0)


def test_query_txt_without_dnspython_is_a_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins
    real_import = builtins.__import__

    def no_dns(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("dns"):
            raise ImportError("No module named 'dns'")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_dns)
    with pytest.raises(asn.DnsFailure, match="not installed"):
        REAL_QUERY_TXT("x", 1.0)


# --------------------------------------------------------------------------- annotate
def test_annotate_adds_as_fields_and_marks_timeouts_silent() -> None:
    hops = [{"ttl": 1, "ip": "192.168.0.1", "rtt": 1.0}, {"ttl": 2, "ip": None, "rtt": None},
            {"ttl": 3, "ip": "8.8.8.8", "rtt": 9.0}]
    out = asn.annotate(hops, txt=google_dns())
    assert [h["as_category"] for h in out] == ["private", "silent", "public"]
    assert out[2]["asn"] == 15169 and out[2]["as_name"] == "GOOGLE, US" and out[0]["asn"] is None
    assert "asn" not in hops[0]                          # the input is not modified


def test_annotate_uses_supplied_infos_without_any_lookup() -> None:
    infos = {"8.8.8.8": asn.AsnInfo("8.8.8.8", 15169, "GOOGLE, US", "public")}
    out = asn.annotate([{"ttl": 1, "ip": "8.8.8.8", "rtt": 1.0}, {"ttl": 2, "ip": "9.9.9.9", "rtt": 2.0}], infos)
    assert out[0]["asn"] == 15169 and out[1]["as_category"] == "unknown"


# --------------------------------------------------------------------------- collapse_to_as_path
def hop(ttl: int, ip: str | None, rtt: float | None, a: int | None = None, cat: str | None = None,
        name: str | None = None) -> dict[str, Any]:
    cat = cat or ("silent" if ip is None else "public" if a else "unknown")
    return {"ttl": ttl, "ip": ip, "rtt": rtt, "asn": a, "as_name": name, "as_category": cat}


def test_consecutive_hops_of_one_as_merge_with_entry_exit_and_deltas() -> None:
    hops = [hop(1, "192.168.0.1", 1.0, cat="private"),
            hop(2, "5.0.0.1", 10.0, 100, name="ISP"), hop(3, "5.0.0.2", 12.0, 100, name="ISP"),
            hop(4, "8.8.8.8", 30.0, 15169, name="GOOGLE")]
    blocks = asn.collapse_to_as_path(hops)
    assert [b.label for b in blocks] == ["Private network", "AS100 ISP", "AS15169 GOOGLE"]
    isp = blocks[1]
    assert (isp.kind, isp.asn, isp.entry_ttl, isp.exit_ttl, isp.hop_count) == ("as", 100, 2, 3, 2)
    assert (isp.entry_rtt, isp.exit_rtt) == (10.0, 12.0)
    assert isp.latency_delta == 11.0 and isp.internal_delta == 2.0      # 12 - 1 ; 12 - 10
    assert blocks[0].latency_delta == 1.0                               # the source counts as 0 ms
    assert blocks[2].latency_delta == 18.0 and blocks[2].internal_delta == 0.0
    assert isp.ips == ("5.0.0.1", "5.0.0.2")


def test_a_silent_hop_inside_one_as_does_not_split_the_block() -> None:
    hops = [hop(1, "5.0.0.1", 5.0, 100), hop(2, None, None), hop(3, "5.0.0.3", 8.0, 100)]
    (b,) = asn.collapse_to_as_path(hops)
    assert (b.entry_ttl, b.exit_ttl, b.hop_count) == (1, 3, 3)


def test_silent_hops_between_different_networks_form_their_own_block() -> None:
    hops = [hop(1, "5.0.0.1", 5.0, 100), hop(2, None, None), hop(3, "8.8.8.8", 20.0, 15169)]
    blocks = asn.collapse_to_as_path(hops)
    assert [b.kind for b in blocks] == ["as", "silent", "as"]
    assert blocks[1].label == "No reply" and blocks[1].latency_delta is None
    assert blocks[2].latency_delta == 15.0                  # measured from the last RTT we saw


def test_leading_silent_hops_are_kept_and_trailing_ones_dropped() -> None:
    hops = [hop(1, None, None), hop(2, "5.0.0.1", 5.0, 100), hop(3, None, None), hop(4, None, None)]
    blocks = asn.collapse_to_as_path(hops)
    assert [(b.kind, b.entry_ttl) for b in blocks] == [("silent", 1), ("as", 2)]


def test_the_same_as_seen_again_after_another_is_a_separate_block() -> None:
    hops = [hop(1, "5.0.0.1", 1.0, 100), hop(2, "6.0.0.1", 2.0, 200), hop(3, "5.0.0.9", 3.0, 100)]
    assert [b.asn for b in asn.collapse_to_as_path(hops)] == [100, 200, 100]


def test_private_cgnat_and_unknown_hops_each_merge_with_their_own_kind() -> None:
    hops = [hop(1, "192.168.0.1", 1.0, cat="private"), hop(2, "10.0.0.1", 2.0, cat="private"),
            hop(3, "100.64.0.1", 3.0, cat="cgnat"), hop(4, "100.64.0.2", 4.0, cat="cgnat"),
            hop(5, "7.7.7.7", 5.0, cat="unknown"), hop(6, "7.7.7.8", 6.0, cat="unknown")]
    blocks = asn.collapse_to_as_path(hops)
    assert [(b.kind, b.hop_count) for b in blocks] == [("private", 2), ("cgnat", 2), ("unknown", 2)]
    assert [b.label for b in blocks] == ["Private network", "Carrier-grade NAT", "Unknown AS"]


def test_missing_rtts_give_none_deltas_and_the_next_block_measures_from_the_last_known_rtt() -> None:
    hops = [hop(1, "5.0.0.1", 4.0, 100), hop(2, "6.0.0.1", None, 200), hop(3, "7.0.0.1", 10.0, 300)]
    a, b, c = asn.collapse_to_as_path(hops)
    assert b.exit_rtt is None and b.latency_delta is None and b.internal_delta is None
    assert c.latency_delta == 6.0                            # 10 - 4


def test_latency_delta_can_be_negative_and_is_not_clamped() -> None:
    hops = [hop(1, "5.0.0.1", 20.0, 100), hop(2, "6.0.0.1", 15.0, 200)]
    assert asn.collapse_to_as_path(hops)[1].latency_delta == -5.0


def test_empty_and_unsorted_input() -> None:
    assert asn.collapse_to_as_path([]) == []
    out = asn.collapse_to_as_path([hop(2, "6.0.0.1", 2.0, 200), hop(1, "5.0.0.1", 1.0, 100)])
    assert [b.asn for b in out] == [100, 200]


def test_block_as_dict_is_json_serialisable() -> None:
    import json
    (b,) = asn.collapse_to_as_path([hop(1, "5.0.0.1", 1.0, 100, name="ISP")])
    d = json.loads(json.dumps(b.as_dict()))
    assert d["label"] == "AS100 ISP" and d["ips"] == ["5.0.0.1"] and d["entry_ttl"] == 1


def test_collapse_accepts_hops_that_were_never_annotated() -> None:
    out = asn.collapse_to_as_path([{"ttl": 1, "ip": "5.0.0.1", "rtt": 1.0}, {"ttl": 2, "ip": None, "rtt": None}])
    assert [b.kind for b in out] == ["unknown"]
