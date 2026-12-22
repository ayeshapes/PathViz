"""Tests for engine/fallback.py: parser (from fixture files) and command building.

The parser tests are *characterisation* tests: they pin what the parser does today,
including known quirks (marked QUIRK), so the Scapy engine and any parser rewrite can
be compared against them. Nothing here runs a real trace.
"""
import subprocess
from pathlib import Path
from typing import Any

import pytest

from engine import fallback
from engine.errors import TraceError

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> str:
    """Read a fixture byte-exact (Windows ones are CRLF) so line endings are really tested."""
    return (FIXTURES / name).read_bytes().decode()


def ips(hops: list[dict[str, Any]]) -> list[str | None]:
    return [h["ip"] for h in hops]


# --------------------------------------------------------------------------- Windows
def test_windows_clean_trace() -> None:
    hops = fallback.parse(load("tracert_windows_ok.txt"))
    assert [h["ttl"] for h in hops] == [1, 2, 3, 4, 5, 6]
    assert ips(hops) == ["192.168.1.1", "10.20.0.1", "172.16.5.9", "203.0.113.5",
                         "198.51.100.17", "93.184.216.34"]
    assert [h["rtt"] for h in hops] == pytest.approx([1.0, 26 / 3, 11.0, 24.0, 124 / 3, 94.0])


def test_windows_header_and_footer_are_not_hops() -> None:
    text = load("tracert_windows_ok.txt")
    assert "Tracing route" in text and "Trace complete" in text
    assert len(fallback.parse(text)) == 6


def test_windows_crlf_and_lf_parse_identically() -> None:
    crlf = load("tracert_windows_timeouts.txt")
    assert "\r\n" in crlf
    assert fallback.parse(crlf) == fallback.parse(crlf.replace("\r\n", "\n"))


def test_windows_timeouts_with_asterisks() -> None:
    hops = fallback.parse(load("tracert_windows_timeouts.txt"))
    assert [h["ttl"] for h in hops] == [1, 2, 3, 4, 5, 6, 7]
    # "* * *  Request timed out." -> no ip, no rtt (the words must not leak into either field)
    for ttl in (2, 4, 6, 7):
        assert hops[ttl - 1] == {"ttl": ttl, "ip": None, "rtt": None}
    # partial loss "12 ms * 14 ms": ip kept, rtt is the mean of the replies that did arrive
    assert hops[2] == {"ttl": 3, "ip": "10.20.0.1", "rtt": pytest.approx(13.0)}


def test_quirk_windows_less_than_one_ms_is_read_as_exactly_one() -> None:
    # QUIRK: "<1 ms" is parsed as 1.0 although the true value is below 1 ms.
    assert fallback.parse("  1    <1 ms    <1 ms    <1 ms  192.168.1.1")[0]["rtt"] == 1.0


def test_windows_unreachable_reply_has_ip_but_no_rtt() -> None:
    hop = fallback.parse("  3  192.168.1.5  reports: Destination host unreachable.")[0]
    assert hop == {"ttl": 3, "ip": "192.168.1.5", "rtt": None}


# --------------------------------------------------------------------------- Linux
def test_linux_clean_trace() -> None:
    hops = fallback.parse(load("traceroute_linux_ok.txt"))
    assert [h["ttl"] for h in hops] == [1, 2, 3, 4, 5, 6]
    assert hops[0] == {"ttl": 1, "ip": "192.168.1.1", "rtt": pytest.approx((0.412 + 0.388 + 0.371) / 3)}
    assert hops[-1]["ip"] == "93.184.216.34"
    assert hops[-1]["rtt"] == pytest.approx((93.311 + 94.250 + 93.870) / 3)


def test_linux_header_line_is_not_a_hop() -> None:
    text = load("traceroute_linux_ok.txt")
    assert text.startswith("traceroute to") and len(fallback.parse(text)) == 6


def test_linux_timeouts_with_asterisks() -> None:
    hops = fallback.parse(load("traceroute_linux_timeouts.txt"))
    assert [h["ttl"] for h in hops] == [1, 2, 3, 4, 5, 6, 7]
    assert hops[1] == {"ttl": 2, "ip": None, "rtt": None}                     # "* * *"
    assert hops[5] == {"ttl": 6, "ip": None, "rtt": None}
    assert hops[6] == {"ttl": 7, "ip": None, "rtt": None}
    assert hops[2] == {"ttl": 3, "ip": "10.20.0.1", "rtt": pytest.approx(13.0)}   # "12 ms * 14 ms"
    assert hops[3] == {"ttl": 4, "ip": "172.16.5.9", "rtt": pytest.approx(20.5)}  # leading "*"


def test_linux_load_balanced_hop_uses_first_ip_but_averages_all_rtts() -> None:
    # QUIRK: three probes answered by two routers (ECMP). Only the first IP is kept and the
    # RTT mixes both routers, so per-router latency is lost. Paris-style probing will fix this.
    hop = fallback.parse(load("traceroute_linux_timeouts.txt"))[4]
    assert hop == {"ttl": 5, "ip": "198.51.100.17", "rtt": pytest.approx((41 + 44 + 42) / 3)}


def test_quirk_ecmp_continuation_line_is_dropped() -> None:
    # QUIRK: when traceroute prints the second router on its own indented line, that line
    # does not start with a hop number and is ignored.
    text = " 5  198.51.100.17  41.0 ms\n    203.0.113.77  44.0 ms\n"
    assert fallback.parse(text) == [{"ttl": 5, "ip": "198.51.100.17", "rtt": 41.0}]


def test_linux_without_n_flag_takes_ip_from_parentheses() -> None:
    hops = fallback.parse(load("traceroute_linux_hostnames.txt"))
    assert ips(hops) == ["192.168.1.1", None, "10.20.0.1"]
    assert hops[2]["rtt"] == pytest.approx(9.5)       # digits inside "ae-1.core" are not an IP


# --------------------------------------------------------------------------- edge cases
@pytest.mark.parametrize("text", ["", "\n\n", "Trace complete.\n", "Unable to resolve target system name x.\n"])
def test_no_hop_lines_gives_empty_list(text: str) -> None:
    assert fallback.parse(text) == []


def test_quirk_ipv6_hops_are_not_recognised() -> None:
    # QUIRK: the IP regex is IPv4-only, so an IPv6 hop looks like a timeout that has an RTT.
    hop = fallback.parse(" 2  2001:db8::1  1.0 ms  1.1 ms  1.2 ms")[0]
    assert hop["ip"] is None and hop["rtt"] == pytest.approx(1.1)


def test_quirk_octets_are_not_range_checked() -> None:
    # QUIRK: "999.1.1.1" is accepted as an IP (intel.geo later rejects it with ValueError).
    assert fallback.parse(" 1  999.1.1.1  1 ms")[0]["ip"] == "999.1.1.1"


# --------------------------------------------------------------------------- run_trace
def _fake_run(captured: dict[str, Any], stdout: str):
    def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        captured.update(cmd=cmd, **kw)
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
    return run


def test_run_trace_linux_command_and_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    got: dict[str, Any] = {}
    monkeypatch.setattr(fallback.platform, "system", lambda: "Linux")
    monkeypatch.setattr(fallback.subprocess, "run", _fake_run(got, load("traceroute_linux_ok.txt")))
    assert len(fallback.run_trace("example.com", max_hops=20)) == 6
    assert got["cmd"] == ["traceroute", "-4", "-n", "-m", "20", "example.com"]    # argv list, no shell
    assert got["timeout"] == 180 and got["capture_output"] is True


def test_run_trace_windows_command(monkeypatch: pytest.MonkeyPatch) -> None:
    got: dict[str, Any] = {}
    monkeypatch.setattr(fallback.platform, "system", lambda: "Windows")
    monkeypatch.setattr(fallback.subprocess, "run", _fake_run(got, load("tracert_windows_ok.txt")))
    assert len(fallback.run_trace("example.com")) == 6
    assert got["cmd"] == ["tracert", "-4", "-d", "-h", "30", "-w", "1000", "example.com"]


def test_run_trace_reports_a_subprocess_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(cmd: list[str], **kw: Any) -> None:
        raise subprocess.TimeoutExpired(cmd, 180)
    monkeypatch.setattr(fallback.subprocess, "run", boom)
    with pytest.raises(TraceError, match="did not finish"):
        fallback.run_trace("example.com")


def test_run_trace_reports_a_missing_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(cmd: list[str], **kw: Any) -> None:
        raise FileNotFoundError(cmd[0])
    monkeypatch.setattr(fallback.subprocess, "run", boom)
    with pytest.raises(TraceError, match="not installed"):
        fallback.run_trace("example.com")


@pytest.mark.parametrize("stderr, error, text", [
    ("x.invalid: Name or service not known", ValueError, "Cannot resolve"),
    ("socket: Operation not permitted", TraceError, "Operation not permitted"),
])
def test_run_trace_does_not_turn_a_failed_command_into_an_empty_route(
        monkeypatch: pytest.MonkeyPatch, stderr: str, error: type, text: str) -> None:
    monkeypatch.setattr(fallback.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr=stderr))
    with pytest.raises(error, match=text):
        fallback.run_trace("x.invalid")


# ------------------------------------------------------------------ destination address
@pytest.mark.parametrize("text, ip", [
    (load("tracert_windows_ok.txt"), "93.184.216.34"),
    (load("traceroute_linux_ok.txt"), "93.184.216.34"),
    ("\nTracing route to 8.8.8.8 over a maximum of 30 hops\n\n  1  1 ms  1 ms  1 ms  10.0.0.1\n", "8.8.8.8"),
    ("  1  1 ms  1 ms  1 ms  10.0.0.1\n", None),          # no header: a router is never taken for the destination
    ("", None),
])
def test_destination_is_read_from_the_header_only(text: str, ip: str | None) -> None:
    assert fallback.destination(text) == ip


def test_run_trace_carries_the_destination(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fallback.subprocess, "run", _fake_run({}, load("tracert_windows_ok.txt")))
    assert fallback.run_trace("example.com").target_ip == "93.184.216.34"
