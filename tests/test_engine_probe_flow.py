"""Paris-style flow control in engine.probe: Flow.create, ICMP checksum compensation,
UDP/TCP flow constancy. Pure packet building: no sockets, no network."""
from __future__ import annotations

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import checksum as inet_checksum

from engine.probe import (MAX_FLOW_ID, PAYLOAD, Flow, Mode, ReplyKind, build_probe,
                          icmp_compensation, match_reply)

TARGET = "192.0.2.9"
# the keys a default trace uses: 30 TTLs x 3 probes, then the extremes of the 16-bit field
TRACE_KEYS = [(ttl - 1) * 3 + idx + 1 for ttl in range(1, 31) for idx in range(3)]
EDGE_KEYS = [1, 2, 255, 256, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF]


def _icmp_part(flow: Flow, key: int, ttl: int = 5) -> bytes:
    """The ICMP message exactly as it would go on the wire (IP header is 20 bytes)."""
    return bytes(build_probe(flow, ttl, key))[20:]


def _icmp_checksum_field(msg: bytes) -> int:
    return int.from_bytes(msg[2:4], "big")


# --------------------------------------------------------------------------- ICMP checksum
@pytest.mark.parametrize("flow_id", [0, 1, 7, 1000, MAX_FLOW_ID])
def test_icmp_checksum_is_constant_across_all_probes_of_a_trace(flow_id: int) -> None:
    flow = Flow.create(Mode.ICMP, TARGET, flow_id=flow_id)
    seen = {_icmp_checksum_field(_icmp_part(flow, k)) for k in TRACE_KEYS + EDGE_KEYS}
    assert seen == {flow.checksum}


@pytest.mark.parametrize("key", [1, 2, 90, 0xFFFF])
def test_icmp_checksum_on_the_wire_is_a_valid_checksum(key: int) -> None:
    """Constant is not enough: a receiver must accept the packet, so it must verify."""
    flow = Flow.create(Mode.ICMP, TARGET, flow_id=3)
    assert inet_checksum(_icmp_part(flow, key)) == 0      # sum over the whole message incl. checksum


def test_icmp_key_and_identifier_are_untouched_by_the_compensation() -> None:
    """The probe is still identified by sequence number; the identifier stays fixed."""
    flow = Flow.create(Mode.ICMP, TARGET, flow_id=2)
    for key in (1, 17, 90):
        icmp = build_probe(flow, 3, key)[ICMP]
        assert (icmp.seq, icmp.id, icmp.type, icmp.code) == (key, flow.ident, 8, 0)


def test_without_compensation_the_checksum_would_vary() -> None:
    """Negative control: this is the classic behaviour the compensation word removes."""
    flow = Flow.create(Mode.ICMP, TARGET)
    naive = {_icmp_checksum_field(bytes(ICMP(type=8, id=flow.ident, seq=k) / Raw(PAYLOAD)))
             for k in TRACE_KEYS}
    assert len(naive) > 1


def test_compensation_word_fits_16_bits_and_is_not_constant() -> None:
    flow = Flow.create(Mode.ICMP, TARGET, flow_id=5)
    words = [icmp_compensation(flow, k) for k in TRACE_KEYS + EDGE_KEYS]
    assert all(0 <= w <= 0xFFFE for w in words)
    assert len(set(words)) > 1          # it has to move to cancel the changing sequence number


def test_icmp_checksum_differs_between_flow_ids_and_is_never_zero_or_ffff() -> None:
    checksums = [Flow.create(Mode.ICMP, TARGET, flow_id=i).checksum for i in range(MAX_FLOW_ID + 1)]
    assert len(set(checksums)) == len(checksums)           # injective: every id is its own flow
    assert all(1 <= c <= 0xFFFE for c in checksums)


# --------------------------------------------------------------------------- UDP / TCP
def test_udp_flow_is_constant_and_key_rides_in_the_ip_id() -> None:
    flow = Flow.create(Mode.UDP, TARGET, flow_id=4)
    headers, ids = set(), []
    for ttl, key in zip(range(1, 31), TRACE_KEYS[::3]):
        pkt = build_probe(flow, ttl, key)
        headers.add(bytes(pkt)[20:28])         # whole UDP header: ports, length AND checksum
        ids.append(pkt[IP].id)
    assert len(headers) == 1                   # ports and UDP checksum identical for every probe
    assert ids == TRACE_KEYS[::3]              # ...while the probes remain distinguishable
    pkt = build_probe(flow, 1, 1)
    assert (pkt[UDP].sport, pkt[UDP].dport) == (flow.sport, flow.dport)


def test_tcp_flow_is_constant_and_key_rides_in_the_sequence_number() -> None:
    flow = Flow.create(Mode.TCP, TARGET, flow_id=4, port=443)
    ports, seqs = set(), []
    for key in TRACE_KEYS:
        pkt = build_probe(flow, 7, key)
        ports.add((pkt[TCP].sport, pkt[TCP].dport))
        seqs.append(pkt[TCP].seq)
    assert ports == {(flow.sport, 443)} and seqs == TRACE_KEYS


@pytest.mark.parametrize("mode", list(Mode))
def test_flow_tuple_is_constant_within_a_trace_and_differs_between_flow_ids(mode: Mode) -> None:
    a = Flow.create(mode, TARGET, flow_id=0)
    assert a == Flow.create(mode, TARGET, flow_id=0)       # pure function of the arguments
    tuples = {Flow.create(mode, TARGET, flow_id=i).flow_tuple for i in range(50)}
    assert len(tuples) == 50


def test_flow_tuple_contents() -> None:
    icmp = Flow.create(Mode.ICMP, TARGET, flow_id=1)
    assert icmp.flow_tuple == (1, 8, 0, icmp.checksum)
    udp, tcp = Flow.create(Mode.UDP, TARGET, flow_id=1), Flow.create(Mode.TCP, TARGET, flow_id=1)
    assert udp.flow_tuple == (17, udp.sport, 33434) and tcp.flow_tuple == (6, tcp.sport, 80)


def test_udp_and_tcp_vary_only_the_source_port_between_flows() -> None:
    """Both ports moving together would let an XOR-of-ports hash map neighbours to one link."""
    for mode in (Mode.UDP, Mode.TCP):
        a, b = Flow.create(mode, TARGET, flow_id=0), Flow.create(mode, TARGET, flow_id=1)
        assert a.dport == b.dport and a.sport != b.sport


def test_flow_does_not_depend_on_the_process_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stored flow_id must mean the same packets after a restart."""
    before = Flow.create(Mode.ICMP, TARGET, flow_id=9)
    monkeypatch.setattr("os.getpid", lambda: 424242)
    assert Flow.create(Mode.ICMP, TARGET, flow_id=9) == before


@pytest.mark.parametrize("bad", [-1, MAX_FLOW_ID + 1])
def test_flow_id_out_of_range_is_rejected(bad: int) -> None:
    with pytest.raises(ValueError, match="flow_id"):
        Flow.create(Mode.UDP, TARGET, flow_id=bad)


# --------------------------------------------------------------------------- matching still works
def _router_reply(probe: IP, router: str = "10.9.9.9") -> IP:
    """What a router sends back: ICMP Time Exceeded quoting IP header + first 8 payload bytes."""
    quoted = bytes(probe)[:28]
    return IP(bytes(IP(src=router, dst="192.0.2.1") / ICMP(type=11, code=0) / Raw(quoted)))


@pytest.mark.parametrize("mode", list(Mode))
def test_router_replies_still_match_their_probe_key(mode: Mode) -> None:
    flow = Flow.create(mode, TARGET, flow_id=6)
    for key in (1, 42, 90):
        reply = match_reply(_router_reply(build_probe(flow, 4, key)), flow)
        assert reply is not None
        assert (reply.key, reply.ip, reply.kind) == (key, "10.9.9.9", ReplyKind.TTL_EXCEEDED)


def test_reply_for_a_different_flow_is_ignored() -> None:
    """Two flows share a host: flow 1's quoted ports/identifier must not match flow 0."""
    mine, other = (Flow.create(Mode.UDP, TARGET, flow_id=i) for i in (0, 1))
    assert match_reply(_router_reply(build_probe(other, 4, 3)), mine) is None
    icmp_mine, icmp_other = (Flow.create(Mode.ICMP, TARGET, flow_id=i) for i in (0, 1))
    assert match_reply(_router_reply(build_probe(icmp_other, 4, 3)), icmp_mine) is None
