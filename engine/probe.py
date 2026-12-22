"""Probe packets, reply matching and raw packet I/O for the Scapy traceroute engine.

How reply matching works (the part to describe in the report)
=============================================================
A traceroute sends many probes and gets many replies back, in any order, from many
routers. To time a probe we must know *which probe* a given reply answers. Every probe
therefore carries a unique **key**, hidden in a header field that the network sends
back to us. Where that field is depends on the probe type, because the reply type
depends on it too:

======== ============================== ==================================== ===========
Mode     Key stored in (probe)          Router reply (TTL expired)           Terminates
======== ============================== ==================================== ===========
ICMP     ICMP sequence number           ICMP Time Exceeded quoting our       Echo Reply
         (identifier fixed)             Echo Request                         (type 0)
UDP      IP identification field        ICMP Time Exceeded quoting our       ICMP Port
         (ports fixed)                  UDP datagram                         Unreachable
TCP SYN  TCP sequence number            ICMP Time Exceeded quoting our SYN   SYN-ACK or
         (ports fixed)                                                       RST
======== ============================== ==================================== ===========

1. **Router replies (Time Exceeded / Destination Unreachable).** A router that drops a
   packet because its TTL reached zero returns an ICMP error whose payload is a copy
   of the *original IP header plus the first 8 bytes of the original payload*
   (RFC 792). Scapy dissects that copy as the layers ``IPerror`` and ``ICMPerror`` /
   ``UDPerror`` / ``TCPerror``. Those 8 bytes are exactly enough to contain the ICMP
   identifier and sequence number, or the UDP/TCP ports, or the TCP sequence number.
   We accept the reply only if the quoted header says: destination == our target,
   right protocol, and (identifier, or ports) == ours. Then the key is read from the
   quoted header and that is the probe it answers. We never compare the quoted TTL or
   checksum, because routers rewrite them before quoting.
2. **Destination replies.** The target does not send an error, it answers the probe
   itself: an ICMP Echo Reply (from the target's address) echoes our identifier and sequence number back; a TCP
   SYN-ACK or RST acknowledges ``seq + 1``, so ``ack - 1`` is the key (and the TCP
   ports must be ours, mirrored). A UDP datagram to a closed port draws an ICMP Port
   Unreachable (a Destination Unreachable, code 3) that quotes the probe like a router
   reply does.
3. **Everything else is ignored**: other programs' ICMP, our own outgoing probes (the
   sniffer sees them too), replies for keys not currently outstanding, truncated
   quotes.

Paris-style flow control (the part to describe in the report)
=============================================================
Routers that load-balance per flow hash the *flow identifier* of every packet to pick an
outgoing link: addresses and protocol, plus the first four bytes of the transport header
(UDP/TCP source and destination port; for ICMP the type, code and **checksum**). If those
bytes differ from probe to probe, probes of one trace are spread over different links and
the result is a path that no packet ever took. So within one trace **everything the hash
can see is constant**, and the probe key travels in a field that is quoted back but not
hashed:

======== ======================== ======================================================
Mode     Constant per trace       How each probe is told apart
======== ======================== ======================================================
UDP      source + dest port       IP identification (so the UDP checksum is constant too)
TCP SYN  source + dest port       TCP sequence number
ICMP     type, code, **checksum** sequence number; a 16-bit *compensation word* at the end
                                  of the payload is chosen per probe so that the checksum
                                  comes out identical (see :func:`icmp_compensation`)
======== ======================== ======================================================

ICMP compensation edits the payload rather than the identifier, so the identifier stays
fixed and reply matching needs no change. (Routers quote only the first 8 bytes of our
ICMP message, i.e. type, code, checksum, identifier, sequence; they never need the
payload.) A different ``flow_id`` gives a different tuple (UDP/TCP: source port; ICMP:
checksum), so repeating a trace with several ids explores the paths a balancer spreads
flows over; see :mod:`engine.flows`.

``flow_id`` is a pure function of its number, **not** of the process id: the same
``flow_id`` produces the same packets after a restart, so a stored ``flow_id`` identifies
the same flow on every run. The price is that two PathViz processes tracing the same
target with the same ``flow_id`` at the same moment would see each other's replies.

RTT is measured with ``time.perf_counter`` immediately before the send call and in the
sniffer callback when the reply arrives. That includes a small, constant software
overhead (building and dissecting the packet), typically well under a millisecond.
"""
from __future__ import annotations

import errno
import logging
import os
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Protocol

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP, ICMPerror, IPerror, TCPerror, UDPerror
from scapy.packet import Packet, Raw
from scapy.sendrecv import AsyncSniffer

from engine.errors import PrivilegeError

__all__ = [
    "Flow", "MAX_FLOW_ID", "Mode", "PrivilegeError", "ProbeReply", "ProbeResult",
    "RawTransport", "Reply", "ReplyKind", "Transport", "build_probe", "check_privileges",
    "icmp_compensation", "match_reply", "max_key",
]

log = logging.getLogger(__name__)

UDP_BASE_PORT = 33434          # the traditional traceroute port range starts here
DEFAULT_TCP_PORT = 80
PAYLOAD = b"PathViz2.0-probe"  # 16 bytes (8 words); gives the probe a body
MAX_FLOW_ID = 0x3FFF           # flow ids 0..16383: one distinct source port / checksum each
_SPORT_BASE = 0xC000           # 49152, start of the dynamic port range
_IDENT_BASE = 0x5056           # "PV": ICMP identifier of flow 0, distinct from ping's pid-based ids
_CKSUM_PRIME = 65521           # largest prime < 2**16, so ``id * 40503 mod prime`` is injective

_ICMP_ECHO_REPLY, _ICMP_DEST_UNREACH, _ICMP_ECHO_REQUEST, _ICMP_TIME_EXCEEDED = 0, 3, 8, 11
_CODE_PORT_UNREACH = 3
_TCP_SYN, _TCP_RST, _TCP_ACK = 0x02, 0x04, 0x10


# --------------------------------------------------------------------------- data types
class Mode(str, Enum):
    """Probe type."""

    ICMP = "icmp"
    UDP = "udp"
    TCP = "tcp"


class ReplyKind(str, Enum):
    """What a matched reply means for the trace."""

    TTL_EXCEEDED = "ttl_exceeded"          # an intermediate router: keep going
    ECHO_REPLY = "echo_reply"              # ICMP mode: the destination answered
    PORT_UNREACHABLE = "port_unreachable"  # UDP mode: the destination answered
    SYN_ACK = "syn_ack"                    # TCP mode: port open, destination answered
    RST = "rst"                            # TCP mode: port closed, destination answered
    UNREACHABLE = "unreachable"            # a router says "no route / prohibited": dead end

    @property
    def reached_destination(self) -> bool:
        """True if the target host itself answered."""
        return self in _REACHED

    @property
    def terminal(self) -> bool:
        """True if probing further TTLs is pointless (target reached or dead end)."""
        return self is not ReplyKind.TTL_EXCEEDED


_REACHED = frozenset({ReplyKind.ECHO_REPLY, ReplyKind.PORT_UNREACHABLE,
                      ReplyKind.SYN_ACK, ReplyKind.RST})


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of one probe. ``ip`` and ``rtt_ms`` are ``None`` when no reply arrived."""

    ttl: int
    probe_idx: int
    ip: str | None
    rtt_ms: float | None
    kind: ReplyKind | None = None      # extra: what the reply was (None = lost)


@dataclass(frozen=True)
class Reply:
    """A reply recognised by :func:`match_reply` (before timing)."""

    key: int           # the probe key it answers
    ip: str            # who sent the reply
    kind: ReplyKind


@dataclass(frozen=True)
class ProbeReply:
    """A timed reply, as returned by a :class:`Transport`."""

    ip: str
    kind: ReplyKind
    rtt_ms: float


@dataclass(frozen=True)
class Flow:
    """Everything that stays constant across the probes of one trace.

    ``ident`` is the fixed ICMP identifier; ``checksum`` is the ICMP checksum every probe
    is forced to carry; ``sport``/``dport`` are the fixed UDP/TCP ports. Together with the
    addresses and protocol they are the *flow identifier* that per-flow load balancers
    hash (see :attr:`flow_tuple`). ``flow_id`` records which flow this is.
    """

    mode: Mode
    target_ip: str
    ident: int
    sport: int
    dport: int
    flow_id: int = 0
    checksum: int = 0          # ICMP only; 0 for UDP/TCP

    @classmethod
    def create(cls, mode: Mode, target_ip: str, *, flow_id: int = 0,
               port: int | None = None, ident: int | None = None) -> "Flow":
        """Derive the constant header values of flow number ``flow_id`` (0..MAX_FLOW_ID).

        Distinct ids give distinct flow tuples: UDP/TCP differ in **source port only**
        (so a balancer that XORs the two ports cannot map neighbouring ids to the same
        link, which changing both ports by +1 would do); ICMP differs in the forced
        checksum. ``port`` is the destination port (UDP default 33434, TCP default 80;
        use 443 for HTTPS).
        """
        if not 0 <= flow_id <= MAX_FLOW_ID:
            raise ValueError(f"flow_id must be 0..{MAX_FLOW_ID}, got {flow_id}")
        ident = (_IDENT_BASE + flow_id) & 0xFFFF if ident is None else ident
        sport = _SPORT_BASE + flow_id
        default_port = UDP_BASE_PORT if mode is Mode.UDP else DEFAULT_TCP_PORT
        dport = default_port if port is None else port
        if not 0 <= ident <= 0xFFFF or not 1 <= dport <= 0xFFFF:
            raise ValueError(f"identifier/port out of range: ident={ident}, dport={dport}")
        # 1..65521: never 0 or 0xFFFF, the two spellings of "zero" in one's-complement
        checksum = 1 + (flow_id + 1) * 40503 % _CKSUM_PRIME if mode is Mode.ICMP else 0
        return cls(mode, target_ip, ident, sport, dport, flow_id, checksum)

    @property
    def flow_tuple(self) -> tuple[int | str, ...]:
        """The header values a per-flow load balancer can hash, besides the IP addresses.

        ICMP: ``(protocol, type, code, checksum)``; UDP/TCP: ``(protocol, sport, dport)``.
        Constant for the whole trace, different between flow ids.
        """
        if self.mode is Mode.ICMP:
            return (1, _ICMP_ECHO_REQUEST, 0, self.checksum)
        return (17 if self.mode is Mode.UDP else 6, self.sport, self.dport)


def max_key(mode: Mode) -> int:
    """Largest probe key the mode can carry: 16-bit field for ICMP/UDP, 32-bit for TCP."""
    return 0xFFFFFFFE if mode is Mode.TCP else 0xFFFF


# --------------------------------------------------------------------------- building
def icmp_compensation(flow: Flow, key: int) -> int:
    """The 16-bit payload word that makes the ICMP checksum of probe ``key`` equal ``flow.checksum``.

    The Internet checksum is the one's complement of the one's-complement sum of the
    message's 16-bit words (checksum field counted as 0). Everything else in the probe is
    fixed (type/code ``0x0800``, identifier, payload) except the sequence number ``key``,
    so call ``R`` the sum of those words *without* the compensation word ``X``. We want
    ``~(R + X) == checksum``, i.e. ``R + X == ~checksum`` (mod 0xFFFF), hence
    ``X = (~checksum - R) mod 0xFFFF``. A solution always exists, and because
    ``flow.checksum`` is never 0 or 0xFFFF the sum is never the ambiguous "negative zero".
    """
    target = ~flow.checksum & 0xFFFF
    words = struct.unpack(f"!{len(PAYLOAD) // 2}H", PAYLOAD)
    fixed = (_ICMP_ECHO_REQUEST << 8) + flow.ident + key + sum(words)
    return (target - fixed) % 0xFFFF


def build_probe(flow: Flow, ttl: int, key: int) -> Packet:
    """Build one probe packet carrying ``key`` (1 <= key <= :func:`max_key`)."""
    if not 1 <= ttl <= 255:
        raise ValueError(f"ttl must be 1..255, got {ttl}")
    if not 1 <= key <= max_key(flow.mode):
        raise ValueError(f"probe key {key} does not fit the {flow.mode.value} probe field")
    ip = IP(dst=flow.target_ip, ttl=ttl)
    if flow.mode is Mode.ICMP:
        body = PAYLOAD + struct.pack("!H", icmp_compensation(flow, key))
        return ip / ICMP(type=_ICMP_ECHO_REQUEST, code=0, id=flow.ident, seq=key) / Raw(body)
    if flow.mode is Mode.UDP:
        ip.id = key                                  # key rides in the IP ID (non-zero, so never rewritten)
        return ip / UDP(sport=flow.sport, dport=flow.dport) / Raw(PAYLOAD)
    return ip / TCP(sport=flow.sport, dport=flow.dport, flags="S", seq=key, window=1024)


# --------------------------------------------------------------------------- matching
def match_reply(pkt: Packet, flow: Flow) -> Reply | None:
    """Decide whether ``pkt`` is a reply to one of our probes; return its key, or ``None``.

    Pure function: it looks only at ``pkt`` and ``flow`` (see the module docstring for
    the rules). ``pkt`` may start at the IP layer or at an Ethernet/loopback header.
    Returns ``None`` for anything that is not provably an answer to this trace.
    """
    ip = pkt.getlayer(IP)       # first IP layer = the outer one (IPerror, the quote, comes later)
    if ip is None:
        return None
    if ip.proto == 1:
        return _match_icmp(pkt, ip, flow)
    if ip.proto == 6 and flow.mode is Mode.TCP:
        return _match_tcp_direct(pkt, ip, flow)
    return None


def _match_icmp(pkt: Packet, ip: Packet, flow: Flow) -> Reply | None:
    icmp = pkt.getlayer(ICMP)   # outer ICMP header (ICMPerror, the quote, comes after it)
    if icmp is None:
        return None
    kind = icmp.type
    if kind == _ICMP_ECHO_REPLY:
        # the source check keeps concurrent traces apart: two targets traced with one flow id share the
        # ICMP identifier and the keys, so without it one could take the other's Echo Reply as its own
        if flow.mode is Mode.ICMP and icmp.id == flow.ident and ip.src == flow.target_ip:
            return Reply(icmp.seq, ip.src, ReplyKind.ECHO_REPLY)
        return None              # (our own Echo Request, type 8, also falls out here)
    if kind not in (_ICMP_TIME_EXCEEDED, _ICMP_DEST_UNREACH):
        return None
    if kind == _ICMP_TIME_EXCEEDED and icmp.code != 0:
        return None              # code 1 = fragment reassembly timeout: not about our TTL
    quoted = pkt.getlayer(IPerror)
    if quoted is None or quoted.dst != flow.target_ip:
        return None
    key = _quoted_key(pkt, quoted, flow)
    if key is None:
        return None
    if kind == _ICMP_TIME_EXCEEDED:
        return Reply(key, ip.src, ReplyKind.TTL_EXCEEDED)
    if flow.mode is Mode.UDP and icmp.code == _CODE_PORT_UNREACH:
        return Reply(key, ip.src, ReplyKind.PORT_UNREACHABLE)
    return Reply(key, ip.src, ReplyKind.UNREACHABLE)


def _quoted_key(pkt: Packet, quoted: Packet, flow: Flow) -> int | None:
    """Read the probe key out of the original header quoted inside an ICMP error."""
    if flow.mode is Mode.ICMP:
        inner = pkt.getlayer(ICMPerror)
        if (quoted.proto != 1 or inner is None or inner.type != _ICMP_ECHO_REQUEST
                or inner.id != flow.ident):
            return None
        return int(inner.seq)
    if flow.mode is Mode.UDP:
        udp = pkt.getlayer(UDPerror)
        if (quoted.proto != 17 or udp is None
                or udp.sport != flow.sport or udp.dport != flow.dport):
            return None
        return int(quoted.id)
    tcp = pkt.getlayer(TCPerror)
    if quoted.proto != 6 or tcp is None or tcp.sport != flow.sport or tcp.dport != flow.dport:
        return None
    return int(tcp.seq)


def _match_tcp_direct(pkt: Packet, ip: Packet, flow: Flow) -> Reply | None:
    """SYN-ACK / RST from the target: the ports are mirrored and ``ack == seq + 1``."""
    tcp = pkt.getlayer(TCP)
    if (tcp is None or ip.src != flow.target_ip
            or tcp.sport != flow.dport or tcp.dport != flow.sport):
        return None
    flags = int(tcp.flags)
    if not flags & _TCP_ACK:
        return None
    if flags & _TCP_RST:
        kind = ReplyKind.RST
    elif flags & _TCP_SYN:
        kind = ReplyKind.SYN_ACK
    else:
        return None
    return Reply((int(tcp.ack) - 1) & 0xFFFFFFFF, ip.src, kind)


# --------------------------------------------------------------------------- privileges
def _npcap_available() -> bool:
    """Windows: did Scapy find Npcap? (Wrapped so tests can fake it.)"""
    return bool(getattr(conf, "use_npcap", False))


def _is_windows_admin() -> bool:
    """Windows: is the process elevated? (Wrapped so tests can fake it.)"""
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())   # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False


_POSIX_HINT = ("Run with sudo/root, or grant the capability once: "
               "sudo setcap cap_net_raw+ep $(readlink -f $(which python3))")
_WINDOWS_ADMIN_HINT = "Run the terminal / PathViz as Administrator."
_WINDOWS_NPCAP_HINT = "Install Npcap from https://npcap.com (default options are fine) and restart."


def check_privileges() -> None:
    """Raise :class:`PrivilegeError` unless this process can use raw packets.

    * POSIX: tries to open a raw ICMP socket, which is exactly the operation that needs
      root or ``CAP_NET_RAW``. Asking the OS is more accurate than testing ``euid == 0``.
    * Windows: needs Npcap (Scapy's packet driver) and an elevated process.
    """
    if sys.platform == "win32":
        if not _npcap_available():
            raise PrivilegeError(f"Npcap was not found, so raw packets are unavailable. {_WINDOWS_NPCAP_HINT}")
        if not _is_windows_admin():
            raise PrivilegeError(f"Raw packets need administrator rights. {_WINDOWS_ADMIN_HINT}")
        return
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError as e:
        if e.errno in (errno.EPERM, errno.EACCES) or isinstance(e, PermissionError):
            raise PrivilegeError(f"Raw sockets need elevated rights ({e.strerror or e}). {_POSIX_HINT}") from e
        raise PrivilegeError(f"Raw sockets are unavailable on this system: {e}") from e
    s.close()


def _as_privilege_error(exc: BaseException) -> PrivilegeError | None:
    """Map the assorted errors Scapy/the OS raise for "not allowed" onto PrivilegeError."""
    text = str(exc).lower()
    if isinstance(exc, PermissionError) or (isinstance(exc, OSError) and exc.errno in (errno.EPERM, errno.EACCES)):
        return PrivilegeError(f"Permission denied opening a raw socket. "
                              f"{_WINDOWS_ADMIN_HINT if sys.platform == 'win32' else _POSIX_HINT}")
    if "winpcap" in text or "npcap" in text or "pcap is not installed" in text:
        return PrivilegeError(f"Npcap is required for raw packets on Windows. {_WINDOWS_NPCAP_HINT}")
    if "permission denied" in text or "operation not permitted" in text:
        return PrivilegeError(f"Permission denied: {exc}. "
                              f"{_WINDOWS_ADMIN_HINT if sys.platform == 'win32' else _POSIX_HINT}")
    return None


# --------------------------------------------------------------------------- transport
def _egress_iface(target_ip: str) -> str:
    """Name of the interface the OS routes ``target_ip`` through (where replies come back)."""
    return str(conf.route.route(target_ip)[0])


class Transport(Protocol):
    """What the tracer needs from the network: send one probe, wait for its reply."""

    def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
        """Send the probe and block up to ``timeout`` s; ``None`` if nothing came back."""
        ...


class _Pending:
    """One outstanding probe: the send time and a flag the sniffer thread sets."""

    __slots__ = ("sent_at", "recv_at", "reply", "event")

    def __init__(self) -> None:
        self.sent_at = 0.0
        self.recv_at = 0.0
        self.reply: Reply | None = None
        self.event = threading.Event()


class RawTransport:
    """Scapy-backed :class:`Transport`: one raw send socket plus one background sniffer.

    One sniffer serves every probe of the trace; replies are matched to outstanding
    probes by key (see :func:`match_reply`), so many threads may call :meth:`probe` at
    once. Use as a context manager. All collaborators are injectable so tests can run
    the whole class with no sockets: ``socket_factory()`` returns an object with
    ``send(pkt)`` / ``close()``; ``sniffer_factory(callback, started)`` returns an
    object with ``start()`` / ``stop()`` that calls ``started()`` once it is really
    capturing (Scapy's own ``running`` flag is set *before* the capture socket is open,
    so waiting on it could lose the very first reply).
    """

    def __init__(self, flow: Flow, *, iface: str | None = None,
                 clock: Callable[[], float] = time.perf_counter,
                 socket_factory: Callable[[], Any] | None = None,
                 sniffer_factory: Callable[[Callable[[Packet], None], Callable[[], None]], Any] | None = None,
                 start_timeout: float = 3.0) -> None:
        self.flow = flow
        self._iface = iface or _egress_iface(flow.target_ip)
        self._clock = clock
        self._socket_factory = socket_factory or self._default_socket
        self._sniffer_factory = sniffer_factory or self._default_sniffer
        self._start_timeout = start_timeout
        self._ready = threading.Event()
        self._sock: Any = None
        self._sniffer: Any = None
        self._pending: dict[int, _Pending] = {}
        self._lock = threading.Lock()         # guards _pending
        self._send_lock = threading.Lock()    # serialises sends on the shared socket

    # -- lifecycle
    def __enter__(self) -> "RawTransport":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def start(self) -> None:
        """Open the send socket and start sniffing; raises PrivilegeError if not allowed."""
        try:
            self._sock = self._socket_factory()
            self._ready.clear()
            self._sniffer = self._sniffer_factory(self._on_packet, self._ready.set)
            self._sniffer.start()
            self._wait_until_sniffing()
        except PrivilegeError:
            self.stop()
            raise
        except Exception as e:
            self.stop()
            raise (_as_privilege_error(e) or e) from e

    def stop(self) -> None:
        """Stop the sniffer and close the socket; safe to call twice or after a failed start."""
        sniffer, sock, self._sniffer, self._sock = self._sniffer, self._sock, None, None
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception as e:                       # Scapy raises if it never started
                log.debug("sniffer stop: %s", e)
        if sock is not None:
            try:
                sock.close()
            except Exception as e:
                log.debug("socket close: %s", e)

    def _wait_until_sniffing(self) -> None:
        """Block until the sniffer reports it is capturing, or fail with its real error."""
        deadline = time.monotonic() + self._start_timeout
        while not self._ready.wait(0.01):
            thread = getattr(self._sniffer, "thread", None)
            if thread is not None and not thread.is_alive():
                raise (getattr(self._sniffer, "exception", None)
                       or RuntimeError("sniffer thread exited before capturing"))
            if time.monotonic() > deadline:
                raise RuntimeError("sniffer did not start capturing in time")

    def _default_socket(self) -> Any:
        """Scapy's layer-3 send socket; on loopback a plain raw socket.

        Frames injected with AF_PACKET on ``lo`` never reach the kernel's receive path,
        so nothing would answer. Scapy's own ``sr()`` makes the same switch.
        """
        if sys.platform.startswith("linux"):
            from scapy.supersocket import L3RawSocket
            return L3RawSocket()
        return conf.L3socket()

    def _default_sniffer(self, callback: Callable[[Packet], None],
                         started: Callable[[], None]) -> AsyncSniffer:
        """Real sniffer on the interface that routes to the target.

        A BPF filter would cut CPU on a busy link, but compiling one needs libpcap or
        tcpdump, which may be absent; so use it only if it compiles, and otherwise
        rely on :func:`match_reply` to discard everything irrelevant.
        """
        kwargs: dict[str, Any] = {"iface": self._iface, "prn": callback, "store": False,
                                  "started_callback": started}
        bpf = "icmp" if self.flow.mode is not Mode.TCP else f"icmp or (tcp and src host {self.flow.target_ip})"
        try:
            from scapy.arch.common import compile_filter
            compile_filter(bpf, self._iface)
            kwargs["filter"] = bpf
        except Exception as e:
            log.debug("no BPF filter (%s); matching in Python only", e)
        return AsyncSniffer(**kwargs)

    # -- sniffer side
    def _on_packet(self, pkt: Packet) -> None:
        """Sniffer callback: timestamp first, then match against outstanding probes."""
        now = self._clock()
        try:
            reply = match_reply(pkt, self.flow)
        except Exception:                                # a weird packet must not kill the sniffer
            log.exception("could not match packet")
            return
        if reply is None:
            return
        with self._lock:
            pending = self._pending.get(reply.key)
            if pending is None or pending.reply is not None:
                return                                   # unknown key, or a duplicate reply
            pending.reply, pending.recv_at = reply, now
        pending.event.set()

    # -- sender side
    def probe(self, ttl: int, key: int, timeout: float) -> ProbeReply | None:
        """Send one probe with TTL ``ttl`` and key ``key``; wait for its reply or ``timeout``."""
        if self._sock is None:
            raise RuntimeError("transport is not started")
        packet = build_probe(self.flow, ttl, key)
        pending = _Pending()
        with self._lock:
            if key in self._pending:
                raise ValueError(f"probe key {key} is already in flight")
            self._pending[key] = pending                 # register BEFORE sending: the reply may be instant
        try:
            with self._send_lock:
                pending.sent_at = self._clock()
                try:
                    self._sock.send(packet)
                except OSError as e:
                    raise (_as_privilege_error(e) or e) from e
            if not pending.event.wait(timeout):
                return None
            reply = pending.reply
            assert reply is not None
            return ProbeReply(reply.ip, reply.kind, round((pending.recv_at - pending.sent_at) * 1000.0, 3))
        finally:
            with self._lock:
                self._pending.pop(key, None)
