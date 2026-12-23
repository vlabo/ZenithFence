"""A reference model of the driver, and a seeded long-run driver for the sim checked against it.

`test_soak.py` runs it; this module holds the parts:

- `Model`: what the driver *should* do, in plain Python. It tracks the connection cache, the
  packet cache (pended packets and their ids), the clock, the log lines the driver owes, and turns
  each operation into the outcome, events, injects and log lines the driver must produce. Every
  rule names the driver code it encodes (file:line, driver/src unless said otherwise).
- `Generator`: a reproducible stream of operations from a seed. It reads only the model and its
  own `random.Random`, never the driver, so a seed always produces the same operations.
- `Runner`: plays the operations against a `Sim` with a `PipeAgent` attached over the real pipe,
  and after every step checks the driver against the model.

Time. The driver's clock (mock/wdk `get_monotonic_ms`) is real time plus whatever
`Sim.advance_clock` added. Real time is not reproducible, so the model counts only *virtual* time
(the sum of the advances) and keeps real time negligible next to every threshold: the clock only
ever jumps in multiples of `JUMP_QUANTUM_MS` (45 s), every age the model compares is a multiple of
it, and the runner forces a jump at least every `FORCE_JUMP_STEPS` steps and refuses to go on
(`TimingAssumptionError`) if more than `MAX_REAL_SECONDS_BETWEEN_JUMPS` of real time passed between
two jumps. An age of k quanta spans at most k + 1 of those intervals, so with 45 s quanta and that
bound no age can be on the wrong side of 30 s (verdict timeout) or 60 s (ended window): 0 + 6 < 30,
45 + 2 * 6 < 60, and 45, 90 lie past them. The stale windows are too far off for the bound (270 s
spans up to 7 intervals: 270 + 7 * 6 > 300), so the generator never leaves a connection at an age
just short of its window, in `STALE_UNSURE_MS`: `Generator._jump` lengthens the jump past the
window instead. UDP (300 s) ages short of it are then at most 225 s: 225 + 6 * 6 < 300, and 315
lies past it. TCP (2 h 4 min) ages short of it are short by over `MAX_RUN_REAL_SECONDS`, and the
runner refuses to run longer than that. Random runs get past the TCP window with a rare long jump
(`LONG_JUMP_QUANTA`).

The GetConnectionsUpdate cursor is the one other place real time shows: a connection is reported
if it was accessed at or after the cursor's millisecond. The runner sleeps a few milliseconds before
each GetConnectionsUpdate, so an access before it is strictly earlier, and the model orders accesses
with a sequence number instead of a time.

The agent. A `PipeAgent` answers each pended packet by its id. The model predicts ids (the packet
cache hands them out 1, 2, 3, ... per process, id_cache.rs:45,70) and the generator decides each
packet's fate before the callout runs: a verdict sent at once by the agent, or held (answered later
with `Sim.send`, or never: a pended ALE operation then expires at the next clock jump, a
packet-layer copy waits, and Shutdown resolves whatever is left).

The barrier. Every step ends with a barrier that makes the driver quiescent before the checks: the
runner sends `GetConnectionsUpdate(since=2**63)` (reports nothing, ends with an `update_end`) and
the agent, on the first `update_end` it sees after the runner asked, writes the same command back.
The command pump applies the agent's commands in order, so once the agent's own `update_end` is in
the tee, every verdict it wrote for this step's events has been applied (injects included). Both
barrier events are the last two of the step and are stripped before comparing.
"""
from __future__ import annotations

import ipaddress
import random
import re
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, NamedTuple

# ---- Driver constants the model encodes ---------------------------------------------------------

PACKET_MISSING_ID = 2**64 - 1  # id_cache.rs:15, the id of an info-only event
# device.rs:47. Only pended ALE-layer packets expire; a packet-layer copy waits for its verdict
# however long that takes (id_cache.rs:135 pop_expired).
PACKET_VERDICT_TIMEOUT_MS = 30_000
ENDED_RETENTION_MS = 60_000  # connection_cache.rs:21
# connection_cache.rs:29 TCP_STALE_MS (2 h 4 min) and :36 UDP_STALE_MS (5 min): a stale window per
# protocol.
STALE_MS = {6: 7_440_000, 17: 300_000}
MAX_STALE_EVICTIONS = 100  # connection_cache.rs:18, per IP version per CleanEndedConnections
PM_DNS_PORT, PM_SPN_PORT = 53, 717  # connection.rs:12-13
TCP, UDP, ICMP, IGMP, ICMPV6 = 6, 17, 1, 2, 58

VERDICT_NAMES = {
    0: "Undecided",
    1: "Undeterminable",
    2: "Accept",
    3: "PermanentAccept",
    4: "Block",
    5: "PermanentBlock",
    6: "Drop",
    7: "PermanentDrop",
    8: "RedirectNameServer",
    9: "RedirectTunnel",
    10: "Failed",
}
NAME_TO_VERDICT = {name: value for value, name in VERDICT_NAMES.items()}

# ---- Known driver issues --------------------------------------------------------------------------
#
# Behaviour of this driver that the model considers wrong. With a flag True the model predicts what
# the driver does today, so long runs keep finding *other* problems; a named regression test in
# test_soak.py asserts the intended behaviour (marked expectedFailure). `ZF_SOAK_STRICT=1` sets them
# all False: every seed that runs into one then fails at it.
KNOWN_ISSUES: dict[str, bool] = {}

# ---- Time --------------------------------------------------------------------------------------

JUMP_QUANTUM_MS = 45_000
BASE_CLOCK_MS = 1_000_000  # advanced once at the start, so no timestamp is ever 0 (has_ended)
FORCE_JUMP_STEPS = 200
MAX_REAL_SECONDS_BETWEEN_JUMPS = 6.0
MAX_RUN_REAL_SECONDS = 600.0  # test_soak.SEED_TIMEOUT
# Per protocol: no connection is left at an age over this and up to its stale window, where real
# time could put the driver on the other side of the window (see the module docstring).
STALE_UNSURE_MS = {
    6: STALE_MS[6] - int(MAX_RUN_REAL_SECONDS * 1000),
    17: STALE_MS[17] - JUMP_QUANTUM_MS,
}
# A long jump, past the TCP stale window (166 quanta = 7470 s), like a machine that slept: random
# runs see idle TCP connections evicted and their flows decided anew.
LONG_JUMP_QUANTA = -(-STALE_MS[6] // JUMP_QUANTUM_MS)
LONG_JUMP_CHANCE = 0.08

# ---- Commands (protocol/src/command.rs) ---------------------------------------------------------

SHUTDOWN = bytes([0])
CLEAR_CACHE = bytes([4])
GET_LOGS = bytes([6])
PRINT_MEMORY_STATS = bytes([7])
CLEAN_ENDED_CONNECTIONS = bytes([8])
HUGE_CURSOR = 2**63


def get_connections_update(since: int) -> bytes:
    return bytes([5]) + struct.pack("<Q", since)


BARRIER = get_connections_update(HUGE_CURSOR)


def verdict_cmd(packet_id: int, verdict: int) -> bytes:
    return bytes([1]) + struct.pack("<QB", packet_id, verdict)


def update_cmd(key: "Key", verdict: int) -> bytes:
    local = ipaddress.ip_address(key.local).packed
    remote = ipaddress.ip_address(key.remote).packed
    command = 3 if len(local) == 16 else 2
    return struct.pack(
        f"<BB{len(local)}sH{len(remote)}sHB", command, key.proto, local, key.lport, remote, key.rport, verdict
    )


# ---- Packets, byte for byte as mock/harness/src/api.rs builds them ------------------------------


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def transport_segment(proto: int, sport: int, dport: int, payload: bytes, src: str, dst: str) -> bytes:
    """api.rs `transport_segment`: a TCP (20 bytes, seq 1 ack 1 PSH|ACK) or UDP header with its
    checksum, then `payload`; any other protocol is just `payload`."""
    if proto == TCP:
        header = bytearray(20)
        header[4:8] = (1).to_bytes(4, "big")
        header[8:12] = (1).to_bytes(4, "big")
        header[12] = 5 << 4
        header[13] = 0x18
        header[14:16] = b"\xff\xff"
        at = 16
    elif proto == UDP:
        header = bytearray(8)
        header[4:6] = (8 + len(payload)).to_bytes(2, "big")
        at = 6
    else:
        return bytes(payload)
    header[0:2] = sport.to_bytes(2, "big")
    header[2:4] = dport.to_bytes(2, "big")
    segment = bytearray(header + payload)
    addresses = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
    tail = struct.pack("!IxxxB", len(segment), proto)
    checksum = _checksum(addresses + tail + bytes(segment))
    if checksum == 0 and proto == UDP:
        checksum = 0xFFFF
    segment[at : at + 2] = checksum.to_bytes(2, "big")
    return bytes(segment)


def ip_packet(proto: int, src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    """api.rs `build_packet_v4` / `build_packet_v6`: the IP packet from `src`:`sport` to
    `dst`:`dport` around `payload`."""
    segment = transport_segment(proto, sport, dport, payload, src, dst)
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s.version == 4:
        header = bytearray(20)
        header[0] = 0x45
        header[2:4] = (20 + len(segment)).to_bytes(2, "big")
        header[8] = 64
        header[9] = proto
        header[12:16] = s.packed
        header[16:20] = d.packed
        header[10:12] = _checksum(bytes(header)).to_bytes(2, "big")
        return bytes(header) + segment
    header = bytearray(40)
    header[0] = 0x60
    header[4:6] = len(segment).to_bytes(2, "big")
    header[6] = proto
    header[7] = 64
    header[8:24] = s.packed
    header[24:40] = d.packed
    return bytes(header) + segment


# ---- Model state --------------------------------------------------------------------------------


class Key(NamedTuple):
    """A connection key (connection.rs:691): protocol, local address and port, remote address and
    port, with the addresses normalized. ICMP/IGMP keys carry ports 0 (packet_util.rs:355-363)."""

    proto: int
    local: str
    lport: int
    remote: str
    rport: int

    @property
    def v6(self) -> bool:
        return ":" in self.local

    @property
    def local_is_loopback(self) -> bool:
        """`Key::is_loopback` (connection.rs:721): the LOCAL address only."""
        return ipaddress.ip_address(self.local).is_loopback

    @property
    def any_loopback(self) -> bool:
        """`AleLayerData::is_loopback` (ale_callouts.rs:57): local OR remote."""
        return self.local_is_loopback or ipaddress.ip_address(self.remote).is_loopback

    def __str__(self) -> str:
        names = {TCP: "tcp", UDP: "udp", ICMP: "icmp", IGMP: "igmp", ICMPV6: "icmpv6"}
        name = names.get(self.proto, self.proto)
        if self.v6:
            return f"{name} [{self.local}]:{self.lport}->[{self.remote}]:{self.rport}"
        return f"{name} {self.local}:{self.lport}->{self.remote}:{self.rport}"


def make_key(proto: int, local: str, lport: int, remote: str, rport: int) -> Key:
    if proto not in (TCP, UDP):
        lport = rport = 0
    return Key(proto, str(ipaddress.ip_address(local)), lport, str(ipaddress.ip_address(remote)), rport)


def loopback_of(key: Key) -> str:
    return "::1" if key.v6 else "127.0.0.1"


@dataclass
class Conn:
    """One cached connection (connection.rs:235 ConnectionV4/V6)."""

    key: Key
    direction: str  # "outbound" / "inbound": the ALE layer that created it
    pid: int
    verdict: int = 0
    ended: bool = False
    end_v: int = 0  # virtual ms of the last `end` (connection.rs:406)
    access_v: int = 0  # virtual ms of the last access (last_accessed_timestamp)
    access_seq: int = 0  # global order of the last access (GetConnectionsUpdate cursor)
    rx_bytes: int = 0
    rx_packets: int = 0
    tx_bytes: int = 0
    tx_packets: int = 0

    def counters(self) -> tuple[int, int, int, int]:
        return (self.rx_bytes, self.rx_packets, self.tx_bytes, self.tx_packets)


@dataclass
class Pend:
    """One packet in the packet cache (id_cache.rs:23), waiting for a verdict."""

    id: int
    key: Key  # the key it was queued under: the verdict updates *this* connection (device.rs:343)
    layer: str  # "ale": a pended ALE operation (Packet::AleLayer); "packet": a packet-layer copy
    direction: str
    plan: int | None  # the verdict the agent sends at once, or None: held
    release: "Inject | None" = None  # ALE: what reinjecting it records (None: nothing, a TCP connect)
    packet: bytes = b""  # packet layer: the IP packet, as a permitted inject carries it
    loopback: bool = False  # packet layer: InjectInfo.loopback (Key::is_loopback)


class Inject(NamedTuple):
    """What the mock injector records (`Sim.drain_injected`)."""

    inbound: bool
    ipv6: bool
    transport: bool
    data: bytes
    loopback: bool | None = None  # None: not checked (ALE releases)

    def describe(self) -> str:
        kind = "transport" if self.transport else "network"
        way = "in" if self.inbound else "out"
        return f"{kind}/{way}/{'v6' if self.ipv6 else 'v4'} {len(self.data)}B {self.data[:8].hex()}..."


class Ev(NamedTuple):
    """An event the driver owes the agent, in the fields the tee decodes."""

    kind: str
    id: int | None = None
    pid: int | None = None
    direction: str | None = None
    key: Key | None = None
    payload_layer: int | None = None
    payload: bytes | None = None
    counters: tuple[int, int, int, int] | None = None  # rx_bytes, rx_packets, tx_bytes, tx_packets

    def describe(self) -> str:
        parts = [self.kind]
        if self.id is not None:
            parts.append("id=MISSING" if self.id == PACKET_MISSING_ID else f"id={self.id}")
        if self.pid is not None:
            parts.append(f"pid={self.pid}")
        if self.direction is not None:
            parts.append(self.direction)
        if self.key is not None:
            parts.append(str(self.key))
        if self.payload_layer is not None:
            parts.append(f"layer={self.payload_layer}")
        if self.payload is not None:
            parts.append(f"payload={len(self.payload)}B")
        if self.counters is not None:
            parts.append("rx=%d/%d tx=%d/%d" % self.counters)
        return " ".join(parts)


@dataclass
class StepExpect:
    """What one step owes: filled by the model while it applies the step."""

    outcome: str | None = None  # "permit" / "block" / "absorb" for a callout, None otherwise
    events: list[Ev] = field(default_factory=list)
    injects: list[Inject] = field(default_factory=list)
    new_pends: list[int] = field(default_factory=list)


class Model:
    """What the driver should do. Pure Python, no sim: `Runner` feeds it the same operations.

    State, and the driver structure each part mirrors:

    - `slots`: the connection cache (connection_cache.rs:260), one list per (IP version,
      protocol, local port) in insertion order, like the per-port `Vec<Entry>`
      (port_connections.rs:31). Ended connections stay until CleanEndedConnections removes them.
    - `pending`: the packet cache (id_cache.rs:30), id -> `Pend`, in id order; `next_id` the next
      id it hands out (starts at 1, id_cache.rs:45).
    - `now`: virtual time in ms (the sum of clock advances); `seq`: the access counter.
    - `logs`: substrings of the error lines the driver owes since the last GetLogs (logger.rs; the
      level is Error, logger.rs:6, so only err!/crit! lines and PrintMemoryStats lines land).
    - `expired`: pended ALE packets taken out by the verdict timeout (id_cache.rs:38).
    - `shut`: the Shutdown command was processed (device.rs:556).
    """

    def __init__(self, answer_info_only: int | None = None, strict: bool = False) -> None:
        self.slots: dict[tuple[bool, int, int], list[Conn]] = {}
        self.pending: dict[int, Pend] = {}
        self.next_id = 1
        self.now = 0
        self.seq = 0
        self.logs: list[str] = []
        self.expired = 0
        self.shut = False
        self.cursors: list[tuple[int, int]] = []  # (seq at the update, update_end timestamp)
        self.resolved_ids: list[int] = []
        self.answer_info_only = answer_info_only
        self.issues = {name: (on and not strict) for name, on in KNOWN_ISSUES.items()}
        self.x = StepExpect()

    # ---- bookkeeping ----------------------------------------------------------------------------

    def begin_step(self) -> StepExpect:
        self.x = StepExpect()
        return self.x

    def conns(self) -> list[Conn]:
        """Every cached connection in the driver's walk order (connection_cache.rs:205 ports_walk):
        IPv4 then IPv6, TCP ports ascending then UDP ports ascending, insertion order per port."""
        out = []
        for v6 in (False, True):
            for proto in (TCP, UDP):
                for port in sorted(p for (s6, sp, p) in self.slots if s6 == v6 and sp == proto):
                    out.extend(self.slots[(v6, proto, port)])
        return out

    def active_count(self) -> int:
        return sum(1 for c in self.conns() if not c.ended)

    def _slot(self, key: Key) -> list[Conn] | None:
        """`get_port` (connection_cache.rs:39): only TCP and UDP have a slot."""
        if key.proto not in (TCP, UDP):
            return None
        return self.slots.get((key.v6, key.proto, key.lport))

    def find_exact(self, key: Key) -> Conn | None:
        """`with_exact` (connection_cache.rs:97): the connection with exactly `key`, ended or not.
        Does NOT refresh the last-accessed time (end, update, fail_if_undecided use it)."""
        for conn in self._slot(key) or ():
            if conn.key == key:
                return conn
        return None

    @staticmethod
    def _redirect_equals(conn: Conn, key: Key) -> bool:
        """connection.rs:347 / :547: a packet of a redirected connection carries the address it
        was redirected to. NameServer: remote port 53 from a loopback remote; Tunnel: remote port
        717 with local == remote."""
        if conn.verdict == 8:
            return key.rport == PM_DNS_PORT and ipaddress.ip_address(key.remote).is_loopback
        if conn.verdict == 9:
            return key.rport == PM_SPN_PORT and key.local == key.remote
        return False

    def lookup(self, key: Key, ended_absent: bool = False) -> Conn | None:
        """`with_exact_or_redirect` (connection_cache.rs:109): the exact connection, else (only
        for remote port 53 / 717, :87) the first redirected one on the port the key belongs to.
        Refreshes the last-accessed time (:118). Used by get_verdict (ALE), `Sim.verdict_for`
        (with_connection) and the packet layer. `ended_absent` is get_verdict: an ended connection
        has no verdict there, so it counts as absent."""
        conn = self.find_exact(key)
        if conn is None and key.rport in (PM_DNS_PORT, PM_SPN_PORT):
            conn = next((c for c in self._slot(key) or () if self._redirect_equals(c, key)), None)
        if conn is not None and ended_absent and conn.ended:
            self._access(conn)  # get_verdict refreshes it before looking at it
            return None
        if conn is not None:
            self._access(conn)
        return conn

    def _access(self, conn: Conn) -> None:
        self.seq += 1
        conn.access_v = self.now
        conn.access_seq = self.seq

    def _add(self, key: Key, direction: str, pid: int, verdict: int = 0) -> Conn:
        """`add_connection` (connection_cache.rs:139): a new entry, last-accessed = now; an exact
        duplicate that has not ended only gets its time refreshed (the existing one stays
        authoritative); an ended one is replaced in place (a new socket reused the tuple)."""
        existing = self.find_exact(key)
        if existing is not None and not existing.ended:
            self._access(existing)
            return existing
        conn = Conn(key, direction, pid, verdict)
        self._access(conn)
        slot = self.slots.setdefault((key.v6, key.proto, key.lport), [])
        if existing is not None:
            slot[next(i for i, c in enumerate(slot) if c is existing)] = conn
        else:
            slot.append(conn)
        return conn

    def _info_only(self, key: Key, pid: int, direction: str) -> None:
        """`build_info_only` (id_cache.rs:199): an event with PACKET_MISSING_ID, transport layer,
        no payload. A run's agent may (wrongly) answer it: the driver only logs the bad id."""
        self.x.events.append(Ev("connection", PACKET_MISSING_ID, pid, direction, key, 4, b""))
        if self.answer_info_only is not None:
            self.logs.append(f"Verdict invalid id: {PACKET_MISSING_ID}")

    def _queue(self, pend: Pend, pid: int, payload_layer: int, payload: bytes) -> None:
        """`Device::queue_packet` (device.rs:156) -> `IdCache::push` (id_cache.rs:57): the next id,
        the packet cached, its event queued (payload copied from the cache when it is read)."""
        self.pending[pend.id] = pend
        self.next_id += 1
        self.x.new_pends.append(pend.id)
        self.x.events.append(Ev("connection", pend.id, pid, pend.direction, pend.key, payload_layer, payload))

    def _inject_permitted(self, pend: Pend) -> None:
        """device.rs:617: a packet-layer copy goes out as is; an ALE operation is reinjected."""
        if pend.layer == "ale":
            self._release(pend)
        else:
            inbound = pend.direction == "inbound"
            self.x.injects.append(Inject(inbound, pend.key.v6, False, pend.packet, pend.loopback))

    def _inject_blocked(self, pend: Pend) -> None:
        """device.rs:629: a blocked packet-layer copy is just dropped; an ALE operation is still
        reinjected (a pended packet is never left without a verdict) and the cache blocks it."""
        if pend.layer == "ale":
            self._release(pend)

    def _release(self, pend: Pend) -> None:
        """device.rs:640 reinject_ale: what it records. An outbound TCP connect carries no data,
        so nothing (ale_callouts.rs:459); a UDP connect its datagram from the UDP header; an inbound
        accept the whole packet (retreated, ale_callouts.rs:507-538)."""
        if pend.release is not None:
            self.x.injects.append(pend.release)

    # ---- callouts -------------------------------------------------------------------------------

    def ale_connect(self, key: Key, pid: int, reauth: bool, payload: bytes, plan: int | None) -> None:
        """ale_callouts.rs:165 `ale_layer_auth_outbound`."""
        x = self.x
        if self.shut:  # :174 never pend once the teardown started
            x.outcome = "permit"
            return
        conn = self.lookup(key, ended_absent=True)  # :191 get_verdict, ended connections absent
        if conn is not None:
            v = conn.verdict
            if v == 0:  # :203 undecided: info-only event, permit; the packet layer holds packets
                self._info_only(key, pid, "outbound")
                x.outcome = "permit"
            elif v in (2, 8, 9, 4, 6, 3):  # :213-223 temporary/redirect: packet layer; perm accept
                x.outcome = "permit"
            elif v in (5, 1, 10):  # :224
                x.outcome = "block"
            else:  # 7, :229 block + absorb
                x.outcome = "absorb"
            return
        if reauth:  # :237 cannot pend: cache it undecided, info-only event, permit
            self._add(key, "outbound", pid)
            self._info_only(key, pid, "outbound")
            x.outcome = "permit"
            return
        self._add(key, "outbound", pid)  # :269
        release = None
        event_payload = b""
        if key.proto == UDP:  # :459 only UDP captures the datagram
            segment = transport_segment(UDP, key.lport, key.rport, payload, key.local, key.remote)
            release = Inject(False, key.v6, True, segment)
            event_payload = segment
        pend = Pend(self.next_id, key, "ale", "outbound", plan, release)
        self._queue(pend, pid, 4, event_payload)  # id_cache.rs:224 outbound ALE: transport layer
        x.outcome = "absorb"  # :280

    def ale_accept(self, key: Key, pid: int, reauth: bool, payload: bytes, plan: int | None) -> None:
        """ale_callouts.rs:291 `ale_layer_auth_inbound`."""
        x = self.x
        if self.shut:  # :300
            x.outcome = "permit"
            return
        conn = self.lookup(key, ended_absent=True)  # :317
        packet = ip_packet(key.proto, key.remote, key.local, key.rport, key.lport, payload)
        if conn is not None:
            v = conn.verdict
            if v == 0:  # :325 undecided: hold this packet too (pend_filter_rest, :488)
                self._queue(self._accept_pend(key, plan, packet), pid, 3, packet)
                x.outcome = "absorb"
            elif v in (3, 2, 8, 9):  # :348
                x.outcome = "permit"
            elif v in (5, 1, 10, 4):  # :354, :366 (temporary Block is enforced here inbound)
                x.outcome = "block"
            else:  # 7 PermanentDrop :359, 6 Drop :369
                x.outcome = "absorb"
            return
        if key.any_loopback:  # :375 loopback cannot pend: Accept, info-only, permit
            self._count_first_rx(self._add(key, "inbound", pid, verdict=2), packet)
            self._info_only(key, pid, "inbound")
            x.outcome = "permit"
            return
        self._count_first_rx(self._add(key, "inbound", pid), packet)  # :411
        self._queue(self._accept_pend(key, plan, packet), pid, 3, packet)  # :414-421
        x.outcome = "absorb"

    @staticmethod
    def _count_first_rx(conn: Conn, packet: bytes) -> None:
        """The packet layer passed the connection's first packet uncounted (no entry yet), so ALE
        counts it on the new connection (`add_connection` first_rx). An existing duplicate folds it
        in (connection_cache.rs add_connection)."""
        conn.rx_bytes += len(packet)
        conn.rx_packets += 1

    def _accept_pend(self, key: Key, plan: int | None, packet: bytes) -> Pend:
        return Pend(self.next_id, key, "ale", "inbound", plan, Inject(True, key.v6, True, packet))

    def packet(self, key: Key, direction: str, payload: bytes, plan: int | None) -> None:
        """packet_callouts.rs:137 `ip_packet_layer`, for one well-formed packet."""
        x = self.x
        if self.shut:  # :153
            x.outcome = "permit"
            return
        inbound = direction == "inbound"
        if inbound:
            src, dst, sport, dport = key.remote, key.local, key.rport, key.lport
        else:
            src, dst, sport, dport = key.local, key.remote, key.lport, key.rport
        raw = ip_packet(key.proto, src, dst, sport, dport, payload)
        pid = 0
        if key.proto in (TCP, UDP):
            conn = self.lookup(key)  # :233 with_connection (exact or redirect), refreshes access
            if conn is None:
                if inbound:  # :279 no entry inbound: on to ALE, nothing cached
                    x.outcome = "permit"
                    return
                # :290 no entry outbound (evicted, cleared, a closed connection's leftover): cached
                # undecided with pid 0 (:303) and sent to the agent like a temporary verdict's
                # packet. Not counted: the bandwidth goes only to a connection the lookup found.
                self._add(key, "outbound", 0)
            else:
                # :234 every packet that finds its connection is counted: the whole IP packet.
                if inbound:
                    conn.rx_bytes += len(raw)
                    conn.rx_packets += 1
                else:
                    conn.tx_bytes += len(raw)
                    conn.tx_packets += 1
                pid = conn.pid
                v = conn.verdict
                if v == 3:  # :247
                    x.outcome = "permit"
                    return
                if v == 5:  # :248
                    x.outcome = "block"
                    return
                if v in (1, 7, 10):  # :249
                    x.outcome = "absorb"
                    return
                if v in (8, 9):  # :252 a redirected copy goes out, the original is absorbed
                    data = self._redirected(conn, inbound, raw, payload)
                    x.injects.append(Inject(inbound, key.v6, False, data, key.local_is_loopback))
                    x.outcome = "absorb"
                    return
                # 0, 2, 4, 6: temporary, :243 -> sent to the agent below
        # :316 temporary verdict (or not TCP/UDP, :312): absorbed, a copy goes to the agent
        pend = Pend(self.next_id, key, "packet", direction, plan, packet=raw, loopback=key.local_is_loopback)
        self._queue(pend, pid, 3, raw)
        x.outcome = "absorb"

    def _redirected(self, conn: Conn, inbound: bool, raw: bytes, payload: bytes) -> bytes:
        """packet_util.rs:32 `Redirect for Packet` with the connection's RedirectInfo
        (connection.rs:106). Outbound: NameServer to loopback:53, source loopback too (:74-108);
        Tunnel (unify) to the source address itself, port 717. Inbound (:156): destination the
        connection's local address, source its remote address and port."""
        key = conn.key
        if inbound:
            # Destination port stays the packet's.
            dport = struct.unpack_from("!H", raw, (40 if key.v6 else 20) + 2)[0]
            return ip_packet(key.proto, key.remote, key.local, key.rport, dport, payload)
        src = self._packet_src(raw, key.v6)
        sport = struct.unpack_from("!H", raw, 40 if key.v6 else 20)[0]
        if conn.verdict == 8:
            loop = loopback_of(key)
            return ip_packet(key.proto, loop, loop, sport, PM_DNS_PORT, payload)
        return ip_packet(key.proto, src, src, sport, PM_SPN_PORT, payload)

    @staticmethod
    def _packet_src(raw: bytes, v6: bool) -> str:
        return str(ipaddress.ip_address(raw[8:24] if v6 else raw[12:16]))

    def endpoint_close(self, key: Key, pid: int) -> None:
        """ale_callouts.rs:558 / :589 -> connection_cache.rs:169 end_connection: the exact
        connection (no access refresh) is ended and reported with the closing process's pid. One
        that already ended is left as it is (its end was reported then)."""
        conn = self.find_exact(key)
        if conn is None or conn.ended:
            return
        conn.ended = True
        conn.end_v = self.now
        self.x.events.append(self._end_event(conn, pid))

    @staticmethod
    def _end_event(conn: Conn, pid: int) -> Ev:
        return Ev("connection_end", pid=pid, direction=conn.direction, key=conn.key, counters=conn.counters())

    def resource_release(self, proto: int, port: int, v6: bool) -> None:
        """ale_callouts.rs:660 -> connection_cache.rs:183 end_all_on_port: every connection on the
        port that has not ended is ended and reported with the pid of its start event, except an
        accepted (inbound) TCP connection: the listener closing does not end it."""
        if proto not in (TCP, UDP):
            return
        for conn in self.slots.get((v6, proto, port), []):
            if proto == TCP and conn.direction == "inbound":
                continue
            if not conn.ended:
                conn.ended = True
                conn.end_v = self.now
                self.x.events.append(self._end_event(conn, conn.pid))

    # ---- commands -------------------------------------------------------------------------------

    def verdict(self, packet_id: int, value: int) -> None:
        """device.rs:321 the Verdict command."""
        pend = self.pending.pop(packet_id, None) if packet_id != PACKET_MISSING_ID else None
        if pend is None:  # :378 not cached (any more): only logged
            self.logs.append(f"Verdict invalid id: {packet_id}")
            return
        self.resolved_ids.append(packet_id)
        verdict = value
        if value > 10:  # :333 out of range: an agent bug, blocked as FAILED
            self.logs.append(f"invalid verdict value {value} for ")
            verdict = 10
        conn = self.find_exact(pend.key)  # :343 update_connection: exact key, no access refresh
        if conn is not None:
            conn.verdict = verdict  # an ended connection gets it too
        if verdict in (2, 3):  # :346
            self._inject_permitted(pend)
        elif verdict in (8, 9):  # :354
            if conn is not None:
                if pend.layer == "packet":
                    inbound = pend.direction == "inbound"
                    payload = self._payload_of(pend)
                    data = self._redirected(conn, inbound, pend.packet, payload)
                    self.x.injects.append(Inject(inbound, pend.key.v6, False, data, pend.loopback))
                else:
                    self._release(pend)  # packet_util.rs:56 an ALE packet is not rewritten
            else:  # :363 nowhere to redirect to
                self.logs.append("no redirect info for ")
                self._inject_blocked(pend)
        else:  # :372 everything else (Undecided 0 included) blocks
            self._inject_blocked(pend)

    @staticmethod
    def _payload_of(pend: Pend) -> bytes:
        v6 = pend.key.v6
        header = (40 if v6 else 20) + {TCP: 20, UDP: 8}.get(pend.key.proto, 0)
        return pend.packet[header:]

    def update(self, key: Key, value: int) -> None:
        """device.rs:384 / :409 UpdateV4 / UpdateV6: the exact connection's verdict is set (ended
        or not); an out-of-range value is only logged."""
        if value > 10:
            self.logs.append(f"invalid verdict value: {value}")
            return
        conn = self.find_exact(key)
        if conn is not None:
            conn.verdict = value

    def clear_cache(self) -> None:
        """device.rs:434: every connection forgotten (no events); pended packets stay."""
        self.slots.clear()

    def clean_ended(self) -> None:
        """device.rs:533 -> connection_cache.rs:222 ports_clean_ended, per IP version: in walk
        order, an ended connection whose end is over ENDED_RETENTION_MS old is removed silently;
        else, up to MAX_STALE_EVICTIONS connections last accessed over their protocol's STALE_MS
        ago are evicted and reported (connection_end with the connection's own pid). An ended
        connection is never evicted as stale: it waits for its window."""
        for v6 in (False, True):
            evicted = 0
            for proto in (TCP, UDP):
                for port in sorted(p for (s6, sp, p) in self.slots if s6 == v6 and sp == proto):
                    kept = []
                    for conn in self.slots[(v6, proto, port)]:
                        if conn.ended and self.now - conn.end_v > ENDED_RETENTION_MS:
                            continue
                        stale = self.now - conn.access_v > STALE_MS[proto]
                        if not conn.ended and stale and evicted < MAX_STALE_EVICTIONS:
                            self.x.events.append(self._end_event(conn, conn.pid))
                            evicted += 1
                            continue
                        kept.append(conn)
                    if kept:
                        self.slots[(v6, proto, port)] = kept
                    else:
                        del self.slots[(v6, proto, port)]

    def get_connections_update(self, cursor: int | None) -> None:
        """device.rs:441: every connection that has not ended and was accessed at or after the
        cursor gets an update event (walk order), then update_end. `cursor`: None for since=0
        (all), -1 for since=2**63 (none), else an index into `cursors`: accessed after that
        update."""
        for conn in self.conns():
            if conn.ended:
                continue
            if cursor is None or (cursor >= 0 and conn.access_seq > self.cursors[cursor][0]):
                self.x.events.append(Ev("connection_update", key=conn.key, counters=conn.counters()))
        self.x.events.append(Ev("update_end"))

    def expire_all(self) -> None:
        """device.rs:211 expire_unanswered_packets after a clock jump: every pended packet is
        older than the timeout, but only the ALE operations expire (id_cache.rs:135 pop_expired);
        packet-layer copies stay pended until their verdict or Shutdown. In id order, each one is
        released (device.rs:197 resolve_unanswered): its connection (exact key) is failed if it is
        INBOUND and still undecided (device.rs:203, connection_cache.rs:338), then the operation is
        reinjected. An outbound connection stays undecided: its packets go to the agent at the
        packet layer."""
        expired = [pend for pend in self.pending.values() if pend.layer == "ale"]
        if not expired:
            return
        for pend in expired:
            conn = self.find_exact(pend.key)
            if conn is not None and conn.direction == "inbound" and conn.verdict == 0:
                conn.verdict = 10
            self._release(pend)
            del self.pending[pend.id]
            self.resolved_ids.append(pend.id)
        self.expired += len(expired)
        self.logs.append(
            f"no verdict for {len(expired)} pended ALE packet(s) after {PACKET_VERDICT_TIMEOUT_MS} ms, "
            "releasing them (outbound held at the packet layer, inbound blocked)"
        )

    def shutdown(self) -> None:
        """device.rs:556 shutdown -> :588 complete_pending_packets: every pended packet's
        connection (exact key) is set PermanentBlock and the packet resolved blocked."""
        self.shut = True
        for pend in list(self.pending.values()):
            conn = self.find_exact(pend.key)
            if conn is not None:
                conn.verdict = 5
            self._inject_blocked(pend)
            self.resolved_ids.append(pend.id)
        self.pending.clear()

    def probe(self, key: Key) -> int | None:
        """`Sim.verdict_for` (mock/harness api.rs) is with_connection: a lookup that refreshes
        the last-accessed time like any other, ended connections included."""
        conn = self.lookup(key)
        return None if conn is None else conn.verdict

    def mem_stats_line(self) -> dict[str, int]:
        active = self.active_count()
        return {
            "active": active,
            "ended": len(self.conns()) - active,
            "packet_cache": len(self.pending),
            "expired": self.expired,
            "queued": 0,
            "dropped": 0,
            "filter_reset_queue": 0,
        }


# ---- Operations ---------------------------------------------------------------------------------


@dataclass
class Op:
    """One step. `name` selects the runner/model method; `args` are its arguments."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> str:
        parts = []
        for name, value in self.args.items():
            if isinstance(value, bytes):
                value = f"{len(value)}B"
            elif isinstance(value, Key):
                value = str(value)
            parts.append(f"{name}={value}")
        return f"{self.name}(" + ", ".join(parts) + ")"


V4_LOCAL = ["10.0.0.1", "10.0.0.2"]
V6_LOCAL = ["fd00::1", "fd00::2"]
V4_REMOTE = ["93.184.215.14", "203.0.113.7", "198.51.100.20"]
V6_REMOTE = ["2606:4700::1111", "2001:db8:1::5"]
LOCAL_PORTS = list(range(40000, 40012))
REMOTE_PORTS = [443, 80, 4000, 53, 717, 5353]
PIDS = [0, 4, 1000, 4242, 31337, 2**32 + 7]

# Verdicts the agent sends, with weights. 11, 42 and 255 are out of range (an agent bug, the driver
# fails the connection); 0 (Undecided) is valid on the wire and also a bug.
VERDICT_WEIGHTS = [
    (3, 30),
    (5, 10),
    (2, 10),
    (4, 6),
    (6, 5),
    (7, 5),
    (1, 4),
    (8, 6),
    (9, 6),
    (10, 4),
    (11, 1),
    (42, 1),
    (255, 1),
    (0, 2),
]

OP_WEIGHTS = [
    ("connect", 14),
    ("accept", 8),
    ("ale_again", 6),
    ("data", 25),
    ("data_any", 4),
    ("redirect_reply", 2),
    ("connectionless", 4),
    ("endpoint_close", 6),
    ("endpoint_close_any", 1),
    ("resource_release", 3),
    ("late_verdict", 7),
    ("bogus_verdict", 2),
    ("update", 4),
    ("clear_cache", 1),
    ("clean_ended", 3),
    ("get_connections_update", 3),
    ("get_logs", 2),
    ("memory_stats", 2),
    ("replay", 2),
    ("malformed_command", 1),
    ("clock_jump", 3),
]

MALFORMED = [
    (b"\x09", "invalid command: unknown command type 9"),
    (b"\xfe" + bytes(4), "invalid command: unknown command type 254"),
    (b"\x01" + bytes(3), "invalid command: Verdict command too short (3 bytes)"),
    (b"\x02" + bytes(5), "invalid command: UpdateV4 command too short (5 bytes)"),
    (b"\x03" + bytes(20), "invalid command: UpdateV6 command too short (20 bytes)"),
    (b"\x05" + bytes(2), "invalid command: GetConnectionsUpdate command too short (2 bytes)"),
]


class Generator:
    """The operations of a run, from `seed`. Deterministic: it reads only the model (itself driven
    by the same operations) and its own Random, and decides every agent answer up front."""

    def __init__(self, seed: int, model: Model) -> None:
        self.rng = random.Random(seed)
        self.model = model
        self.steps_since_jump = 0
        self.replayable: deque[Inject] = deque(maxlen=16)
        ops, weights = zip(*OP_WEIGHTS)
        self._ops, self._weights = list(ops), list(weights)

    # -- pieces

    def verdict(self) -> int:
        values, weights = zip(*VERDICT_WEIGHTS)
        return self.rng.choices(values, weights)[0]

    def plan(self) -> int | None:
        """The fate of a packet the step may pend: answered at once (a verdict), or held."""
        return None if self.rng.random() < 0.22 else self.verdict()

    def payload(self, low: int = 0, high: int = 300) -> bytes:
        size = self.rng.randint(low, high)
        return bytes(self.rng.getrandbits(8) for _ in range(min(size, 24))) + b"\x5a" * max(0, size - 24)

    def flow(self, protocols: tuple[int, ...] = (TCP, UDP)) -> Key:
        rng = self.rng
        proto = rng.choice(protocols)
        v6 = rng.random() < 0.3
        if rng.random() < 0.07:
            local = remote = "::1" if v6 else "127.0.0.1"
        elif v6:
            local, remote = rng.choice(V6_LOCAL), rng.choice(V6_REMOTE)
        else:
            local, remote = rng.choice(V4_LOCAL), rng.choice(V4_REMOTE)
        return make_key(proto, local, rng.choice(LOCAL_PORTS), remote, rng.choice(REMOTE_PORTS))

    def known_conn(self, predicate: Callable[[Conn], bool] = lambda c: True) -> Conn | None:
        candidates = [c for c in self.model.conns() if predicate(c)]
        return self.rng.choice(candidates) if candidates else None

    # -- the next op

    def next(self) -> Op:
        rng = self.rng
        self.steps_since_jump += 1
        if self.steps_since_jump >= FORCE_JUMP_STEPS:
            return self._jump()
        while True:
            name = rng.choices(self._ops, self._weights)[0]
            op = getattr(self, "_" + name)()
            if op is not None:
                if op.name == "clock_jump":
                    self.steps_since_jump = 0
                return op

    def _jump(self) -> Op:
        self.steps_since_jump = 0
        if self.rng.random() < LONG_JUMP_CHANCE:
            quanta = LONG_JUMP_QUANTA
        else:
            quanta = self.rng.choice([1, 1, 1, 2, 3])
        # A jump that would leave a connection just short of its stale window goes on past the
        # window (see the module docstring).
        model = self.model
        ages = [(model.now - c.access_v, c.key.proto) for c in model.conns()]

        def unsure(quanta: int) -> bool:
            after = [(age + quanta * JUMP_QUANTUM_MS, proto) for age, proto in ages]
            return any(STALE_UNSURE_MS[proto] < age <= STALE_MS[proto] for age, proto in after)

        while unsure(quanta):
            quanta += 1
        return Op("clock_jump", {"quanta": quanta})

    def _clock_jump(self) -> Op:
        return self._jump()

    def _connect(self) -> Op:
        key = self.flow()
        return Op(
            "connect",
            {
                "key": key,
                "pid": self.rng.choice(PIDS),
                "reauth": self.rng.random() < 0.1,
                "payload": self.payload() if key.proto == UDP else b"",
                "plan": self.plan(),
            },
        )

    def _accept(self) -> Op:
        return Op(
            "accept",
            {
                "key": self.flow(),
                "pid": self.rng.choice(PIDS),
                "reauth": self.rng.random() < 0.15,
                "payload": self.payload(0, 200),
                "plan": self.plan(),
            },
        )

    def _ale_again(self) -> Op | None:
        conn = self.known_conn()
        if conn is None:
            return None
        outbound = conn.direction == "outbound"
        if self.rng.random() < 0.15:
            outbound = not outbound
        return Op(
            "connect" if outbound else "accept",
            {
                "key": conn.key,
                "pid": conn.pid if self.rng.random() < 0.7 else self.rng.choice(PIDS),
                "reauth": self.rng.random() < 0.4,
                "payload": self.payload(0, 120),
                "plan": self.plan(),
            },
        )

    def _data(self) -> Op | None:
        conn = self.known_conn()
        if conn is None:
            return None
        return self._data_for(conn.key)

    def _data_any(self) -> Op:
        return self._data_for(self.flow())

    def _data_for(self, key: Key) -> Op:
        return Op(
            "packet",
            {
                "key": key,
                "direction": self.rng.choice(["outbound", "inbound"]),
                "payload": self.payload(0, 1400),
                "plan": self.plan(),
            },
        )

    def _redirect_reply(self) -> Op | None:
        conn = self.known_conn(lambda c: c.verdict in (8, 9))
        if conn is None:
            return None
        key = conn.key
        if conn.verdict == 8:  # the resolver's answer comes back from loopback:53
            loop = loopback_of(key)
            reply = make_key(key.proto, loop, key.lport, loop, PM_DNS_PORT)
        else:  # the tunnel's from local:717
            reply = make_key(key.proto, key.local, key.lport, key.local, PM_SPN_PORT)
        args = {"key": reply, "direction": "inbound", "payload": self.payload(0, 200), "plan": self.plan()}
        return Op("packet", args)

    def _connectionless(self) -> Op:
        rng = self.rng
        v6 = rng.random() < 0.3
        if v6:
            key = make_key(ICMPV6, rng.choice(V6_LOCAL), 0, rng.choice(V6_REMOTE), 0)
        else:
            proto = rng.choice([ICMP, ICMP, IGMP])
            remote = "224.0.0.1" if proto == IGMP else rng.choice(V4_REMOTE)
            key = make_key(proto, rng.choice(V4_LOCAL), 0, remote, 0)
        return Op(
            "packet",
            {
                "key": key,
                "direction": rng.choice(["outbound", "inbound"]),
                "payload": bytes([0x08, 0, 0, rng.getrandbits(8)]) + self.payload(0, 60),
                "plan": self.plan(),
            },
        )

    def _endpoint_close(self) -> Op | None:
        conn = self.known_conn()
        if conn is None:
            return None
        pid = conn.pid if self.rng.random() < 0.8 else self.rng.choice(PIDS)
        return Op("endpoint_close", {"key": conn.key, "pid": pid})

    def _endpoint_close_any(self) -> Op:
        return Op("endpoint_close", {"key": self.flow(), "pid": self.rng.choice(PIDS)})

    def _resource_release(self) -> Op:
        conn = self.known_conn()
        if conn is not None and self.rng.random() < 0.8:
            proto, port, v6 = conn.key.proto, conn.key.lport, conn.key.v6
        else:
            proto, port = self.rng.choice([TCP, UDP]), self.rng.choice(LOCAL_PORTS)
            v6 = self.rng.random() < 0.3
        return Op("resource_release", {"proto": proto, "port": port, "v6": v6})

    def _late_verdict(self) -> Op | None:
        held = [p for p in self.model.pending.values() if p.plan is None]
        if not held:
            return None
        pend = self.rng.choice(held)
        return Op("late_verdict", {"id": pend.id, "verdict": self.verdict()})

    def _bogus_verdict(self) -> Op:
        rng = self.rng
        resolved = self.model.resolved_ids
        choice = rng.random()
        if resolved and choice < 0.5:
            packet_id = rng.choice(resolved)  # answered twice
        elif choice < 0.8:
            packet_id = self.model.next_id + rng.randint(1000, 5000)  # never handed out
        else:
            packet_id = PACKET_MISSING_ID  # answering an info-only event
        return Op("late_verdict", {"id": packet_id, "verdict": self.verdict()})

    def _update(self) -> Op:
        conn = self.known_conn()
        key = conn.key if conn is not None and self.rng.random() < 0.85 else self.flow()
        value = self.verdict() if self.rng.random() < 0.92 else self.rng.choice([11, 99, 255])
        return Op("update", {"key": key, "verdict": value})

    def _clear_cache(self) -> Op:
        return Op("clear_cache")

    def _clean_ended(self) -> Op:
        return Op("clean_ended")

    def _get_connections_update(self) -> Op:
        cursors = self.model.cursors
        roll = self.rng.random()
        if not cursors or roll < 0.3:
            cursor = None
        elif roll < 0.4:
            cursor = -1
        elif roll < 0.85:
            cursor = len(cursors) - 1
        else:
            cursor = self.rng.randrange(len(cursors))
        return Op("get_connections_update", {"cursor": cursor})

    def _get_logs(self) -> Op:
        return Op("get_logs")

    def _memory_stats(self) -> Op | None:
        if len(self.model.conns()) > 600:  # the log ring holds 1024 lines (logger.rs:9)
            return None
        return Op("memory_stats")

    def _replay(self) -> Op | None:
        if not self.replayable:
            return None
        return Op("replay", {"index": self.rng.randrange(len(self.replayable))})

    def _malformed_command(self) -> Op:
        return Op("malformed_command", {"which": self.rng.randrange(len(MALFORMED))})


# ---- Running against the sim -----------------------------------------------------------------


class SoakMismatch(AssertionError):
    """The driver did not do what the model says."""


class TimingAssumptionError(RuntimeError):
    """Real time between clock jumps grew past what the model can absorb (the machine is too
    slow for these step counts): not a driver finding."""


class Barrier:
    """Shared with the agent's policy: see the module docstring."""

    def __init__(self) -> None:
        self.want_echo = False


def flow_of(key: Key):
    from zfsim import Flow

    return Flow(key.proto, key.local, key.lport, key.remote, key.rport)


def key_of(flow) -> Key:
    return make_key(flow.protocol, flow.local, flow.local_port, flow.remote, flow.remote_port)


def outcome_name(outcome) -> str:
    if outcome.absorb:
        return "absorb"
    if outcome.permit:
        return "permit"
    if outcome.block:
        return "block"
    return "none"


CONN_LINE = re.compile(
    r"^\[(TCP|UDP)\]\[(Outbound|Inbound)\] (.+?):(\d+)-(.+):(\d+) "
    r"pid=(\d+) (\w+) rx=(\d+)B tx=(\d+)B( \[ENDED\])?$"
)
MEMSTATS = re.compile(
    r"MemStats: connections active=(\d+) ended=(\d+) \| packet_cache=(\d+) expired=(\d+) \| "
    r"events queued=(\d+) dropped=(\d+) \| filter_reset_queue=(\d+)"
)


class Runner:
    """Plays a seed against a fresh `Sim` (one per process) with a `PipeAgent` attached, checking
    the driver against the model after every step."""

    def __init__(
        self,
        seed: int,
        steps: int,
        trace: Callable[[str], None] | None = None,
        strict: bool = False,
        history: int = 40,
        ops: list[Op] | None = None,
        name: str | None = None,
    ) -> None:
        """`ops`: play these operations instead of the seed's (a regression script, `name`);
        the seed then only drives the checks after Shutdown."""
        self.seed = seed
        self.steps = len(ops) if ops is not None else steps
        self.script = ops
        self.name = name
        rng = random.Random(f"agent-{seed}")
        answer_info_only = rng.choice([3, 5]) if rng.random() < 0.3 else None
        self.model = Model(answer_info_only=answer_info_only, strict=strict)
        self.gen = Generator(seed, self.model)
        self.trace = trace or (lambda line: None)
        self.history: deque[str] = deque(maxlen=history)
        self.plans: dict[int, int | None] = {}
        self.anomalies: list[str] = []
        self.barrier = Barrier()
        self.step = 0
        self.sim = None
        self.agent = None
        self.last_jump_real = 0.0
        self.started_real = 0.0
        self.stats: dict[str, int] = {}

    # ---- the agent ------------------------------------------------------------------------------

    def policy(self, event) -> Any:
        """The agent: answers each pended packet as planned, echoes one barrier, and (a buggy
        agent, in some runs) answers info-only events too."""
        if event.kind == "update_end":
            if self.barrier.want_echo:
                self.barrier.want_echo = False
                return BARRIER
            return None
        if event.kind != "connection":
            return None
        if event.id == PACKET_MISSING_ID:
            if self.model.answer_info_only is not None:
                return verdict_cmd(PACKET_MISSING_ID, self.model.answer_info_only)
            return None
        if event.id not in self.plans:
            self.anomalies.append(f"agent got packet id {event.id} the model did not predict ({event!r})")
            return None
        plan = self.plans[event.id]
        return None if plan is None else verdict_cmd(event.id, plan)

    # ---- driving --------------------------------------------------------------------------------

    def run(self) -> dict[str, int]:
        from zfsim import Sim
        from zfsim.agents import PipeAgent
        from support import endpoint_name

        with Sim() as sim:
            self.sim = sim
            self.agent = PipeAgent(sim.serve(endpoint_name()), self.policy)
            if not sim.wait_agent(timeout=10):
                raise TimeoutError("PipeAgent did not attach")
            sim.advance_clock(BASE_CLOCK_MS)
            self.last_jump_real = self.started_real = time.monotonic()
            ops = self.script if self.script is not None else (self.gen.next() for _ in range(self.steps))
            for self.step, op in enumerate(ops, start=1):
                if op.name == "clock_jump":
                    self.gen.steps_since_jump = 0
                self._do(op)
            self.step += 1
            self._shutdown()
        self.agent.join()
        if self.anomalies:
            self.fail("agent anomalies", self.anomalies)
        return self.stats

    def _do(self, op: Op) -> None:
        line = f"{self.step}: {op.describe()}"
        self.history.append(line)
        self.trace(line)
        self.stats[op.name] = self.stats.get(op.name, 0) + 1
        if time.monotonic() - self.last_jump_real > MAX_REAL_SECONDS_BETWEEN_JUMPS:
            raise TimingAssumptionError(
                f"seed {self.seed} step {self.step}: "
                f"{time.monotonic() - self.last_jump_real:.1f} s of real time "
                f"since the last clock jump (limit {MAX_REAL_SECONDS_BETWEEN_JUMPS} s); run fewer steps per "
                "jump (FORCE_JUMP_STEPS) on this machine"
            )
        if time.monotonic() - self.started_real > MAX_RUN_REAL_SECONDS:
            raise TimingAssumptionError(
                f"seed {self.seed} step {self.step}: the run took over {MAX_RUN_REAL_SECONDS} s of "
                "real time, which a TCP connection's age may then be wrong by; run fewer steps"
            )
        x = self.model.begin_step()
        probes: list[Key] = []
        outcome = None
        sim, model = self.sim, self.model
        name, a = op.name, op.args

        if name in ("connect", "accept", "packet"):
            key = a["key"]
            if name == "connect":
                model.ale_connect(key, a["pid"], a["reauth"], a["payload"], a["plan"])
            elif name == "accept":
                model.ale_accept(key, a["pid"], a["reauth"], a["payload"], a["plan"])
            else:
                model.packet(key, a["direction"], a["payload"], a["plan"])
            for packet_id in x.new_pends:  # registered before the agent can see the event
                self.plans[packet_id] = a["plan"]
            flow = flow_of(key)
            if name == "connect":
                outcome = sim.ale_connect(flow, pid=a["pid"], reauth=a["reauth"], payload=a["payload"])
            elif name == "accept":
                outcome = sim.ale_accept(flow, pid=a["pid"], reauth=a["reauth"], payload=a["payload"])
            else:
                outcome = sim.packet(flow, a["direction"], a["payload"])
            # The agent answers at once what it was told to (in id order, as the pump applies them).
            for packet_id in x.new_pends:
                if a["plan"] is not None:
                    model.verdict(packet_id, a["plan"])
            probes.append(key)
        elif name == "endpoint_close":
            model.endpoint_close(a["key"], a["pid"])
            sim.endpoint_close(flow_of(a["key"]), pid=a["pid"])
            probes.append(a["key"])
        elif name == "resource_release":
            model.resource_release(a["proto"], a["port"], a["v6"])
            sim.resource_release(a["proto"], a["port"], v6=a["v6"])
        elif name == "late_verdict":
            model.verdict(a["id"], a["verdict"])
            sim.send(verdict_cmd(a["id"], a["verdict"]))
        elif name == "update":
            model.update(a["key"], a["verdict"])
            sim.send(update_cmd(a["key"], a["verdict"]))
            probes.append(a["key"])
        elif name == "clear_cache":
            model.clear_cache()
            sim.send(CLEAR_CACHE)
        elif name == "clean_ended":
            model.clean_ended()
            sim.send(CLEAN_ENDED_CONNECTIONS)
        elif name == "get_connections_update":
            cursor = a["cursor"]
            # Every access so far is strictly before this update's millisecond.
            time.sleep(0.003)
            since = 0 if cursor is None else HUGE_CURSOR if cursor < 0 else model.cursors[cursor][1]
            model.get_connections_update(cursor)
            seq_now = model.seq
            sim.send(get_connections_update(since))
        elif name in ("get_logs", "memory_stats"):
            if name == "memory_stats":
                sim.send(PRINT_MEMORY_STATS)
            sim.send(GET_LOGS)
        elif name == "replay":
            packet = list(self.gen.replayable)[a["index"]]
            way = "inbound" if packet.inbound else "outbound"
            outcome = sim.packet_bytes(packet.data, way, injected_by_self=True)
            x.outcome = "permit"  # packet_callouts.rs:161 the driver's own packets pass
        elif name == "malformed_command":
            command, error = MALFORMED[a["which"]]
            model.logs.append(error)
            sim.send(command)
        elif name == "clock_jump":
            self._jump(a["quanta"])
        else:
            raise ValueError(name)

        events = self._barrier()
        # Barrier first: a callout's outcome is set inside the callout, but the agent's answers
        # to its event land asynchronously.
        if x.outcome is not None and outcome is not None and outcome_name(outcome) != x.outcome:
            self.fail(f"callout outcome {outcome_name(outcome)!r}, model says {x.outcome!r}", [repr(outcome)])
        if name == "get_connections_update":
            ends = [e for e in events if e.kind == "update_end"]
            if ends:
                model.cursors.append((seq_now, ends[0].timestamp))
        if name in ("get_logs", "memory_stats"):
            self._check_logs(events, name == "memory_stats")
            events = [e for e in events if e.kind != "log"]
        self._check_events(x.events, events)
        self._check_injects(x.injects)
        self._check_state(probes)

    def _jump(self, quanta: int) -> None:
        """Advance the clock; every pended ALE packet is then past the verdict timeout and the
        next maintenance pass (once a second, device.rs:50) expires it. Packet-layer copies stay."""
        sim, model = self.sim, self.model
        expected_releases = sum(
            1 for p in model.pending.values() if p.layer == "ale" and p.release is not None
        )
        had_expiring = any(p.layer == "ale" for p in model.pending.values())
        model.now += quanta * JUMP_QUANTUM_MS
        model.expire_all()
        staying = len(model.pending)
        sim.advance_clock(quanta * JUMP_QUANTUM_MS)
        self.last_jump_real = time.monotonic()
        if had_expiring:
            deadline = time.monotonic() + 5
            got: list = []
            while time.monotonic() < deadline:
                got.extend(sim.drain_injected())
                if sim.packet_cache_len == staying and len(got) >= expected_releases:
                    break
                time.sleep(0.01)
            # The last expired packet may be one without an inject (a TCP connect carries no data);
            # give the maintenance pass time to finish.
            time.sleep(0.05)
            got.extend(sim.drain_injected())
            self._pre_drained = got
            self.last_jump_real = time.monotonic()

    _pre_drained: list = []

    def _barrier(self) -> list:
        """See the module docstring. Returns the step's events, barrier events stripped."""
        sim = self.sim
        self.barrier.want_echo = True
        sim.send(BARRIER)
        events = []
        ends_needed = 2 + sum(1 for e in self.model.x.events if e.kind == "update_end")
        ends = 0
        deadline = time.monotonic() + 10
        while ends < ends_needed:
            left = deadline - time.monotonic()
            event = sim.next_event(timeout=max(left, 0.001)) if left > 0 else None
            if event is None:
                self.fail(
                    f"barrier timed out: {ends} of {ends_needed} update_end events "
                    f"(agent connected: {sim.agent_connected})",
                    [self._describe_actual(e) for e in events],
                )
            events.append(event)
            if event.kind == "update_end":
                ends += 1
        if self.barrier.want_echo:
            self.fail("the agent did not echo the barrier", [])
        if [e.kind for e in events[-2:]] != ["update_end", "update_end"]:
            self.fail("events after the barrier", [self._describe_actual(e) for e in events])
        return events[:-2]

    # ---- checks ---------------------------------------------------------------------------------

    @staticmethod
    def _describe_actual(event) -> str:
        if event.kind == "log":
            return f"log {event.message!r}"
        ev = Runner._ev_of(event)
        return ev.describe() if ev is not None else repr(event)

    @staticmethod
    def _ev_of(event) -> Ev | None:
        if event.kind == "connection":
            return Ev(
                "connection",
                event.id,
                event.pid,
                event.direction,
                key_of(event.flow),
                event.payload_layer,
                event.payload or b"",
            )
        if event.kind in ("connection_end", "connection_update"):
            counters = (event.rx_bytes, event.rx_packets, event.tx_bytes, event.tx_packets)
            if event.kind == "connection_end":
                return Ev(
                    "connection_end",
                    pid=event.pid,
                    direction=event.direction,
                    key=key_of(event.flow),
                    counters=counters,
                )
            return Ev("connection_update", key=key_of(event.flow), counters=counters)
        if event.kind == "update_end":
            return Ev("update_end")
        return None

    def _check_events(self, expected: list[Ev], actual_events: list) -> None:
        actual = [self._ev_of(e) for e in actual_events]
        if actual != expected:
            lines = ["expected:"] + [f"  {e.describe()}" for e in expected]
            lines += ["actual:"] + [f"  {self._describe_actual(e)}" for e in actual_events]
            for i, (want, got) in enumerate(zip(expected, actual)):
                if want != got:
                    got_text = got.describe() if got else got
                    lines.append(f"first difference at #{i}: want {want.describe()} / got {got_text}")
                    got_payload = got.payload if got else None
                    if want.payload != got_payload:
                        lines.append(f"  payload want {want.payload!r}\n  payload got  {got_payload!r}")
                    break
            self.fail("events differ", lines)

    def _check_injects(self, expected: list[Inject]) -> None:
        got = list(self._pre_drained) + list(self.sim.drain_injected())
        self._pre_drained = []
        actual = [Inject(i.inbound, i.ipv6, i.transport, bytes(i.data), i.loopback) for i in got]
        # ALE releases carry no expectation on the loopback flag (None): compare without it.
        same = len(actual) == len(expected) and all(
            a._replace(loopback=None if e.loopback is None else a.loopback) == e
            for a, e in zip(actual, expected)
        )
        if not same:
            lines = ["expected:"] + [f"  {i.describe()} lo={i.loopback}" for i in expected]
            lines += ["actual:"] + [f"  {i.describe()} lo={i.loopback}" for i in actual]
            self.fail("injected packets differ", lines)
        for inject in actual:
            if not inject.transport:
                self.gen.replayable.append(inject)

    def _check_state(self, probes: list[Key]) -> None:
        sim, model = self.sim, self.model
        live = list(sim.live_ids())
        if live != list(model.pending):
            self.fail("pended packets differ", [f"driver: {live}", f"model:  {list(model.pending)}"])
        if sim.packet_cache_len != len(model.pending):
            self.fail(
                "packet_cache_len differs",
                [f"driver: {sim.packet_cache_len}", f"model: {len(model.pending)}"],
            )
        if sim.active_conn_count != model.active_count():
            self.fail(
                "active_conn_count differs",
                [f"driver: {sim.active_conn_count}", f"model: {model.active_count()}"] + self._conn_dump(),
            )
        for key in probes:
            got = sim.verdict_for(flow_of(key))
            want = model.probe(key)
            if (None if got is None else int(got)) != want:
                got_name = None if got is None else VERDICT_NAMES.get(int(got), got)
                want_name = None if want is None else VERDICT_NAMES[want]
                self.fail(
                    f"verdict_for({key}) = {got_name}, model says {want_name}",
                    self._conn_dump(),
                )

    def _conn_dump(self) -> list[str]:
        out = ["model connections:"]
        for c in self.model.conns():
            ended = " ENDED" if c.ended else ""
            out.append(
                f"  {c.key} {c.direction} pid={c.pid} {VERDICT_NAMES[c.verdict]}{ended} "
                f"access_v={c.access_v} rx={c.rx_bytes}/{c.rx_packets} tx={c.tx_bytes}/{c.tx_packets}"
            )
        return out

    def _check_logs(self, events: list, with_stats: bool) -> None:
        model = self.model
        lines = [e.message or "" for e in events if e.kind == "log"]
        expected = list(model.logs)
        model.logs.clear()
        problems = []
        conn_lines = []
        stats_lines = []
        for line in lines:
            if line.startswith("MemStats:"):
                stats_lines.append(line)
                continue
            if CONN_LINE.match(line):
                conn_lines.append(line)
                continue
            match = next((i for i, want in enumerate(expected) if want in line), None)
            if match is None:
                problems.append(f"unexpected log line: {line!r}")
            else:
                expected.pop(match)
        problems += [f"missing log line containing {want!r}" for want in expected]
        if with_stats:
            problems += self._check_stats(stats_lines, conn_lines)
        elif stats_lines or conn_lines:
            problems.append(f"memory stats lines without PrintMemoryStats: {stats_lines + conn_lines}")
        if problems:
            self.fail("driver log differs", problems + ["log:"] + [f"  {line}" for line in lines])

    def _check_stats(self, stats_lines: list[str], conn_lines: list[str]) -> list[str]:
        """PrintMemoryStats (device.rs:500): the counts line, then one line per connection in
        walk order (device.rs:762 log_connection). A full audit of the cache that, unlike
        verdict_for, refreshes nothing."""
        model = self.model
        problems = []
        if len(stats_lines) != 1:
            return [f"{len(stats_lines)} MemStats lines"]
        m = MEMSTATS.search(stats_lines[0])
        if m is None:
            return [f"unparsable MemStats line {stats_lines[0]!r}"]
        names = ["active", "ended", "packet_cache", "expired", "queued", "dropped", "filter_reset_queue"]
        got = dict(zip(names, map(int, m.groups())))
        want = model.mem_stats_line()
        if got != want:
            problems.append(f"MemStats {got}, model {want}")
        actual = []
        for line in conn_lines:
            m = CONN_LINE.match(line)
            assert m is not None
            proto, direction, local, lport, remote, rport, pid, verdict, rx, tx, ended = m.groups()
            actual.append(
                (
                    make_key(TCP if proto == "TCP" else UDP, local, int(lport), remote, int(rport)),
                    direction.lower(),
                    int(pid),
                    NAME_TO_VERDICT.get(verdict, verdict),
                    int(rx),
                    int(tx),
                    bool(ended),
                )
            )
        expected = [
            (c.key, c.direction, c.pid, c.verdict, c.rx_bytes, c.tx_bytes, c.ended) for c in model.conns()
        ]
        if actual != expected:
            problems.append("connection lines differ:")
            for i in range(max(len(actual), len(expected))):
                a = actual[i] if i < len(actual) else None
                e = expected[i] if i < len(expected) else None
                if a != e:
                    problems.append(f"  #{i} driver {a}")
                    problems.append(f"  #{i} model  {e}")
        return problems

    # ---- the end --------------------------------------------------------------------------------

    def _shutdown(self) -> None:
        """Shutdown resolves everything still pended (blocked) and from then on every callout
        permits, nothing is pended, and the agent's session ends."""
        sim, model = self.sim, self.model
        line = f"{self.step}: shutdown"
        self.history.append(line)
        self.trace(line)
        x = model.begin_step()
        pending_keys = [p.key for p in model.pending.values()]
        model.shutdown()
        sim.send(SHUTDOWN)
        self._check_injects(x.injects)
        self.agent.join(timeout=10)
        if sim.agent_connected:
            self.fail("the agent is still connected after Shutdown", [])
        if sim.packet_cache_len or sim.live_ids():
            self.fail("packets still pended after Shutdown", [str(sim.live_ids())])
        self._check_state(pending_keys)
        # After the teardown started nothing is held and nothing is reported.
        for i in range(12):
            op = self.gen.next()
            if op.name not in ("connect", "accept", "packet"):
                continue
            self.step += 1
            self._do_after_shutdown(op)
        event = sim.next_event(timeout=0.2)
        if event is not None:
            self.fail("an event after Shutdown", [self._describe_actual(event)])

    def _do_after_shutdown(self, op: Op) -> None:
        sim, model = self.sim, self.model
        line = f"{self.step}: (after shutdown) {op.describe()}"
        self.history.append(line)
        self.trace(line)
        x = model.begin_step()
        a = op.args
        flow = flow_of(a["key"])
        if op.name == "connect":
            model.ale_connect(a["key"], a["pid"], a["reauth"], a["payload"], a["plan"])
            outcome = sim.ale_connect(flow, pid=a["pid"], reauth=a["reauth"], payload=a["payload"])
        elif op.name == "accept":
            model.ale_accept(a["key"], a["pid"], a["reauth"], a["payload"], a["plan"])
            outcome = sim.ale_accept(flow, pid=a["pid"], reauth=a["reauth"], payload=a["payload"])
        else:
            model.packet(a["key"], a["direction"], a["payload"], a["plan"])
            outcome = sim.packet(flow, a["direction"], a["payload"])
        if outcome_name(outcome) != x.outcome:
            self.fail(f"after Shutdown: outcome {outcome_name(outcome)!r}, model {x.outcome!r}", [])
        if sim.packet_cache_len:
            self.fail("after Shutdown: a packet was pended", [str(sim.live_ids())])
        self._check_injects([])

    def fail(self, what: str, details: list[str]) -> None:
        lines = [
            f"SOAK MISMATCH seed={self.seed} step={self.step}: {what}",
            *details,
            f"last {len(self.history)} operations:",
            *[f"  {line}" for line in self.history],
            "reproduce: python mock/sim/tests/test_soak.py "
            + (f"--script {self.name}" if self.name else f"--seed {self.seed} --steps {self.step}"),
        ]
        raise SoakMismatch("\n".join(lines))
