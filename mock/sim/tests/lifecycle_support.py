"""Helpers for test_lifecycle.py: agent policies, event filters, the GetConnectionsUpdate round
trip, an IP/TCP/UDP parser that checks every checksum, and a runner for scenarios that move the
driver's clock (which needs a process of its own)."""
from __future__ import annotations

import ipaddress
import json
import os
import struct
import subprocess
import sys
import textwrap
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

import zfsim
from support import PACKET_MISSING_ID

from zfsim import Event, Flow, Sim

# Heavier variants (more connections) run only with ZF_SOAK=1.
SOAK = os.environ.get("ZF_SOAK") == "1"

TCP, UDP = 6, 17

# The two ports the driver redirects to (driver/src/connection.rs PM_DNS_PORT / PM_SPN_PORT).
DNS_PORT = 53
TUNNEL_PORT = 717


# ---- Agent policies -------------------------------------------------------------------------


def pended(event: Event) -> bool:
    """A `"connection"` event that carries a packet to answer (not an info-only one)."""
    return event.kind == "connection" and event.id is not None and event.id != PACKET_MISSING_ID


def answer(verdict: int) -> Callable[[Event], int | None]:
    """A policy answering every pended packet with `verdict`; info-only events get no answer."""
    return lambda event: verdict if pended(event) else None


def answer_by(decide: Callable[[Event], int | None]) -> Callable[[Event], int | None]:
    """A policy answering every pended packet with `decide(event)`."""
    return lambda event: decide(event) if pended(event) else None


def holding(event: Event) -> None:
    """A policy that never answers (an agent still deciding)."""
    return None


# ---- Events ---------------------------------------------------------------------------------


def of_kind(events: Iterable[Event], kind: str) -> list[Event]:
    return [event for event in events if event.kind == kind]


def ends(events: Iterable[Event]) -> list[Event]:
    return of_kind(events, "connection_end")


def asked(events: Iterable[Event]) -> list[Event]:
    return of_kind(events, "connection")


def counters(event: Event) -> tuple[int | None, int | None, int | None, int | None]:
    """(tx_packets, tx_bytes, rx_packets, rx_bytes) of an end or update event."""
    return (event.tx_packets, event.tx_bytes, event.rx_packets, event.rx_bytes)


def headers_len(flow: Flow) -> int:
    """IP + transport header bytes the sim puts in front of each payload: the driver counts whole
    IP packets."""
    ip = 40 if flow.is_v6 else 20
    return ip + (20 if flow.protocol == TCP else 8)


def wire_size(flow: Flow, payload_len: int) -> int:
    return headers_len(flow) + payload_len


# ---- GetConnectionsUpdate -------------------------------------------------------------------


def get_connections_update(since: int) -> bytes:
    """The GetConnectionsUpdate command (protocol/src/command.rs): type 5, then the cursor as a
    little-endian u64."""
    return bytes([5]) + struct.pack("<Q", since)


@dataclass
class UpdateBatch:
    updates: list[Event]
    timestamp: int
    other: list[Event]

    def by_flow(self) -> dict[Flow, list[Event]]:
        result: dict[Flow, list[Event]] = {}
        for event in self.updates:
            assert event.flow is not None
            result.setdefault(event.flow, []).append(event)
        return result


def request_update(sim: Sim, since: int, timeout: float = 10.0) -> UpdateBatch:
    """Sends GetConnectionsUpdate(`since`) and collects its batch up to the update_end event.
    Events of other kinds that arrive meanwhile are kept in `other`."""
    sim.send(get_connections_update(since))
    updates: list[Event] = []
    other: list[Event] = []
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        event = sim.next_event(timeout=max(left, 0.01))
        if event is None:
            raise AssertionError(f"no update_end within {timeout} s ({len(updates)} updates so far)")
        if event.kind == "update_end":
            assert event.timestamp is not None
            return UpdateBatch(updates, event.timestamp, other)
        if event.kind == "connection_update":
            updates.append(event)
        else:
            other.append(event)


# ---- Parsing injected packets ---------------------------------------------------------------


def inet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement sum, complemented. Over a buffer that carries a correct checksum
    it is 0."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


@dataclass
class Parsed:
    version: int
    protocol: int
    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes
    ip_checksum_ok: bool
    """IPv4 header checksum; always true for IPv6 (it has none)."""
    transport_checksum_ok: bool
    """TCP / UDP checksum over the pseudo-header; a UDP checksum of 0 ("none") counts as wrong:
    the driver is supposed to fill it in."""
    lengths_ok: bool
    """The IP total / payload length and the UDP length match the bytes."""


def parse_packet(data: bytes) -> Parsed:
    """Parses an IPv4 / IPv6 TCP or UDP packet (no options, no extension headers) and checks its
    checksums independently of the driver."""
    version = data[0] >> 4
    if version == 4:
        ihl = (data[0] & 0xF) * 4
        total = struct.unpack_from(">H", data, 2)[0]
        protocol = data[9]
        src = str(ipaddress.IPv4Address(data[12:16]))
        dst = str(ipaddress.IPv4Address(data[16:20]))
        segment = data[ihl:total]
        ip_ok = inet_checksum(data[:ihl]) == 0
        lengths_ok = total == len(data)
        pseudo = data[12:20] + struct.pack(">BBH", 0, protocol, len(segment))
    elif version == 6:
        payload_len = struct.unpack_from(">H", data, 4)[0]
        protocol = data[6]
        src = str(ipaddress.IPv6Address(data[8:24]))
        dst = str(ipaddress.IPv6Address(data[24:40]))
        segment = data[40 : 40 + payload_len]
        ip_ok = True
        lengths_ok = 40 + payload_len == len(data)
        pseudo = data[8:40] + struct.pack(">I3xB", len(segment), protocol)
    else:
        raise ValueError(f"not an IP packet: {data[:4].hex()}")

    sport, dport = struct.unpack_from(">HH", segment)
    if protocol == TCP:
        payload = segment[(segment[12] >> 4) * 4 :]
        checksum_field = segment[16:18]
    elif protocol == UDP:
        payload = segment[8:]
        checksum_field = segment[6:8]
        lengths_ok = lengths_ok and struct.unpack_from(">H", segment, 4)[0] == len(segment)
    else:
        raise ValueError(f"not TCP/UDP: protocol {protocol}")
    no_checksum = protocol == UDP and checksum_field == b"\0\0"
    transport_ok = inet_checksum(pseudo + segment) == 0 and not no_checksum
    return Parsed(version, protocol, src, dst, sport, dport, payload, ip_ok, transport_ok, lengths_ok)


# ---- Scenarios in a process of their own ----------------------------------------------------

# Shared by every isolated scenario: the same `attached` helper as the in-process tests (a
# PipeAgent on the real pipe), and a compact JSON form of the end events.
PRELUDE = textwrap.dedent("""
    import json
    import time
    from support import CLEAN_ENDED_CONNECTIONS, accept_all, attached, drain_events
    from zfsim import Flow, Verdict, wait_verdict

    def end_rows(events):
        return [
            [e.flow.protocol, e.flow.local, e.flow.local_port, e.flow.remote, e.flow.remote_port,
             e.pid, e.direction, e.tx_packets, e.tx_bytes, e.rx_packets, e.rx_bytes]
            for e in events if e.kind == "connection_end"
        ]

    def clean(sim):
        # CleanEndedConnections; returns every event it caused.
        sim.send(CLEAN_ENDED_CONNECTIONS)
        return drain_events(sim)

    def emit(**values):
        print(json.dumps(values))
""")


def run_isolated(body: str, timeout: float = 120.0) -> dict:
    """Runs `body` (after PRELUDE) in a fresh Python process, where `Sim.advance_clock` cannot
    leak into other tests; returns the JSON object it printed last. The child finds `support`
    and `zfsim` the way this process did."""
    tests = str(Path(__file__).resolve().parent)
    package_root = str(Path(zfsim.__file__).resolve().parent.parent)
    path = os.pathsep.join([tests, package_root, os.environ.get("PYTHONPATH", "")])
    env = dict(os.environ, PYTHONPATH=path)
    script = PRELUDE + textwrap.dedent(body)
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=timeout, env=env
    )
    if result.returncode != 0:
        raise AssertionError(f"isolated scenario failed (exit {result.returncode}):\n{result.stderr}")
    lines = result.stdout.strip().splitlines()
    if not lines:
        raise AssertionError(f"isolated scenario printed nothing:\n{result.stderr}")
    return json.loads(lines[-1])
