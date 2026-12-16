"""Shared test setup: the driver served on its pipe with an agent attached.

Every test drives the driver the way it runs for real: a `Sim` serves it on a
fresh endpoint and an agent connects over the pipe / Unix socket. The agent is
`zfsim.agents.PipeAgent` (Python, so each test picks its policy) unless a test
starts the Go one.
"""
from __future__ import annotations

import ipaddress
import itertools
import os
import struct
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from zfsim import CalloutOutcome, Event, Flow, Injected, Sim, Verdict, wait_for
from zfsim.agents import PipeAgent, Reply

_names = itertools.count()


def endpoint_name() -> str:
    """A full endpoint path no other test (or test run) uses."""
    name = f"zfsim-test-{os.getpid()}-{next(_names)}"
    if sys.platform == "win32":
        return rf"\\.\pipe\{name}"
    return os.path.join(tempfile.gettempdir(), f"{name}.sock")


def accept_all(event: Event) -> int | None:
    return Verdict.PERMANENT_ACCEPT if event.kind == "connection" else None


# ---- Commands, as the agent writes them (protocol/src/command.rs) -------------

SHUTDOWN = bytes([0])
CLEAR_CACHE = bytes([4])
GET_LOGS = bytes([6])
PRINT_MEMORY_STATS = bytes([7])
CLEAN_ENDED_CONNECTIONS = bytes([8])

# The id of an info-only event: there is no pended packet to answer.
PACKET_MISSING_ID = 2**64 - 1


def update_command(flow: Flow, verdict: int) -> bytes:
    """UpdateV4 / UpdateV6: set the verdict of the cached connection `flow`.
    Addresses in network order, ports little-endian (as kext_interface sends
    them)."""
    local = ipaddress.ip_address(flow.local).packed
    remote = ipaddress.ip_address(flow.remote).packed
    command = 3 if flow.is_v6 else 2
    return struct.pack(
        f"<BB{len(local)}sH{len(remote)}sHB",
        command,
        flow.protocol,
        local,
        flow.local_port,
        remote,
        flow.remote_port,
        verdict,
    )


# ---- Observing ------------------------------------------------------------------


def outcome_name(outcome: CalloutOutcome) -> str:
    """`"permit"`, `"block"` (blocked, not absorbed), `"absorb"` (absorbed: pended or
    dropped) or `"none"` (the callout set no action)."""
    if outcome.absorb:
        return "absorb"
    if outcome.permit:
        return "permit"
    if outcome.block:
        return "block"
    return "none"


def drain_events(sim: Sim, quiet: float = 0.2) -> list[Event]:
    """Every event the driver sends until it has been quiet for `quiet` seconds."""
    events = []
    while (event := sim.next_event(timeout=quiet)) is not None:
        events.append(event)
    return events


def driver_logs(sim: Sim) -> list[str]:
    """Asks the driver for its log lines (GetLogs) and returns them. Other events
    that arrive meanwhile are dropped."""
    drain_events(sim, quiet=0.1)
    sim.send(GET_LOGS)
    return [event.message for event in drain_events(sim) if event.kind == "log" and event.message]


def wait_injected(sim: Sim, count: int = 1, settle: float = 0.2) -> list[Injected]:
    """Waits up to 5 s for `count` injects, then `settle` more seconds for a wrong
    extra one to show. Returns everything injected."""
    injected: list[Injected] = []
    wait_for(lambda: injected.extend(sim.drain_injected()) or len(injected) >= count)
    time.sleep(settle)
    injected.extend(sim.drain_injected())
    return injected


@contextmanager
def attached(policy: Callable[[Event], Reply] = accept_all) -> Iterator[tuple[Sim, PipeAgent]]:
    """A loaded `Sim` with a `PipeAgent` answering by `policy`. On exit the sim
    closes (the agent sees the endpoint go away) and the agent is joined, which
    re-raises a `policy` exception."""
    with Sim() as sim:
        agent = PipeAgent(sim.serve(endpoint_name()), policy)
        if not sim.wait_agent(timeout=5):
            raise TimeoutError("PipeAgent did not attach")
        yield sim, agent
    agent.join()
