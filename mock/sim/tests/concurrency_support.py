"""Helpers for the concurrency tests (test_concurrency.py): lining threads up for a race, an agent
policy that records what it saw and can be paired with racing script threads, unique 5-tuples,
inject accounting, the driver's MemStats line, and running a scenario in a process of its own.

Real WFP classifies on every CPU at once while verdicts arrive and maintenance runs. The sim's
callout methods release the GIL while the driver runs (`py.detach` in mock/sim/src/lib.rs), so
Python threads calling them really run the driver in parallel; the agent's verdicts are applied on
the sim's command-pump thread, `Sim.send` on the calling thread, maintenance on its own thread.
"""
from __future__ import annotations

import itertools
import json
import os
import re
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from support import GET_LOGS, PACKET_MISSING_ID, PRINT_MEMORY_STATS, drain_events

from zfsim import Event, Flow, Injected, Sim, Verdict, wait_for

SOAK = os.environ.get("ZF_SOAK") == "1"
"""`ZF_SOAK=1`: many more iterations and the heavier variants."""

THREADS = max(2, min(8, (os.cpu_count() or 4) - 1))
"""Racing threads per scenario: enough to run on separate CPUs, not more than the machine has."""

JOIN_TIMEOUT = 60.0
"""A racing thread still running after this is taken as a deadlock."""


def scale(default: int, soak: int) -> int:
    """`default` iterations for the normal run, `soak` under ZF_SOAK=1."""
    return soak if SOAK else default


PACE_LIMIT = 8_192
"""Pended packets or unread events above which `wait_for_agent` holds a racing thread: a quarter
of the driver's backlog limit (32 768 of each, `Device::is_backlogged`), far enough below it that
the racing threads' overshoot never reaches it."""


def wait_for_agent(sim: Sim, deadline: float) -> None:
    """Holds the calling thread while the agent is behind (`PACE_LIMIT`), until `deadline`
    (`time.monotonic`). For races that expect every new flow to pend: with a release build the
    threads produce faster than a Python agent answers, and once the backlog is full the driver
    fails new flows closed (blocks them without pending), which is its job, not a race."""
    while (sim.packet_cache_len >= PACE_LIMIT or sim.pending_events >= PACE_LIMIT) and time.monotonic() < deadline:
        time.sleep(0.001)


class Rounds:
    """Counts the rounds of a thread that sends commands while the racing threads make traffic,
    so the traffic keeps going until the commands had `minimum` rounds: with a release build the
    traffic is otherwise over before the command thread got going, and nothing overlapped."""

    def __init__(self, minimum: int) -> None:
        self.minimum = minimum
        self.count = 0
        self.enough = threading.Event()

    def tick(self) -> None:
        """One round done (called by the command thread only)."""
        self.count += 1
        if self.count >= self.minimum:
            self.enough.set()

    def keep_going(self, done: int, at_least: int) -> bool:
        """For a racing thread that made `done` of its `at_least` iterations."""
        return done < at_least or not self.enough.is_set()


# ---- Threads ----------------------------------------------------------------------------------


def run_threads(workers: Iterable[Callable[[], Any]], timeout: float = JOIN_TIMEOUT) -> list[Any]:
    """Runs every worker on a thread of its own and returns their results in order. A worker that
    raises fails the call with its traceback; one still running after `timeout` seconds is
    reported as a deadlock (the threads are daemons, so a hung one cannot keep the process up)."""
    workers = list(workers)
    results: list[Any] = [None] * len(workers)
    errors: list[str] = []

    def run(index: int, worker: Callable[[], Any]) -> None:
        try:
            results[index] = worker()
        except BaseException:  # noqa: BLE001 - reported to the test below
            errors.append(f"worker {index}:\n{traceback.format_exc()}")

    threads = [
        threading.Thread(target=run, args=(i, w), name=f"race-{i}", daemon=True) for i, w in enumerate(workers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout)
    stuck = [t.name for t in threads if t.is_alive()]
    if stuck:
        raise AssertionError(f"deadlock: {len(stuck)} thread(s) still running after {timeout} s: {stuck}")
    if errors:
        raise AssertionError("a racing thread failed:\n" + "\n".join(errors))
    return results


def race(workers: Iterable[Callable[[], Any]], timeout: float = JOIN_TIMEOUT) -> list[Any]:
    """`run_threads`, with every worker released at the same moment by a barrier, so their first
    calls into the driver overlap."""
    workers = list(workers)
    barrier = threading.Barrier(len(workers))

    def lined_up(worker: Callable[[], Any]) -> Callable[[], Any]:
        def run() -> Any:
            barrier.wait(timeout)
            return worker()

        return run

    return run_threads([lined_up(w) for w in workers], timeout)


# ---- The agent ----------------------------------------------------------------------------------


class Recorder:
    """A `PipeAgent` policy that records every event and answers each pended packet (not the
    info-only events) with `decide(event)`. Before deciding, the event's flow may be *paired*
    (`pair`): the agent then waits on a barrier with the script threads that race its verdict, so
    the verdict is written to the driver at the same moment they run.

    Everything here runs on the agent's thread; the lists are read from the test thread through
    the snapshot methods."""

    def __init__(self, decide: Callable[[Event], Any] = lambda event: Verdict.PERMANENT_ACCEPT) -> None:
        self.decide = decide
        self._lock = threading.Lock()
        self._events: list[Event] = []
        self._barriers: dict[Flow, threading.Barrier] = {}
        self.verdicts_sent: Counter[int] = Counter()

    def pair(self, flow: Flow, parties: int) -> threading.Barrier:
        """Arms a barrier for `flow`'s next pended event: the agent and `parties` script threads.
        Each script thread calls `.wait()` on the returned barrier right before its racing call."""
        barrier = threading.Barrier(parties + 1)
        with self._lock:
            self._barriers[flow] = barrier
        return barrier

    def __call__(self, event: Event) -> Any:
        with self._lock:
            self._events.append(event)
            barrier = None
            if event.kind == "connection" and event.id != PACKET_MISSING_ID:
                barrier = self._barriers.pop(event.flow, None)
        if event.kind != "connection" or event.id == PACKET_MISSING_ID:
            return None
        if barrier is not None:
            barrier.wait(JOIN_TIMEOUT)
        reply = self.decide(event)
        if isinstance(reply, int):
            with self._lock:
                self.verdicts_sent[event.id] += 1
        return reply

    def events(self) -> list[Event]:
        with self._lock:
            return list(self._events)

    def pended(self, flow: Flow | None = None) -> list[Event]:
        """Events for pended packets (they carry an id to answer), of `flow` or all."""
        return [
            e
            for e in self.events()
            if e.kind == "connection" and e.id != PACKET_MISSING_ID and (flow is None or e.flow == flow)
        ]

    def info_only(self, flow: Flow | None = None) -> list[Event]:
        """Info-only connection events (no packet to answer), of `flow` or all."""
        return [
            e
            for e in self.events()
            if e.kind == "connection" and e.id == PACKET_MISSING_ID and (flow is None or e.flow == flow)
        ]

    def ends(self, flow: Flow | None = None) -> list[Event]:
        """connection_end events, of `flow` or all."""
        return [e for e in self.events() if e.kind == "connection_end" and (flow is None or e.flow == flow)]

    def logs(self) -> list[str]:
        return [e.message or "" for e in self.events() if e.kind == "log"]


def never_answer(event: Event) -> None:
    """A policy that never answers: everything stays pended."""
    return None


# ---- Flows -------------------------------------------------------------------------------------

_flow_ids = itertools.count(1)


def new_flow(protocol: str = "udp", v6: bool = False, *, local_port: int | None = None, remote_port: int | None = None) -> Flow:
    """A 5-tuple no other flow of this process uses. The cache returns ENDED connections too
    (`ConnectionCache::get_verdict`), so a race must never reuse a tuple of an earlier one."""
    n = next(_flow_ids)
    lport = 20000 + n % 40000 if local_port is None else local_port
    if remote_port is None:
        remote_port = {"tcp": 443, "udp": 4000}.get(protocol, 0)
    if v6:
        return Flow(protocol, "2001:db8::5", lport, f"2001:db8:ffff:{(n >> 16) & 0xFFFF:x}::{n & 0xFFFF:x}", remote_port)
    return Flow(protocol, "10.0.0.5", lport, f"93.{(n >> 16) & 0x3F}.{(n >> 8) & 0xFF}.{n & 0xFF}", remote_port)


FAMILIES = [("v4", False), ("v6", True)]


# ---- Observing ---------------------------------------------------------------------------------


class Injects:
    """Everything the driver injected during a test, accumulated over `Sim.drain_injected`."""

    def __init__(self, sim: Sim) -> None:
        self.sim = sim
        self.items: list[Injected] = []

    def pull(self) -> list[Injected]:
        self.items.extend(self.sim.drain_injected())
        return self.items

    def count(self, *, transport: bool | None = None, inbound: bool | None = None) -> int:
        self.pull()
        return sum(
            1
            for i in self.items
            if (transport is None or i.transport == transport) and (inbound is None or i.inbound == inbound)
        )

    def wait_count(self, expected: int, timeout: float = 10.0, **kind: bool) -> int:
        """Waits until `expected` injects of `kind` were seen (a reset can inject on another
        thread after the write that caused it returned), then returns how many there are."""
        wait_for(lambda: self.count(**kind) >= expected, timeout)
        return self.count(**kind)


def wait_settled(sim: Sim, timeout: float = 15.0) -> bool:
    """Waits until nothing is pended any more (every pended packet got its verdict)."""
    return bool(wait_for(lambda: sim.packet_cache_len == 0, timeout))


_MEMSTATS = re.compile(
    r"MemStats: connections active=(\d+) ended=(\d+) \| packet_cache=(\d+) expired=(\d+) \| "
    r"events queued=(\d+) dropped=(\d+) \| filter_reset_queue=(\d+)"
)
_MEMSTATS_KEYS = ("active", "ended", "packet_cache", "expired", "queued", "dropped", "filter_reset_queue")


def parse_mem_stats(lines: Iterable[str]) -> dict[str, int] | None:
    for line in lines:
        match = _MEMSTATS.search(line)
        if match:
            return dict(zip(_MEMSTATS_KEYS, map(int, match.groups())))
    return None


def logs_after(sim: Sim, *commands: bytes) -> list[str]:
    """Sends `commands`, then GetLogs, and returns the log lines that come back. Other events the
    tee shows meanwhile are dropped, so call it only once the test no longer needs them."""
    drain_events(sim, quiet=0.1)
    for command in commands:
        sim.send(command)
    sim.send(GET_LOGS)
    return [e.message for e in drain_events(sim, quiet=0.3) if e.kind == "log" and e.message]


def mem_stats(sim: Sim) -> dict[str, int]:
    """The driver's PrintMemoryStats summary as numbers. Keep the connection count well below the
    logger's 1024-line ring: PrintMemoryStats logs one line per connection after the summary."""
    stats = parse_mem_stats(logs_after(sim, PRINT_MEMORY_STATS))
    if stats is None:
        raise AssertionError("PrintMemoryStats produced no MemStats line")
    return stats


# ---- A scenario in a process of its own ----------------------------------------------------------------

TESTS_DIR = Path(__file__).resolve().parent


def run_isolated(function: str, *args: Any, timeout: float = 120.0) -> Any:
    """Runs `test_concurrency.<function>(*args)` in a fresh Python process and returns what it
    returned (JSON). For scenarios that move the process-wide clock (`Sim.advance_clock`), unload
    the driver under load, or could crash: a driver panic or a hang then fails this test with the
    child's stderr instead of taking the test run down."""
    import zfsim

    paths = [str(TESTS_DIR), str(Path(zfsim.__file__).resolve().parents[1])]
    code = (
        "import json, sys\n"
        f"sys.path[:0] = {paths!r}\n"
        "import test_concurrency as m\n"
        f"result = m.{function}(*{list(args)!r})\n"
        "print('@@RESULT@@' + json.dumps(result), flush=True)\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-W", "ignore", "-c", code], capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired as err:
        stderr = err.stderr.decode(errors="replace") if isinstance(err.stderr, bytes) else (err.stderr or "")
        raise AssertionError(f"{function}: hung for {timeout} s (deadlock?)\n{stderr[-4000:]}") from None
    marker = [line for line in proc.stdout.splitlines() if line.startswith("@@RESULT@@")]
    if proc.returncode != 0 or not marker:
        raise AssertionError(
            f"{function}: child process failed (exit code {proc.returncode}{', no result' if not marker else ''})\n"
            f"--- stderr ---\n{proc.stderr[-6000:]}\n--- stdout ---\n{proc.stdout[-2000:]}"
        )
    return json.loads(marker[-1][len("@@RESULT@@"):])
