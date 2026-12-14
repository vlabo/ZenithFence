"""Concurrency: the driver driven from many threads at once, the way Windows runs it.

Every other test drives the driver from one thread. Real WFP calls the classify functions on every
CPU at the same time, while the agent's verdicts are applied on the thread that writes them, while
the maintenance thread expires unanswered packets and while commands (ClearCache, updates, cache
cleanups, shutdown) run. The bugs this driver had were of that kind: a double free in the read path
(a RefCell behind a fake Sync), a WFP control_data pointer kept across the pend / inject boundary
(a use after free), STATUS_FWP_TXN_IN_PROGRESS from two filter resets at once.

The sim's callout methods release the GIL while the driver runs (`py.detach`, mock/sim/src/lib.rs;
`ParallelismTest` checks it), so Python threads calling them run the driver in parallel. Races are
lined up with barriers: `Recorder.pair` makes the agent's verdict for a flow wait for the script
threads that race it, so the verdict is applied by the sim's command pump at the moment they call.
Each race is repeated many times, and after each the invariants are checked:

- nothing stays pended once everything was answered (`packet_cache_len` back to 0);
- every pended packet got exactly one verdict, and no verdict missed its packet
  ("Verdict invalid id" in the driver's log);
- every released packet was injected exactly once, none lost (counted from `drain_injected`; a TCP
  connect carries no data, so UDP is used where a release has to be seen);
- the cached verdict is the last verdict or update that was applied, and packets get what it says;
- `active_conn_count` and the PrintMemoryStats line agree with what the test did;
- no crash (crash-prone scenarios run in a process of their own) and no deadlock (every join has a
  timeout).

`ZF_SOAK=1` runs many more iterations and the heavier variants. The helpers are in
concurrency_support.py.
"""
from __future__ import annotations

import random
import struct
import sys
import threading
import time
import unittest
from collections import Counter

from concurrency_support import (
    FAMILIES,
    JOIN_TIMEOUT,
    SOAK,
    THREADS,
    Injects,
    Recorder,
    logs_after,
    mem_stats,
    never_answer,
    new_flow,
    parse_mem_stats,
    race,
    run_isolated,
    run_threads,
    scale,
    wait_settled,
)
from support import (
    CLEAN_ENDED_CONNECTIONS,
    CLEAR_CACHE,
    GET_LOGS,
    PACKET_MISSING_ID,
    PRINT_MEMORY_STATS,
    SHUTDOWN,
    attached,
    drain_events,
    endpoint_name,
    outcome_name,
    update_command,
)

from zfsim import Flow, Sim, Verdict, verdict_command, wait_for
from zfsim.agents import PipeAgent

PAYLOAD = b"zenithfence-concurrency"
NETWORK_LAYER = 3

# What a data packet of a cached connection gets at the packet layer (packet_callouts.rs):
# undecided and temporary verdicts send a copy to the agent (absorbed), permanent ones are applied
# in place.
DATA_OUTCOMES = {
    Verdict.ACCEPT: {"absorb"},
    Verdict.BLOCK: {"absorb"},
    Verdict.PERMANENT_ACCEPT: {"absorb", "permit"},
    Verdict.PERMANENT_BLOCK: {"absorb", "block"},
}
FINAL_OUTCOME = {Verdict.PERMANENT_ACCEPT: "permit", Verdict.PERMANENT_BLOCK: "block"}
ACCEPTING = {Verdict.ACCEPT, Verdict.PERMANENT_ACCEPT}


def ale(sim: Sim, direction: str, flow: Flow, *, reauth: bool = False, payload: bytes = PAYLOAD):
    """The ALE authorization of a new flow: a connect (outbound) or an accept (inbound)."""
    call = sim.ale_connect if direction == "outbound" else sim.ale_accept
    return call(flow, pid=4242, reauth=reauth, payload=payload)


def ale_release(direction: str, protocol: str) -> dict | None:
    """What releasing a pended ALE packet injects (`Injects.count` filter), or None when the mock
    records nothing: an outbound TCP connect carries no data to reinject."""
    if direction == "outbound":
        return None if protocol == "tcp" else {"transport": True, "inbound": False}
    return {"transport": True, "inbound": True}


def icmp_flow(v6: bool) -> Flow:
    """A unique ICMP / ICMPv6 'flow' (no ports): the driver sends every such packet to the agent."""
    base = new_flow("udp", v6)
    return Flow("icmpv6" if v6 else "icmp", base.local, 0, base.remote, 0)


def icmp_payload(v6: bool, body: bytes) -> bytes:
    """An echo request around `body`."""
    return bytes([128 if v6 else 8, 0, 0, 0]) + body


def invalid_id_lines(lines: list[str]) -> list[str]:
    return [line for line in lines if "Verdict invalid id" in line]


def connect_and_settle(test: unittest.TestCase, sim: Sim, flows: list[Flow], direction: str = "outbound") -> None:
    """Authorizes `flows` and waits until the agent decided all of them."""
    for flow in flows:
        test.assertEqual(outcome_name(ale(sim, direction, flow)), "absorb", f"{flow!r}: a new flow must pend")
    test.assertTrue(wait_settled(sim), f"the agent did not answer: {sim.packet_cache_len} still pended")


# ================================================================================================
# The premise
# ================================================================================================


class ParallelismTest(unittest.TestCase):
    def test_callouts_run_the_driver_in_parallel(self):
        """Every race below relies on the callout methods letting go of the GIL while the driver
        runs, so two Python threads are inside the driver at the same time, as two CPUs classify
        at once under WFP. Measured directly: each thread counts how often another thread was
        inside a call when it entered or left its own. For the packet, connect, accept and
        endpoint-closure callouts that happens all the time; for `verdict_for`, which keeps the GIL
        (a plain state read), almost never, which shows the measurement can tell the two apart."""
        with attached() as (sim, _agent):
            flows = [new_flow("tcp") for _ in range(THREADS)]
            connect_and_settle(self, sim, flows)
            accepted = [new_flow("udp") for _ in range(THREADS)]
            connect_and_settle(self, sim, accepted, "inbound")

            def overlap(call, calls: int = 2000) -> float:
                inside = [0]

                def worker(index: int):
                    def run() -> int:
                        seen = 0
                        for _ in range(calls):
                            inside[0] += 1
                            seen += inside[0] > 1
                            call(index)
                            seen += inside[0] > 1
                            inside[0] -= 1
                        return seen

                    return run

                seen = sum(race([worker(i) for i in range(len(flows))]))
                return seen / (2 * calls * len(flows))

            # A switch interval far longer than the measurement: the interpreter never takes the
            # GIL from a thread, so a thread is only ever inside a call together with another one
            # if a call gave the GIL up itself. That keeps the control at zero whatever else the
            # machine is doing.
            interval = sys.getswitchinterval()
            sys.setswitchinterval(5.0)
            try:
                ratios = {
                    "packet": overlap(lambda i: sim.packet(flows[i], "outbound", PAYLOAD)),
                    "ale_connect": overlap(lambda i: sim.ale_connect(flows[i], pid=1)),
                    "ale_accept": overlap(lambda i: sim.ale_accept(accepted[i], pid=1)),
                    "endpoint_close": overlap(lambda i: sim.endpoint_close(flows[i], pid=1)),
                    "verdict_for (keeps the GIL)": overlap(lambda i: sim.verdict_for(flows[i])),
                }
            finally:
                sys.setswitchinterval(interval)
        control = ratios.pop("verdict_for (keeps the GIL)")
        self.assertLess(control, 0.05, f"the measurement cannot tell a call that keeps the GIL: {control:.1%}")
        for name, ratio in ratios.items():
            self.assertGreater(
                ratio,
                0.2,
                f"{name}: other threads were inside the driver for only {ratio:.1%} of the calls "
                f"(control {control:.1%}): the sim does not run the driver in parallel, so the races "
                f"in this file would not race. All ratios: {ratios}",
            )


# ================================================================================================
# A verdict racing the flow's own traffic
# ================================================================================================


class VerdictRaceTests(unittest.TestCase):
    ROUNDS = scale(4, 40)
    FLOWS = 6  # flows raced per round
    RACERS = 3  # threads sending data per flow
    PACKETS = 4  # data packets per racer

    def _verdict_races_packets(self, direction: str, verdict: Verdict):
        """Shared body: ALE pends a new flow; the agent's verdict is applied while RACERS threads
        classify the flow's next packets at the packet layer. Per verdict, every packet must get
        what the connection's state allows at that instant (pended copy while undecided or under
        a temporary verdict, the permanent action once a permanent verdict is cached), the
        permanent action must stick once seen, every pended copy must be answered and released
        exactly once, and the pended ALE packet released exactly once."""
        recorder = Recorder(lambda event: verdict)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            expected_ale = Counter()
            expected_copies = 0
            for protocol in ("udp", "tcp"):
                for family, v6 in FAMILIES:
                    for _ in range(self.ROUNDS):
                        flows = [new_flow(protocol, v6) for _ in range(self.FLOWS)]
                        barriers = {flow: recorder.pair(flow, self.RACERS) for flow in flows}
                        for flow in flows:
                            outcome = ale(sim, direction, flow)
                            self.assertEqual(outcome_name(outcome), "absorb", f"{flow!r}: a new flow must pend")

                        def racer(flow: Flow):
                            def run() -> list[str]:
                                barriers[flow].wait(JOIN_TIMEOUT)
                                return [
                                    outcome_name(sim.packet(flow, direction, PAYLOAD)) for _ in range(self.PACKETS)
                                ]

                            return run

                        workers = [(flow, racer(flow)) for flow in flows for _ in range(self.RACERS)]
                        results = run_threads(w for _, w in workers)
                        self.assertTrue(
                            wait_settled(sim),
                            f"{direction} {protocol} {family} {verdict.name}: {sim.packet_cache_len} packets "
                            f"still pended after every event was answered",
                        )
                        for flow in flows:
                            outcomes = [r for (f, _), r in zip(workers, results) if f == flow]
                            where = f"{direction} {verdict.name} {flow!r}: outcomes {outcomes}"
                            for sequence in outcomes:
                                self.assertTrue(
                                    set(sequence) <= DATA_OUTCOMES[verdict],
                                    f"{where}: a packet got an action the connection's state never allows",
                                )
                                if verdict in FINAL_OUTCOME and FINAL_OUTCOME[verdict] in sequence:
                                    first = sequence.index(FINAL_OUTCOME[verdict])
                                    self.assertNotIn(
                                        "absorb",
                                        sequence[first:],
                                        f"{where}: the permanent verdict was seen, then the connection "
                                        f"looked undecided again",
                                    )
                            absorbed = sum(sequence.count("absorb") for sequence in outcomes)
                            copies = len(recorder.pended(flow)) - 1  # minus the ALE packet's event
                            self.assertEqual(
                                copies,
                                absorbed,
                                f"{where}: every absorbed data packet must have been sent to the agent once",
                            )
                            self.assertEqual(sim.verdict_for(flow), verdict, f"{where}: wrong cached verdict")
                            if verdict in ACCEPTING:
                                expected_copies += copies
                            release = ale_release(direction, protocol)
                            if release:
                                expected_ale[tuple(release.items())] += 1

            for kind, count in expected_ale.items():
                self.assertEqual(
                    injects.wait_count(count, **dict(kind)),
                    count,
                    f"every pended ALE packet ({dict(kind)}) must be released exactly once",
                )
            self.assertEqual(
                injects.wait_count(expected_copies, transport=False),
                expected_copies,
                "every accepted copy must be injected exactly once, and no blocked one",
            )
            self.assertEqual(set(recorder.verdicts_sent.values()) - {1}, set(), "the agent answered an event twice")
            self.assertEqual(invalid_id_lines(logs_after(sim)), [], "a verdict did not find its pended packet")

    def test_outbound_verdict_races_the_flows_next_packets(self):
        """Outbound: the application's connect() pended at ALE and the agent is answering it,
        while (on other CPUs) the flow's first data packets reach the outbound packet layer, which
        looks up the same cached connection. ale_callouts.rs (pend), device.rs `Verdict`
        (update_connection, inject), packet_callouts.rs (with_connection under the port's read
        lock). Temporary and permanent, accepting and blocking verdicts; TCP and UDP; IPv4/IPv6."""
        for verdict in (Verdict.PERMANENT_ACCEPT, Verdict.PERMANENT_BLOCK, Verdict.ACCEPT, Verdict.BLOCK):
            with self.subTest(verdict=verdict.name):
                self._verdict_races_packets("outbound", verdict)

    def test_inbound_verdict_races_the_flows_next_packets(self):
        """Inbound: a peer's first packet pended at ALE accept, and while the agent's verdict is
        applied, the peer's next packets arrive at the inbound packet layer (which runs before
        ALE inbound and handles every packet of a known connection). Same checks as outbound; the
        pended accept is released (inbound transport inject) whatever the verdict."""
        for verdict in (Verdict.PERMANENT_ACCEPT, Verdict.PERMANENT_BLOCK, Verdict.ACCEPT, Verdict.BLOCK):
            with self.subTest(verdict=verdict.name):
                self._verdict_races_packets("inbound", verdict)

    def test_inbound_packets_race_the_accept_that_creates_the_connection(self):
        """A peer's first packets arrive together: one is at ALE accept (which creates the
        connection and pends) while the others are at the inbound packet layer on other CPUs.
        Before the connection exists the packet layer lets a packet go on to ALE (permit); once it
        exists undecided, it pends a copy (absorb); after the PERMANENT_ACCEPT verdict, it
        permits. Every pended copy and the pended accept must be answered and released exactly
        once."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        rounds = scale(25, 250)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            copies = accepts = 0
            for protocol in ("udp", "tcp"):
                for family, v6 in FAMILIES:
                    for _ in range(rounds):
                        flow = new_flow(protocol, v6)

                        def data() -> list[str]:
                            return [outcome_name(sim.packet(flow, "inbound", PAYLOAD)) for _ in range(4)]

                        def accept() -> list[str]:
                            return ["ale:" + outcome_name(ale(sim, "inbound", flow))]

                        results = race([accept] + [data] * (THREADS - 1))
                        where = f"{protocol} {family} {flow!r}: {results}"
                        self.assertEqual(results[0], ["ale:absorb"], where)
                        seen = Counter(o for r in results[1:] for o in r)
                        self.assertTrue(set(seen) <= {"permit", "absorb"}, where)
                        self.assertTrue(wait_settled(sim), where)
                        self.assertEqual(len(recorder.pended(flow)), 1 + seen["absorb"], f"{where}: one event per pend")
                        copies += seen["absorb"]
                        accepts += 1
            self.assertEqual(injects.wait_count(accepts, transport=True, inbound=True), accepts)
            self.assertEqual(injects.wait_count(copies, transport=False), copies)

    def test_verdict_races_an_update_for_the_same_connection(self):
        """The agent answers a pended connect while it also re-decides the connection with an
        UpdateV4/V6 (a rule change), the two writes reaching the driver at the same time (the
        verdict through the agent's pipe, the update through `Sim.send`, two threads in
        Device::write). Both store into the same cached connection; whichever lands last must be
        the cached verdict, packets must follow it, and the connect is released exactly once."""
        rounds = scale(25, 250)
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        seen = Counter()
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            released = 0
            for family, v6 in FAMILIES:
                for i in range(rounds):
                    flows = [new_flow("udp", v6) for _ in range(4)]
                    barriers = {flow: recorder.pair(flow, 1) for flow in flows}
                    connect_ok = [outcome_name(ale(sim, "outbound", f)) for f in flows]
                    self.assertEqual(connect_ok, ["absorb"] * len(flows))

                    def updater(flow: Flow):
                        def run() -> None:
                            barriers[flow].wait(JOIN_TIMEOUT)
                            sim.send(update_command(flow, Verdict.PERMANENT_BLOCK))

                        return run

                    run_threads(updater(f) for f in flows)
                    self.assertTrue(wait_settled(sim), "the connect was left pended")
                    released += len(flows)
                    for flow in flows:
                        verdict = sim.verdict_for(flow)
                        seen[verdict] += 1
                        self.assertIn(
                            verdict,
                            (Verdict.PERMANENT_ACCEPT, Verdict.PERMANENT_BLOCK),
                            f"{family} {flow!r}: the cached verdict is neither the verdict nor the update",
                        )
                        outcome = outcome_name(sim.packet(flow, "outbound", PAYLOAD))
                        self.assertEqual(
                            outcome,
                            FINAL_OUTCOME[verdict],
                            f"{family} {flow!r}: a packet did not follow the cached {verdict.name}",
                        )
            self.assertEqual(injects.wait_count(released, transport=True), released, "each connect released once")
            self.assertEqual(invalid_id_lines(logs_after(sim)), [])
        # Not asserted (timing decides), but shown when run verbosely: both orders should occur.
        if SOAK:
            print(f"\nverdict-vs-update winners: {dict(seen)}")


# ================================================================================================
# One flow or one port from many threads
# ================================================================================================


class SameFlowTests(unittest.TestCase):
    ROUNDS = scale(30, 300)

    def test_same_new_outbound_flow_connected_on_many_threads(self):
        """The same new 5-tuple authorized on several CPUs at once (an application retrying
        sendto() from several threads on one UDP socket, or WFP re-classifying a flow while the
        first classify is still running). The lookup + add in ale_layer_auth_outbound is not
        atomic, so several threads can miss the connection and add it; `add_connection` must
        collapse them into ONE cache entry. Every thread either pends its packet (it found no
        connection) or permits it with an info-only event (it found it undecided) or permits it
        under the landed verdict. Each pended packet gets an event, a verdict and one release."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            pended_total = 0
            outcome_mix = Counter()
            for family, v6 in FAMILIES:
                for protocol in ("udp", "tcp"):
                    for _ in range(self.ROUNDS):
                        flow = new_flow(protocol, v6)
                        before = sim.active_conn_count
                        outcomes = race([lambda: outcome_name(ale(sim, "outbound", flow))] * THREADS)
                        outcome_mix.update(outcomes)
                        where = f"{protocol} {family} {flow!r}: outcomes {outcomes}"
                        self.assertTrue(set(outcomes) <= {"absorb", "permit"}, where)
                        self.assertIn("absorb", outcomes, f"{where}: someone must have pended the new flow")
                        self.assertTrue(wait_settled(sim), f"{where}: left pended")
                        self.assertEqual(
                            sim.active_conn_count - before, 1, f"{where}: concurrent adds made duplicate entries"
                        )
                        pended = recorder.pended(flow)
                        self.assertEqual(len(pended), outcomes.count("absorb"), f"{where}: one event per pended packet")
                        self.assertLessEqual(
                            len(recorder.info_only(flow)),
                            outcomes.count("permit"),
                            f"{where}: more info-only events than threads that permitted",
                        )
                        self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT, where)
                        if protocol == "udp":
                            pended_total += len(pended)
            self.assertEqual(
                injects.wait_count(pended_total, transport=True, inbound=False),
                pended_total,
                "every pended UDP connect must be released exactly once",
            )
            self.assertEqual(invalid_id_lines(logs_after(sim)), [])

    def test_same_new_inbound_flow_accepted_on_many_threads(self):
        """A peer's first packets for one new 5-tuple reach ALE accept on several CPUs at once
        (retransmitted SYNs, a burst of UDP datagrams). A thread that finds no connection adds it
        and pends with a completion handle; one that finds it undecided pends without one
        (`pend_filter_rest`), which is released by a filter reset after the verdict
        (`reset_filters_and_inject` and its drain claim). Exactly one cache entry, every pended
        packet released exactly once, nothing left in the filter-reset queue."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            absorbed_total = 0
            for family, v6 in FAMILIES:
                for protocol in ("udp", "tcp"):
                    for _ in range(self.ROUNDS):
                        flow = new_flow(protocol, v6)
                        before = sim.active_conn_count
                        outcomes = race([lambda: outcome_name(ale(sim, "inbound", flow))] * THREADS)
                        where = f"{protocol} {family} {flow!r}: outcomes {outcomes}"
                        self.assertTrue(set(outcomes) <= {"absorb", "permit"}, where)
                        self.assertTrue(wait_settled(sim), f"{where}: left pended")
                        self.assertEqual(sim.active_conn_count - before, 1, f"{where}: duplicate entries")
                        self.assertEqual(
                            len(recorder.pended(flow)), outcomes.count("absorb"), f"{where}: one event per pend"
                        )
                        absorbed_total += outcomes.count("absorb")
            self.assertEqual(
                injects.wait_count(absorbed_total, transport=True, inbound=True),
                absorbed_total,
                "every pended accept (with or without a completion handle) must be released exactly once",
            )
            stats = mem_stats(sim)
            self.assertEqual(stats["filter_reset_queue"], 0, f"work left in the filter-reset queue: {stats}")

    def test_same_loopback_inbound_flow_on_many_threads(self):
        """Loopback accepts cannot be pended, so ALE adds the connection already ACCEPTed and sends
        an info-only event. The same new loopback 5-tuple accepted on several CPUs at once (a
        local client's retried connect) must give one cache entry, ACCEPT, every call permitted,
        nothing pended and nothing for the agent to answer. IPv4 (127.0.0.1) and IPv6 (::1)."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        with attached(recorder) as (sim, _agent):
            for family, local in (("v4", "127.0.0.1"), ("v6", "::1")):
                for i in range(self.ROUNDS):
                    flow = Flow(random.choice(["tcp", "udp"]), local, 30000 + i, local, 40000 + i)
                    before = sim.active_conn_count
                    outcomes = race([lambda: outcome_name(sim.ale_accept(flow, pid=1))] * THREADS)
                    where = f"{family} {flow!r}: {outcomes}"
                    self.assertEqual(set(outcomes), {"permit"}, where)
                    self.assertEqual(sim.packet_cache_len, 0, where)
                    self.assertEqual(sim.active_conn_count - before, 1, f"{where}: duplicate entries")
                    self.assertEqual(sim.verdict_for(flow), Verdict.ACCEPT, where)
            self.assertEqual(recorder.pended(), [], "a loopback accept was sent to the agent to answer")

    def test_many_flows_on_one_local_port(self):
        """A busy server or a NAT-ed client: many connections share one local port, so every
        lookup and add goes through the same per-port reader-writer lock
        (port_connections.rs). Phase 1: THREADS threads authorize their own flows on that port at
        once (TCP/UDP, IPv4/IPv6, connects and accepts). Phase 2: they send data on their flows
        while churn threads add and close more flows on the same port (the writer replaces the
        port's entry list in place). A lookup must never miss an existing connection while a
        writer works: a miss shows as an outbound packet absorbed (no connection) instead of the
        cached permanent verdict."""
        port = 33333
        per_thread = scale(12, 60)
        # The agent decides by the remote port: even PERMANENT_ACCEPT, odd PERMANENT_BLOCK.
        recorder = Recorder(
            lambda e: Verdict.PERMANENT_ACCEPT if e.flow.remote_port % 2 == 0 else Verdict.PERMANENT_BLOCK
        )
        remote_ports = iter(range(1000, 60000))
        with attached(recorder) as (sim, _agent):
            owned: list[list[tuple[str, Flow]]] = []
            for t in range(THREADS):
                flows = []
                for k in range(per_thread):
                    protocol = "tcp" if k % 2 else "udp"
                    v6 = bool((k // 2) % 2)
                    direction = "inbound" if t % 3 == 2 else "outbound"
                    flows.append((direction, new_flow(protocol, v6, local_port=port, remote_port=next(remote_ports))))
                owned.append(flows)

            def authorize(flows):
                return lambda: [outcome_name(ale(sim, d, f)) for d, f in flows]

            for outcomes in race(authorize(flows) for flows in owned):
                self.assertEqual(set(outcomes), {"absorb"}, "every new flow on the shared port must pend")
            self.assertTrue(wait_settled(sim))
            total = THREADS * per_thread
            self.assertEqual(sim.active_conn_count, total, "a concurrent add on the port was lost or duplicated")
            for flows in owned:
                for _, flow in flows:
                    expected = Verdict.PERMANENT_ACCEPT if flow.remote_port % 2 == 0 else Verdict.PERMANENT_BLOCK
                    self.assertEqual(sim.verdict_for(flow), expected, f"{flow!r}: wrong verdict after the race")

            def traffic(flows):
                def run() -> list[str]:
                    wrong = []
                    for _ in range(scale(10, 50)):
                        for direction, flow in flows:
                            expected = "permit" if flow.remote_port % 2 == 0 else "block"
                            got = outcome_name(sim.packet(flow, direction, PAYLOAD))
                            if got != expected:
                                wrong.append(f"{direction} {flow!r}: {got}, expected {expected}")
                    return wrong

                return run

            churned = Counter()

            def churn():
                for _ in range(scale(40, 400)):
                    flow = new_flow("tcp", False, local_port=port, remote_port=next(remote_ports))
                    sim.ale_connect(flow, pid=7)
                    churned["added"] += 1
                    if flow.remote_port % 3 == 0:
                        sim.endpoint_close(flow, pid=7)
                        churned["closed"] += 1
                return []

            results = race([traffic(flows) for flows in owned] + [churn, churn])
            wrong = [line for result in results for line in result]
            self.assertEqual(wrong[:20], [], f"{len(wrong)} packets missed their cached connection under churn")
            self.assertTrue(wait_settled(sim))
            self.assertEqual(sim.active_conn_count, total + churned["added"] - churned["closed"])


# ================================================================================================
# Teardown callouts racing verdicts and traffic
# ================================================================================================


class TeardownRaceTests(unittest.TestCase):
    ROUNDS = scale(6, 60)

    def test_endpoint_close_races_the_verdict(self):
        """The application gives up on a connection (closes the socket, WFP calls endpoint
        closure) at the moment the agent's verdict for its pended connect arrives. Whatever the
        order: the pended packet is released exactly once, the connection ends exactly once (one
        connection_end event), the verdict is stored on the ended connection, and no connection
        stays active. ale_callouts.rs endpoint_closure_v4/v6 (end_connection under the port's
        read lock) against device.rs `Verdict` (update_connection, reinject)."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            released = Counter()
            for direction in ("outbound", "inbound"):
                for family, v6 in FAMILIES:
                    for _ in range(self.ROUNDS):
                        flows = [new_flow("udp", v6) for _ in range(6)]
                        barriers = {flow: recorder.pair(flow, 1) for flow in flows}
                        for flow in flows:
                            self.assertEqual(outcome_name(ale(sim, direction, flow)), "absorb")

                        def closer(flow: Flow):
                            def run() -> None:
                                barriers[flow].wait(JOIN_TIMEOUT)
                                sim.endpoint_close(flow, pid=4242)

                            return run

                        run_threads(closer(f) for f in flows)
                        self.assertTrue(wait_settled(sim), "a pended packet was lost to the closure")
                        wait_for(lambda: all(recorder.ends(f) for f in flows))
                        for flow in flows:
                            where = f"{direction} {family} {flow!r}"
                            self.assertEqual(len(recorder.ends(flow)), 1, f"{where}: the connection must end once")
                            self.assertEqual(
                                sim.verdict_for(flow),
                                Verdict.PERMANENT_ACCEPT,
                                f"{where}: the verdict must be stored even on the ended connection",
                            )
                        released[direction] += len(flows)
            self.assertEqual(injects.wait_count(released["outbound"], transport=True, inbound=False), released["outbound"])
            self.assertEqual(injects.wait_count(released["inbound"], transport=True, inbound=True), released["inbound"])
            self.assertEqual(sim.active_conn_count, 0, "every connection was closed")

    def test_endpoint_close_races_data_packets(self):
        """Data keeps flowing on other CPUs while the connection is closed (packets already in
        the stack when the socket closes). An ended connection keeps its cached verdict, so every
        packet still gets PERMANENT_ACCEPT; the connection ends exactly once, and its end event
        cannot report more packets than were sent."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        with attached(recorder) as (sim, _agent):
            for family, v6 in FAMILIES:
                for protocol in ("tcp", "udp"):
                    flows = [new_flow(protocol, v6) for _ in range(self.ROUNDS)]
                    connect_and_settle(self, sim, flows)
                    for flow in flows:
                        packets = 30

                        def sender(flow=flow):
                            return [outcome_name(sim.packet(flow, "outbound", PAYLOAD)) for _ in range(packets)]

                        def closer(flow=flow):
                            time.sleep(0.0005)
                            sim.endpoint_close(flow, pid=4242)
                            return []

                        results = race([sender, sender, closer])
                        outcomes = Counter(o for result in results for o in result)
                        self.assertEqual(set(outcomes), {"permit"}, f"{flow!r}: {outcomes}")
                    wait_for(lambda: all(recorder.ends(f) for f in flows))
                    for flow in flows:
                        ends = recorder.ends(flow)
                        self.assertEqual(len(ends), 1, f"{flow!r}: must end exactly once")
                        self.assertLessEqual(ends[0].tx_packets, 2 * packets, f"{flow!r}: counted packets never sent")
            self.assertEqual(sim.active_conn_count, 0)

    def test_resource_release_races_verdicts_and_packets(self):
        """The local port is released (ALE resource release ends every connection on it) while
        some of its connections are still waiting for the agent and others carry data. The
        release, the agent's verdicts and the data packets run at once. Every connection on the
        port ends exactly once, pended packets are released exactly once with the agent's
        verdict stored, and data packets keep their decided connection's verdict."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            released = 0
            for family, v6 in FAMILIES:
                for round_ in range(self.ROUNDS):
                    port = 41000 + round_ + (500 if v6 else 0)
                    decided = [new_flow("udp", v6, local_port=port) for _ in range(4)]
                    connect_and_settle(self, sim, decided)
                    pending = [new_flow("udp", v6, local_port=port) for _ in range(4)]
                    racers = 1 + len(decided)
                    barrier = recorder.pair(pending[0], racers)
                    for flow in pending:
                        self.assertEqual(outcome_name(ale(sim, "outbound", flow)), "absorb")

                    def release():
                        barrier.wait(JOIN_TIMEOUT)
                        sim.resource_release("udp", port, v6=v6)
                        return []

                    def sender(flow: Flow):
                        def run() -> list[str]:
                            barrier.wait(JOIN_TIMEOUT)
                            return [outcome_name(sim.packet(flow, "outbound", PAYLOAD)) for _ in range(10)]

                        return run

                    results = run_threads([release] + [sender(f) for f in decided])
                    outcomes = Counter(o for result in results for o in result)
                    self.assertEqual(set(outcomes), {"permit"}, f"port {port}: {outcomes}")
                    self.assertTrue(wait_settled(sim))
                    released += len(decided) + len(pending)
                    everyone = decided + pending
                    wait_for(lambda: all(recorder.ends(f) for f in everyone))
                    for flow in everyone:
                        self.assertEqual(len(recorder.ends(flow)), 1, f"{family} {flow!r}: must end exactly once")
                        self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT, f"{flow!r}")
            self.assertEqual(
                injects.wait_count(released, transport=True, inbound=False), released, "each connect released once"
            )
            self.assertEqual(sim.active_conn_count, 0, "the releases must have ended every connection")

    # ZF-06 (docs/sim-findings.md)
    @unittest.expectedFailure  # FINDING: endpoint closure reports an already-ended connection again
    def test_resource_release_and_endpoint_close_end_a_connection_once(self):
        """A socket closes: WFP calls endpoint closure for its connection and resource release
        for its port, in either order, possibly on two CPUs at once. The agent must hear exactly
        one connection_end per connection: two make it account the connection twice.
        `end_all_on_port` skips connections that have ended, but `end_connection`
        (connection_cache.rs, endpoint closure) does not check `has_ended` and sends another end
        event for a connection the release already ended; run concurrently, both can also see it
        active. Checked for release-then-close, close-then-release and the two racing.

        Classification: questionable behaviour needing a decision (duplicate end events). Remove
        the expectedFailure once endpoint closure ends a connection only once."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        duplicates = Counter()
        with attached(recorder) as (sim, _agent):
            for order in ("release-then-close", "close-then-release", "race"):
                for round_ in range(self.ROUNDS):
                    port = 45000 + round_ + {"release-then-close": 0, "close-then-release": 200, "race": 400}[order]
                    flows = [new_flow("tcp", False, local_port=port) for _ in range(4)]
                    connect_and_settle(self, sim, flows)
                    closes = [lambda f=f: sim.endpoint_close(f, pid=4242) for f in flows]
                    release = lambda: sim.resource_release("tcp", port)  # noqa: E731
                    if order == "release-then-close":
                        release()
                        for close in closes:
                            close()
                    elif order == "close-then-release":
                        for close in closes:
                            close()
                        release()
                    else:
                        race([release] + closes)
                    wait_for(lambda: all(recorder.ends(f) for f in flows))
                    time.sleep(0.05)
                    for flow in flows:
                        if len(recorder.ends(flow)) != 1:
                            duplicates[order] += 1
        self.assertEqual(
            dict(duplicates), {}, "connections reported ended more than once (per order of the two callouts)"
        )


# ================================================================================================
# Commands while traffic flows
# ================================================================================================


class CommandsUnderTrafficTests(unittest.TestCase):
    def test_clear_cache_during_traffic(self):
        """The agent clears the connection cache (ClearCache: its rules changed) again and again
        while new connections are authorized and data flows on several CPUs. ClearCache empties
        every port under its write lock and resets the filters through the same queue as the
        reauthorizations (`reset_filters_and_inject(None)`). Packets may lose their connection at
        any moment (outbound data without a connection is absorbed, inbound data goes on to ALE),
        but nothing may be lost: every pended connect and accept is released exactly once, every
        pended copy answered once, nothing stays in the packet cache or the filter-reset queue,
        and a final ClearCache leaves no connection."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        per_thread = scale(60, 600)
        done = threading.Event()
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)

            def traffic(seed: int):
                def run() -> Counter:
                    rng = random.Random(seed)
                    seen: Counter = Counter()
                    mine: list[tuple[str, Flow]] = []
                    for i in range(per_thread):
                        v6 = rng.random() < 0.5
                        direction = "inbound" if i % 3 == 2 else "outbound"
                        flow = new_flow("udp" if direction == "outbound" else rng.choice(["udp", "tcp"]), v6)
                        seen[(direction, "ale", outcome_name(ale(sim, direction, flow)))] += 1
                        mine.append((direction, flow))
                        d, old = rng.choice(mine)
                        seen[(d, "data", outcome_name(sim.packet(old, d, PAYLOAD)))] += 1
                    return seen

                return run

            def clearer():
                clears = 0
                while not done.is_set():
                    sim.send(CLEAR_CACHE)
                    clears += 1
                    time.sleep(0.002)
                return Counter(clears=clears)

            clear_thread = threading.Thread(target=lambda: results.append(clearer()), daemon=True)
            results: list[Counter] = []
            clear_thread.start()
            try:
                totals = sum(race(traffic(s) for s in range(THREADS)), Counter())
            finally:
                done.set()
                clear_thread.join(JOIN_TIMEOUT)
            self.assertFalse(clear_thread.is_alive(), "ClearCache deadlocked")
            self.assertGreater(results[0]["clears"], 5, "the clears did not overlap the traffic")
            self.assertTrue(wait_settled(sim), f"{sim.packet_cache_len} packets left pended")

            ale_outcomes = {k: v for k, v in totals.items() if k[1] == "ale"}
            self.assertEqual(
                {k[2] for k in ale_outcomes}, {"absorb"}, f"every new flow must pend: {ale_outcomes}"
            )
            data = {(k[0], k[2]) for k in totals if k[1] == "data"}
            allowed = {("outbound", "permit"), ("outbound", "absorb"), ("inbound", "permit"), ("inbound", "absorb")}
            self.assertTrue(data <= allowed, f"unexpected data outcomes: {data - allowed}")

            connects = totals[("outbound", "ale", "absorb")]
            accepts = totals[("inbound", "ale", "absorb")]
            copies = len(recorder.pended()) - connects - accepts
            self.assertEqual(injects.wait_count(connects, transport=True, inbound=False), connects)
            self.assertEqual(injects.wait_count(accepts, transport=True, inbound=True), accepts)
            self.assertEqual(injects.wait_count(copies, transport=False), copies, "accepted copies injected once")

            sim.send(CLEAR_CACHE)
            self.assertEqual(sim.active_conn_count, 0, "ClearCache must leave no connection")
            stats = mem_stats(sim)
            self.assertEqual(
                (stats["active"], stats["ended"], stats["packet_cache"], stats["filter_reset_queue"]),
                (0, 0, 0, 0),
                f"MemStats after the final ClearCache: {stats}",
            )
            self.assertEqual(set(recorder.verdicts_sent.values()) - {1}, set())
            self.assertEqual(invalid_id_lines(logs_after(sim)), [], "a verdict lost its packet")

    def test_clear_cache_races_redirect_verdicts(self):
        """The agent redirects DNS queries to its own resolver (REDIRECT_NAME_SERVER) while a
        ClearCache runs at the same moment. The verdict path looks the connection up for its
        redirect info after storing the verdict (`update_connection`); if ClearCache removed the
        connection first there is nothing to redirect to, and the driver must still release the
        pended connect (blocked: "no redirect info") rather than drop it. Either way each pended
        query is released exactly once, nothing stays pended, and the cache holds the redirect
        or nothing."""
        recorder = Recorder(lambda event: Verdict.REDIRECT_NAME_SERVER)
        rounds = scale(15, 150)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            released = 0
            outcomes = Counter()
            for family, v6 in FAMILIES:
                for _ in range(rounds):
                    flows = [new_flow("udp", v6, remote_port=53) for _ in range(4)]
                    barriers = {flow: recorder.pair(flow, 1) for flow in flows}
                    for flow in flows:
                        self.assertEqual(outcome_name(ale(sim, "outbound", flow)), "absorb")

                    def clear(flow: Flow):
                        def run() -> None:
                            barriers[flow].wait(JOIN_TIMEOUT)
                            sim.send(CLEAR_CACHE)

                        return run

                    run_threads(clear(f) for f in flows)
                    self.assertTrue(wait_settled(sim), "a redirected query was left pended")
                    released += len(flows)
                    for flow in flows:
                        verdict = sim.verdict_for(flow)
                        outcomes[str(verdict)] += 1
                        self.assertIn(verdict, (None, Verdict.REDIRECT_NAME_SERVER), f"{family} {flow!r}")
            self.assertEqual(
                injects.wait_count(released, transport=True, inbound=False),
                released,
                f"each pended query must be released exactly once (cache after: {dict(outcomes)})",
            )
            self.assertEqual(invalid_id_lines(logs_after(sim)), [])

    def test_update_commands_flip_verdicts_during_traffic(self):
        """The agent re-decides established connections (UpdateV4 / UpdateV6, e.g. the user
        toggles a rule) many times while their packets are classified on other CPUs. Every
        packet must get either the old or the new permanent action, never anything else (a torn
        or missing connection); once the last update was applied, verdict_for and the next
        packet follow it. TCP/UDP, IPv4/IPv6, outbound and inbound."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        flips = scale(40, 400)
        with attached(recorder) as (sim, _agent):
            flows = []
            for family, v6 in FAMILIES:
                for protocol in ("tcp", "udp"):
                    for direction in ("outbound", "inbound"):
                        for _ in range(2):
                            flows.append((direction, new_flow(protocol, v6)))
            for direction, flow in flows:
                self.assertEqual(outcome_name(ale(sim, direction, flow)), "absorb")
            self.assertTrue(wait_settled(sim))
            stop = threading.Event()

            def traffic():
                seen = Counter()
                while not stop.is_set():
                    for direction, flow in flows:
                        seen[outcome_name(sim.packet(flow, direction, PAYLOAD))] += 1
                return seen

            def flipper():
                try:
                    for i in range(flips):
                        verdict = Verdict.PERMANENT_BLOCK if i % 2 == 0 else Verdict.PERMANENT_ACCEPT
                        for _, flow in flows:
                            sim.send(update_command(flow, verdict))
                    for _, flow in flows:
                        sim.send(update_command(flow, Verdict.PERMANENT_BLOCK))
                finally:
                    stop.set()
                return Counter()

            seen = sum(race([traffic] * (THREADS - 1) + [flipper]), Counter())
            self.assertTrue(set(seen) <= {"permit", "block"}, f"packets got actions no verdict gives: {seen}")
            self.assertEqual(len(seen), 2, f"the flips did not overlap the traffic: {seen}")
            for direction, flow in flows:
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_BLOCK, f"{flow!r}: last update lost")
                self.assertEqual(outcome_name(sim.packet(flow, direction, PAYLOAD)), "block", f"{flow!r}")
            self.assertEqual(sim.packet_cache_len, 0)

    def test_get_connections_update_cursor_during_traffic(self):
        """The agent polls GetConnectionsUpdate with the cursor of the previous answer (the
        update_end timestamp) while traffic flows on other CPUs. The driver takes the cursor's
        time before walking the cache and compares inclusively, so a packet that lands while the
        walk runs is reported again next time rather than missed. Checked: every packet that
        completed between the sending of request k-1 and request k shows its connection in
        answer k-1 or k; ended connections are never reported; counters never go backwards."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        rounds = scale(25, 200)
        with attached(recorder) as (sim, _agent):
            live = [new_flow(p, v6) for p in ("tcp", "udp") for _, v6 in FAMILIES for _ in range(6)]
            ended = [new_flow("udp", False) for _ in range(4)]
            connect_and_settle(self, sim, live + ended)
            for flow in ended:
                sim.endpoint_close(flow, pid=4242)
            drain_events(sim, quiet=0.2)
            stop = threading.Event()
            # (call started, call returned, flow): the driver stamped the connection in between.
            touches: list[list[tuple[float, float, Flow]]] = [[] for _ in range(THREADS - 1)]

            def traffic(index: int):
                def run() -> None:
                    rng = random.Random(index)
                    mine = touches[index]
                    while not stop.is_set():
                        flow = rng.choice(live + ended)
                        started = time.perf_counter()
                        sim.packet(flow, rng.choice(["outbound", "inbound"]), PAYLOAD)
                        mine.append((started, time.perf_counter(), flow))
                        if rng.random() < 0.02:
                            time.sleep(0.001)

                return run

            answers: list[tuple[float, dict]] = []

            def poller() -> None:
                cursor = 0
                try:
                    for _ in range(rounds):
                        mark = time.perf_counter()
                        sim.send(struct.pack("<BQ", 5, cursor))
                        reported: dict = {}
                        while True:
                            event = sim.next_event(timeout=10)
                            if event is None:
                                raise AssertionError("no update_end for GetConnectionsUpdate")
                            if event.kind == "connection_update":
                                reported[event.flow] = event
                            elif event.kind == "update_end":
                                cursor = event.timestamp
                                break
                        answers.append((mark, reported))
                        time.sleep(0.005)
                finally:
                    stop.set()

            race([traffic(i) for i in range(THREADS - 1)] + [poller])

            leaked = {f for _, reported in answers for f in reported if f in ended}
            self.assertEqual(leaked, set(), "ended connections were reported in a connections update")
            marks = [mark for mark, _ in answers]
            missed = []
            checked = 0
            for flow_touches in touches:
                for started, returned, flow in flow_touches:
                    if flow in ended or started < marks[0] or returned >= marks[-1]:
                        continue
                    # The request sent last before the call started (k-1) and the first one sent
                    # after it returned (k): the touch is in one of their answers if the two are
                    # neighbours; a call that spanned a whole request is not checked.
                    k = next(i for i in range(1, len(marks)) if returned < marks[i])
                    if marks[k - 1] > started:
                        continue
                    checked += 1
                    if flow not in answers[k - 1][1] and flow not in answers[k][1]:
                        missed.append((k, flow))
            self.assertGreater(checked, 100, "too few packets fell between two requests to check anything")
            self.assertEqual(missed[:10], [], f"{len(missed)} packets' connections were missed by the cursor")
            last: dict = {}
            for _, reported in answers:
                for flow, event in reported.items():
                    counters = (event.rx_packets, event.tx_packets, event.rx_bytes, event.tx_bytes)
                    if flow in last:
                        self.assertTrue(
                            all(a >= b for a, b in zip(counters, last[flow])),
                            f"{flow!r}: counters went backwards {last[flow]} -> {counters}",
                        )
                    last[flow] = counters

    def test_clean_ended_connections_during_churn(self):
        """CleanEndedConnections (the agent's periodic cleanup) runs again and again while other
        CPUs open, use and close connections on the same ports. It takes each port's write lock
        and evicts connections that ended over a minute ago or saw no traffic for their
        protocol's stale window (UDP 5 min, TCP 2 h 4 min): nothing in this test is that old, so it must evict nothing, send no end events of its own,
        and leave every connection with its verdict. The ended / active counts must match what
        the threads did."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        per_thread = scale(60, 600)
        with attached(recorder) as (sim, _agent):
            done = threading.Event()

            def churn(seed: int):
                def run() -> tuple[list[Flow], list[Flow]]:
                    rng = random.Random(seed)
                    opened, closed = [], []
                    for _ in range(per_thread):
                        flow = new_flow(rng.choice(["tcp", "udp"]), rng.random() < 0.5, local_port=30000 + rng.randrange(4))
                        sim.ale_connect(flow, pid=1, payload=PAYLOAD)
                        sim.packet(flow, "outbound", PAYLOAD)
                        opened.append(flow)
                        if rng.random() < 0.5:
                            sim.endpoint_close(flow, pid=1)
                            closed.append(flow)
                    return opened, closed

                return run

            def cleaner():
                count = 0
                while not done.is_set():
                    sim.send(CLEAN_ENDED_CONNECTIONS)
                    count += 1
                return count

            cleans: list[int] = []
            thread = threading.Thread(target=lambda: cleans.append(cleaner()), daemon=True)
            thread.start()
            try:
                results = race(churn(s) for s in range(THREADS))
            finally:
                done.set()
                thread.join(JOIN_TIMEOUT)
            self.assertFalse(thread.is_alive(), "CleanEndedConnections deadlocked")
            self.assertTrue(wait_settled(sim))
            opened = [f for o, _ in results for f in o]
            closed = [f for _, c in results for f in c]
            missing = [f for f in opened if sim.verdict_for(f) is None]
            self.assertEqual(missing[:5], [], f"{len(missing)} young connections were evicted")
            stats = mem_stats(sim) if len(opened) < 900 else None
            self.assertEqual(sim.active_conn_count, len(opened) - len(closed))
            if stats:
                self.assertEqual((stats["active"], stats["ended"]), (len(opened) - len(closed), len(closed)), stats)
            wait_for(lambda: len(recorder.ends()) >= len(closed))
            self.assertEqual(len(recorder.ends()), len(closed), "the cleanup sent end events for young connections")
            self.assertGreater(cleans[0], 3, "the cleanups did not overlap the churn")

    def test_memory_stats_and_logs_during_traffic(self):
        """PrintMemoryStats walks the whole cache and logs a line per connection while holding
        each port's read lock, and GetLogs flushes the logger, both while callouts on other CPUs
        add connections, log errors and pend packets. No deadlock (the logger is never taken
        while holding a port lock and the other way round), and once the traffic stopped the
        MemStats line agrees with the driver's state."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        with attached(recorder) as (sim, _agent):
            done = threading.Event()

            def traffic(seed: int):
                def run() -> int:
                    rng = random.Random(seed)
                    count = 0
                    for _ in range(scale(40, 400)):
                        flow = new_flow(rng.choice(["tcp", "udp"]), rng.random() < 0.5)
                        sim.ale_connect(flow, pid=1, payload=PAYLOAD)
                        sim.packet(flow, "outbound", PAYLOAD)
                        count += 1
                    return count

                return run

            def stats():
                runs = 0
                while not done.is_set():
                    sim.send(PRINT_MEMORY_STATS)
                    sim.send(GET_LOGS)
                    runs += 1
                return runs

            runs: list[int] = []
            thread = threading.Thread(target=lambda: runs.append(stats()), daemon=True)
            thread.start()
            try:
                opened = sum(race(traffic(s) for s in range(THREADS)))
            finally:
                done.set()
                thread.join(JOIN_TIMEOUT)
            self.assertFalse(thread.is_alive(), "PrintMemoryStats / GetLogs deadlocked")
            self.assertTrue(wait_settled(sim))
            final = mem_stats(sim)
            self.assertEqual(
                (final["active"], final["packet_cache"]),
                (sim.active_conn_count, sim.packet_cache_len),
                f"MemStats disagrees with the driver's state: {final}",
            )
            self.assertEqual(final["active"], opened)
            self.assertGreater(runs[0], 3)


# ================================================================================================
# The clock: maintenance expiry and cache eviction (each in a process of its own)
# ================================================================================================

TIMEOUT_MS = 30_000  # PACKET_VERDICT_TIMEOUT_MS, device.rs (pended ALE packets only)
UDP_STALE_MS = 5 * 60_000  # UDP_STALE_MS, connection_cache.rs
TCP_STALE_MS = (2 * 60 + 4) * 60_000  # TCP_STALE_MS, connection_cache.rs


def scenario_late_verdicts_race_expiry(count: int) -> dict:
    """Runs in its own process (it moves the clock). `count` UDP flows pend at the ALE layer, half
    of them connects and half accepts (IPv4 and IPv6), and nobody answers; the clock jumps past the
    verdict timeout; then verdicts for half of each direction and UpdateV4/V6 for the other half are
    written over ~1.5 s while the maintenance thread (once a second) expires whatever is still
    pended. Both directions, as the expiry treats them differently: it leaves an outbound connection
    undecided and fails an inbound one (`Device::resolve_unanswered`)."""
    recorder = Recorder(never_answer)
    with attached(recorder) as (sim, _agent):
        injects = Injects(sim)
        flows = {d: [new_flow("udp", i % 2 == 1) for i in range(count // 2)] for d in ("outbound", "inbound")}
        for direction, part in flows.items():
            for flow in part:
                assert outcome_name(ale(sim, direction, flow)) == "absorb", f"the {direction} flow did not pend"
        total = sum(len(part) for part in flows.values())
        assert wait_for(lambda: len(recorder.pended()) == total), "events missing"
        ids = {e.flow: e.id for e in recorder.pended()}
        by_verdict = {d: part[0::2] for d, part in flows.items()}
        by_update = {d: part[1::2] for d, part in flows.items()}
        sim.advance_clock(TIMEOUT_MS + 1_000)

        def verdicts(part: list[Flow]):
            def run() -> None:
                for flow in part:
                    sim.send(verdict_command(ids[flow], Verdict.PERMANENT_ACCEPT))
                    time.sleep(SPREAD / len(part))

            return run

        def updates() -> None:
            part = by_update["outbound"] + by_update["inbound"]
            for flow in part:
                sim.send(update_command(flow, Verdict.PERMANENT_BLOCK))
                time.sleep(SPREAD / len(part))

        # Spread over 1.6 s, so the maintenance pass (once a second) falls in the middle.
        SPREAD = 1.6
        run_threads([verdicts(by_verdict["outbound"]), verdicts(by_verdict["inbound"]), updates])
        settled = wait_settled(sim, timeout=5)
        for direction, part in flows.items():
            injects.wait_count(len(part), transport=True, inbound=direction == "inbound")
        time.sleep(0.3)
        lines = logs_after(sim, PRINT_MEMORY_STATS)
        return {
            "settled": settled,
            "released": {d: injects.count(transport=True, inbound=d == "inbound") for d in flows},
            "verdict_flows": {d: Counter(str(sim.verdict_for(f)) for f in part) for d, part in by_verdict.items()},
            "update_flows": {d: Counter(str(sim.verdict_for(f)) for f in part) for d, part in by_update.items()},
            "sizes": {d: [len(by_verdict[d]), len(by_update[d])] for d in flows},
            "invalid_id_lines": len(invalid_id_lines(lines)),
            "stats": parse_mem_stats(lines),
        }


def scenario_clean_ended_under_traffic() -> dict:
    """Own process. Connections that ended over a minute ago are removed by CleanEndedConnections
    while other threads send data on live connections and open / close new ones."""
    recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
    with attached(recorder) as (sim, _agent):
        old_ended = [new_flow(p, v6, local_port=31000 + i % 3) for i, (p, v6) in enumerate([("tcp", False), ("udp", True)] * 15)]
        old_live = [new_flow(p, v6, local_port=31000 + i % 3) for i, (p, v6) in enumerate([("udp", False), ("tcp", True)] * 15)]
        for flow in old_ended + old_live:
            sim.ale_connect(flow, pid=1, payload=PAYLOAD)
        assert wait_settled(sim)
        for flow in old_ended:
            sim.endpoint_close(flow, pid=1)
        sim.advance_clock(61_000)
        done = threading.Event()

        def traffic(seed: int):
            def run() -> tuple[list, list]:
                rng = random.Random(seed)
                opened, closed = [], []
                while not done.is_set():
                    sim.packet(rng.choice(old_live), "outbound", PAYLOAD)
                    # Bounded: PrintMemoryStats logs a line per connection into a 1024-line ring,
                    # and the summary line must survive for the check below.
                    if len(opened) < 60:
                        flow = new_flow("udp", rng.random() < 0.5, local_port=31000 + rng.randrange(3))
                        sim.ale_connect(flow, pid=1, payload=PAYLOAD)
                        opened.append(str(flow))
                        if rng.random() < 0.5:
                            sim.endpoint_close(flow, pid=1)
                            closed.append(str(flow))
                return opened, closed

            return run

        def cleaner():
            try:
                for _ in range(30):
                    sim.send(CLEAN_ENDED_CONNECTIONS)
                    time.sleep(0.005)
            finally:
                done.set()
            return [], []

        results = race([traffic(s) for s in range(4)] + [cleaner])
        assert wait_settled(sim)
        opened = sum(len(o) for o, _ in results)
        closed = sum(len(c) for _, c in results)
        return {
            "old_ended_left": sum(sim.verdict_for(f) is not None for f in old_ended),
            "old_live_verdicts": Counter(str(sim.verdict_for(f)) for f in old_live),
            "active": sim.active_conn_count,
            "expected_active": len(old_live) + opened - closed,
            "stats": mem_stats(sim),
            "expected_ended": closed,
        }


def scenario_stale_eviction_under_traffic() -> dict:
    """Own process. A connection that saw no traffic for its protocol's stale window (UDP 5 min,
    TCP 2 h 4 min) is stale and CleanEndedConnections evicts it with an end event; connections that
    keep carrying packets on other threads while it runs must stay. Two rounds: the clock first
    moves past the UDP window only (the idle UDP flows go, the idle TCP ones stay), then past the
    TCP window (the idle TCP ones go too)."""
    recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
    with attached(recorder) as (sim, _agent):
        flows = [new_flow(p, v6, local_port=32000 + i % 4) for i, (p, v6) in enumerate([("tcp", False), ("udp", False), ("tcp", True), ("udp", True)] * 10)]
        for flow in flows:
            sim.ale_connect(flow, pid=1, payload=PAYLOAD)
        assert wait_settled(sim)
        # Every kind (TCP / UDP, IPv4 / IPv6) is among both the busy and the idle ones.
        busy = [f for i, f in enumerate(flows) if i // 4 % 2 == 0]
        idle = [f for i, f in enumerate(flows) if i // 4 % 2 == 1]
        idle_udp = [f for f in idle if f.protocol == 17]
        idle_tcp = [f for f in idle if f.protocol == 6]

        def round_under_traffic(advance_ms: int) -> None:
            sim.advance_clock(advance_ms)
            # The busy ones carry a packet before the first cleanup, so none of them is stale.
            for flow in busy:
                sim.packet(flow, "outbound", PAYLOAD)
            done = threading.Event()

            def traffic(seed: int):
                def run() -> None:
                    rng = random.Random(seed)
                    while not done.is_set():
                        sim.packet(rng.choice(busy), rng.choice(["outbound", "inbound"]), PAYLOAD)

                return run

            def cleaner() -> None:
                try:
                    for _ in range(20):
                        sim.send(CLEAN_ENDED_CONNECTIONS)
                        time.sleep(0.005)
                finally:
                    done.set()

            race([traffic(s) for s in range(4)] + [cleaner])

        def left(part: list[Flow]) -> int:
            return sum(sim.verdict_for(f) is not None for f in part)

        round_under_traffic(UDP_STALE_MS + 1_000)
        wait_for(lambda: len(recorder.ends()) >= len(idle_udp), timeout=3)
        time.sleep(0.2)
        # Not `verdict_for` on the idle TCP ones: it looks them up like a classify does
        # (`ConnectionCache::get_verdict`), which refreshes their last-accessed time.
        first = {
            "idle_udp_left": left(idle_udp),
            "active": sim.active_conn_count,
            "ended": sorted(str(e.flow) for e in recorder.ends()),
        }
        # Counted from their connect, the idle TCP ones are now past their window (by the second
        # the first round moved beyond the UDP one, plus the real time since).
        round_under_traffic(TCP_STALE_MS - UDP_STALE_MS)
        wait_for(lambda: len(recorder.ends()) >= len(idle), timeout=3)
        time.sleep(0.2)
        ends = Counter(str(e.flow) for e in recorder.ends())
        return {
            "first": first,
            "idle_udp": sorted(str(f) for f in idle_udp),
            "flows": len(flows),
            "idle_left": left(idle),
            "busy_left": sum(sim.verdict_for(f) == Verdict.PERMANENT_ACCEPT for f in busy),
            "idle_end_counts": sorted(ends[str(f)] for f in idle),
            "busy_ends": sum(ends[str(f)] for f in busy),
            "count": len(idle),
        }


def scenario_split_event_after_expiry() -> dict:
    """Own process. The agent stalls (busy for over 30 s) with its pipe full, so the event pump
    is stuck in the middle of the driver's event stream: the last read ended inside a big event
    whose rest the driver keeps for the next read (PendingEvent). Meanwhile the maintenance
    thread expires every pended packet. Then the agent reads on. Each connection event's payload
    is read from the packet cache when it is serialized; for an expired packet it is sent as
    zeros. The question is the event that was cut in two: its first part carried the real
    payload, its rest comes after the packet is gone. The packets are pended UDP connects: only
    ALE-layer packets expire (a packet-layer copy waits for its verdict however long it takes)."""
    # The agent stalls twice: on its first event (the pipe fills, the pump blocks on a write) and
    # on its fourth. In between it reads a few chunks, and for each the pump reads the driver's
    # queue again, now holding a second batch: those reads fill the pump's 4 KiB buffer, so the
    # last one ends inside an event, and the pump blocks again with that event's rest still in
    # the driver.
    gates = {1: threading.Event(), 4: threading.Event()}
    reached = {n: threading.Event() for n in gates}
    seen_by_agent = [0]
    # A frame of 6096 bytes (5 header + 35 fields + 8 UDP + 6048; an ALE event's payload starts at
    # the transport header): counted from an event boundary, the n-th full 4 KiB read ends
    # 96 * (n // 3) + (4096, 2096, 96)[n % 3] bytes into an event, always past its 40 bytes of
    # header, so a read that fills up always ends in a payload.
    batch, size = 24, 6048
    count = 2 * batch
    body = bytes((i * 7 + 1) % 255 + 1 for i in range(size))  # no zero byte

    def stall(event):
        if event.kind == "connection":
            seen_by_agent[0] += 1
            n = seen_by_agent[0]
            if n in gates:
                reached[n].set()
                gates[n].wait(60)
        return None

    def send_batch() -> None:
        for _ in range(batch):
            assert outcome_name(ale(sim, "outbound", new_flow("udp", False), payload=body)) == "absorb"

    with attached(stall) as (sim, _agent):
        send_batch()
        assert reached[1].wait(10), "the agent never got an event"
        time.sleep(0.5)  # the pump fills the pipe and blocks
        send_batch()
        time.sleep(0.3)
        gates[1].set()
        assert reached[4].wait(10), "the agent did not read on"
        time.sleep(0.5)  # the pump blocks again, inside an event
        sim.advance_clock(TIMEOUT_MS + 1_000)
        assert wait_for(lambda: sim.packet_cache_len == 0, timeout=5), "the packets did not expire"
        gates[4].set()
        seen = []
        while len(seen) < count:
            event = sim.next_event(timeout=10)
            if event is None:
                break
            if event.kind == "connection":
                seen.append(event)
        kinds = Counter()
        for event in seen:
            data = event.payload[8:]
            if data == body:
                kinds["whole"] += 1
            elif not any(data):
                kinds["zeros"] += 1
            else:
                kinds["torn"] += 1
        return {"events": len(seen), "kinds": kinds}


class ClockRaceTests(unittest.TestCase):
    def test_late_verdicts_race_expiry(self):
        """An agent that was stuck for over 30 s catches up: its verdicts (and rule updates) for
        connects and accepts that have waited the full PACKET_VERDICT_TIMEOUT_MS reach the driver
        while the maintenance thread expires them. Each pended packet goes to exactly one of them:
        either the verdict pops it (the verdict is cached) or the expiry does, and the late verdict
        finds no packet ("Verdict invalid id") and changes nothing. An expired connect stays
        UNDECIDED (its next packets would be held at the packet layer for a new verdict); an
        expired accept is FAILED. It is released exactly once either way. An update is never
        lost: the expiry leaves an outbound connection's verdict alone and fails an inbound one
        only while it is still undecided, and an update after the expiry overrides FAILED, so the
        updated flows of both directions always end PERMANENT_BLOCK. MemStats' expired count
        matches the expiries (updates pop nothing, so every updated flow expired)."""
        count = scale(200, 400)
        r = run_isolated("scenario_late_verdicts_race_expiry", count)
        self.assertTrue(r["settled"], f"packets were left pended: {r}")
        self.assertEqual(r["stats"]["packet_cache"], 0, r)
        # What an expired packet of each direction leaves its connection with.
        expired_verdict = {"outbound": Verdict.UNDECIDED, "inbound": Verdict.FAILED}
        late = {}
        for direction, (verdicts, updates) in r["sizes"].items():
            self.assertEqual(
                r["released"][direction], verdicts + updates, f"every {direction} flow must be released exactly once: {r}"
            )
            accepted = r["verdict_flows"][direction].get(str(Verdict.PERMANENT_ACCEPT), 0)
            late[direction] = r["verdict_flows"][direction].get(str(expired_verdict[direction]), 0)
            self.assertEqual(
                accepted + late[direction], verdicts, f"a {direction} verdict flow ended neither accepted nor expired: {r}"
            )
            # The verdicts are spread over 1.6 s and a maintenance pass runs every second, so at
            # least the last ones come too late. (Usually the first ones are in time; not asserted,
            # since a pass right after the clock moved expires everything.)
            self.assertGreater(late[direction], 0, f"no {direction} verdict raced the expiry: {r}")
            self.assertEqual(
                r["update_flows"][direction], {str(Verdict.PERMANENT_BLOCK): updates}, f"a {direction} update was lost: {r}"
            )
        updated = sum(updates for _, updates in r["sizes"].values())
        self.assertEqual(r["invalid_id_lines"], sum(late.values()), f"each late verdict must find no packet, no other: {r}")
        self.assertEqual(r["stats"]["expired"], sum(late.values()) + updated, f"expired count: {r}")

    def test_clean_ended_connections_under_traffic(self):
        """A minute after they ended, connections are removed by CleanEndedConnections, here
        while four threads send data on live connections and open and close new ones on the
        same ports. The old ended ones are gone, every live one keeps its verdict (61 s is well
        inside the UDP and TCP stale windows), the ones that ended after the clock moved are kept,
        and the counts agree with MemStats."""
        r = run_isolated("scenario_clean_ended_under_traffic")
        self.assertEqual(r["old_ended_left"], 0, f"connections ended over a minute ago were kept: {r}")
        self.assertEqual(r["old_live_verdicts"], {str(Verdict.PERMANENT_ACCEPT): 30}, f"live ones lost: {r}")
        self.assertEqual(r["active"], r["expected_active"], r)
        self.assertEqual((r["stats"]["active"], r["stats"]["ended"]), (r["expected_active"], r["expected_ended"]), r)

    def test_stale_eviction_under_traffic(self):
        """Connections without traffic for their protocol's stale window (UDP 5 min, TCP 2 h 4 min)
        are evicted (with an end event, so the agent hears of it), here while other threads keep
        the busy ones' packets flowing. Past the UDP window only the idle UDP flows go; past the
        TCP window the idle TCP ones go too. Each idle one is evicted exactly once with exactly
        one end event; no busy one is touched."""
        r = run_isolated("scenario_stale_eviction_under_traffic")
        self.assertEqual(
            r["first"],
            {"idle_udp_left": 0, "active": r["flows"] - len(r["idle_udp"]), "ended": r["idle_udp"]},
            f"past the UDP window, exactly the idle UDP flows must be evicted: {r}",
        )
        self.assertEqual(r["idle_left"], 0, f"stale connections were kept: {r}")
        self.assertEqual(r["idle_end_counts"], [1] * r["count"], f"each eviction must send one end event: {r}")
        self.assertEqual(r["busy_left"], r["count"], f"busy connections were evicted: {r}")
        self.assertEqual(r["busy_ends"], 0, r)

    # ZF-11 (docs/sim-findings.md)
    @unittest.expectedFailure  # FINDING: a split event's payload is torn when its packet expires mid-read
    def test_event_cut_by_a_read_keeps_a_consistent_payload(self):
        """See `scenario_split_event_after_expiry`. Expected: every event's payload is either the
        packet as it was pended or, for a packet that expired before its event was read, all
        zeros (event.rs: "if the packet is no longer there (it expired), the payload is sent as
        zeros"). Observed: the event that was cut in two arrives with the start of the real
        payload followed by zeros, a packet that never existed, and the agent cannot tell.
        device.rs `write_event` / `PendingEvent` keep the event, not its bytes, and
        `Event::write` re-reads the payload from the packet cache for the rest.

        Classification: driver bug (low severity: diagnostic payload only; needs an agent stalled
        past the verdict timeout, or a shutdown / verdict that takes the packet mid-event).
        Remove the expectedFailure once a split event keeps its payload."""
        r = run_isolated("scenario_split_event_after_expiry")
        self.assertEqual(r["events"], 48, f"every pended packet's event must arrive: {r}")
        self.assertEqual(r["kinds"].get("torn", 0), 0, f"payloads were part real, part zeros: {r}")


# ================================================================================================
# Reauthorization and the filter-reset queue
# ================================================================================================


def held_accepts(sim: Sim, count: int, seed: int) -> list[Flow]:
    """`count` reauthorized inbound accepts of new flows: each is held (no completion handle) and
    needs a filter reset to be released."""
    rng = random.Random(seed)
    flows = []
    for _ in range(count):
        flow = new_flow(rng.choice(["tcp", "udp"]), rng.random() < 0.5)
        assert outcome_name(ale(sim, "inbound", flow, reauth=True)) == "absorb", "a held accept did not pend"
        flows.append(flow)
    return flows


def scenario_expiry_resets_race_clear_cache(count: int) -> dict:
    """Own process (moves the clock). Held reauthorized accepts nobody answered expire: the
    maintenance thread fails them and releases each with a filter reset, while the script sends
    ClearCache (a reset of its own) and late verdicts for half of them, from two more threads.
    Three threads compete for the filter-reset queue's drain claim."""
    recorder = Recorder(never_answer)
    with attached(recorder) as (sim, _agent):
        injects = Injects(sim)
        flows = held_accepts(sim, count, 1)
        assert wait_for(lambda: len(recorder.pended()) == count), "events missing"
        ids = {e.flow: e.id for e in recorder.pended()}
        sim.advance_clock(TIMEOUT_MS + 1_000)
        done = threading.Event()

        def late_verdicts() -> None:
            try:
                part = flows[0::2]
                for flow in part:
                    sim.send(verdict_command(ids[flow], Verdict.PERMANENT_ACCEPT))
                    time.sleep(1.6 / len(part))
            finally:
                done.set()

        def clears() -> None:
            while not done.is_set():
                sim.send(CLEAR_CACHE)
                time.sleep(0.001)

        run_threads([late_verdicts, clears])
        settled = wait_settled(sim, timeout=5)
        released = injects.wait_count(count, transport=True, inbound=True)
        time.sleep(0.3)
        released = injects.count(transport=True, inbound=True)
        lines = logs_after(sim, PRINT_MEMORY_STATS)
        stats = parse_mem_stats(lines)
        # The drain claim was given back: one more held accept, answered, is still released.
        probe = held_accepts(sim, 1, 2)[0]
        assert wait_for(lambda: recorder.pended(probe)), "no event for the probe"
        sim.send(verdict_command(recorder.pended(probe)[0].id, Verdict.PERMANENT_ACCEPT))
        probe_released = injects.wait_count(count + 1, transport=True, inbound=True) == count + 1
        return {
            "settled": settled,
            "released": released,
            "invalid_id_lines": len(invalid_id_lines(lines)),
            "stats": stats,
            "probe_released": probe_released,
            "verdicts": Counter(str(sim.verdict_for(f)) for f in flows[0::2]),
        }


def scenario_shutdown_races_filter_resets(count: int) -> dict:
    """Own process. Held reauthorized accepts and pended connects wait for the agent; the script
    sends ClearCache over and over (each a filter reset) while the agent, on its own thread, sends
    Shutdown (it answers one trigger connect with it). The teardown removes the filters and
    completes everything pended, partly through filter resets of its own."""
    trigger_port = 9

    def decide(event):
        if event.flow.remote_port == trigger_port:
            return SHUTDOWN
        return None

    recorder = Recorder(decide)
    with attached(recorder) as (sim, _agent):
        injects = Injects(sim)
        held = held_accepts(sim, count, 3)
        connects = [new_flow("udp", i % 2 == 1) for i in range(count)]
        for flow in connects:
            assert outcome_name(ale(sim, "outbound", flow)) == "absorb"
        assert wait_for(lambda: len(recorder.pended()) == 2 * count), "events missing"
        done = threading.Event()
        clears = [0]

        def clearer() -> None:
            while not done.is_set():
                sim.send(CLEAR_CACHE)
                clears[0] += 1

        def trigger() -> None:
            try:
                time.sleep(0.05)
                assert outcome_name(ale(sim, "outbound", new_flow("udp", False, remote_port=trigger_port))) == "absorb"
                assert wait_for(lambda: not sim.agent_connected, timeout=10), "the shutdown never ran"
                time.sleep(0.1)
            finally:
                done.set()

        run_threads([clearer, trigger])
        released_in = injects.wait_count(count, transport=True, inbound=True)
        released_out = injects.wait_count(count + 1, transport=True, inbound=False)
        time.sleep(0.3)
        engine = sim.filter_engine()
        return {
            "left_pended": sim.packet_cache_len,
            "released_inbound": injects.count(transport=True, inbound=True),
            "released_outbound": injects.count(transport=True, inbound=False),
            "clears": clears[0],
            "live_filters": [name for name, _, filter_id in engine["callouts"] if filter_id != 0],
            "held_verdicts": Counter(str(sim.verdict_for(f)) for f in held),
        }


class ReauthRaceTests(unittest.TestCase):
    def test_expired_held_accepts_race_clear_cache_and_late_verdicts(self):
        """Held (reauthorized) accepts nobody answered in time are released by the maintenance
        thread through a filter reset (`resolve_unanswered` -> `reinject_ale` ->
        `reset_filters_and_inject`), while ClearCache resets on the script thread and late
        verdicts arrive on another: three threads queue resets, one at a time holds the drain
        claim. Every held packet must be released exactly once (by the verdict or by the expiry),
        the reset queue must end empty, and the claim must be free afterwards: a new held accept
        is still released after its verdict. Late verdicts that lost to the expiry find no
        packet."""
        count = scale(100, 400)
        r = run_isolated("scenario_expiry_resets_race_clear_cache", count)
        self.assertTrue(r["settled"], f"held packets left pended: {r}")
        self.assertEqual(r["released"], count, f"each held packet must be released exactly once: {r}")
        self.assertEqual(r["stats"]["filter_reset_queue"], 0, f"work left in the reset queue: {r}")
        self.assertEqual(r["stats"]["packet_cache"], 0, r)
        expired = r["stats"]["expired"]
        self.assertEqual(r["invalid_id_lines"], expired - (count - count // 2), f"late verdicts vs expiries: {r}")
        self.assertTrue(r["probe_released"], f"the drain claim was never given back: {r}")

    def test_shutdown_races_clear_cache_resets(self):
        """Shutdown (from the agent) and ClearCache (from the script) at the same time, with held
        reauthorized accepts and pended connects waiting. The teardown and the resets take turns
        on the filter engine (FilterEngineCell's kernel mutex), so a reset that comes after the
        teardown removed the filters must not add them back (device.rs: "a reset sees the
        filters the teardown removed instead of adding them back"). Afterwards: no filter left,
        nothing pended, every held accept and pended connect released exactly once, the held
        connections PERMANENT_BLOCK (or gone, if a ClearCache came after the drain)."""
        count = scale(80, 400)
        r = run_isolated("scenario_shutdown_races_filter_resets", count)
        self.assertEqual(r["left_pended"], 0, r)
        self.assertEqual(r["live_filters"], [], f"a filter reset re-added filters after the teardown: {r}")
        self.assertEqual(r["released_inbound"], count, f"held accepts released exactly once: {r}")
        self.assertEqual(r["released_outbound"], count + 1, f"pended connects released exactly once: {r}")
        self.assertTrue(
            set(r["held_verdicts"]) <= {str(Verdict.PERMANENT_BLOCK), "None"}, f"held connections after shutdown: {r}"
        )
        self.assertGreater(r["clears"], 0, r)

    def test_outbound_reauth_and_new_connects_of_one_flow(self):
        """WFP reauthorizes a flow (a filter change) on one CPU while the application's connect
        for the same new 5-tuple is classified on another. A reauthorization is never pended
        (outbound has no completion handle there): it permits and sends an info-only event; a
        normal connect pends or, if it finds the connection undecided, permits. One cache entry;
        each pended connect released once; a reauthorization never leaves anything pended."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        rounds = scale(30, 300)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            pended = 0
            for family, v6 in FAMILIES:
                for _ in range(rounds):
                    flow = new_flow("udp", v6)
                    before = sim.active_conn_count
                    calls = [lambda: ("reauth", outcome_name(ale(sim, "outbound", flow, reauth=True)))] * (THREADS // 2)
                    calls += [lambda: ("new", outcome_name(ale(sim, "outbound", flow)))] * (THREADS - THREADS // 2)
                    outcomes = race(calls)
                    where = f"{family} {flow!r}: {outcomes}"
                    self.assertEqual({o for k, o in outcomes if k == "reauth"}, {"permit"}, f"{where}: reauth pended")
                    self.assertTrue({o for k, o in outcomes if k == "new"} <= {"absorb", "permit"}, where)
                    self.assertTrue(wait_settled(sim), where)
                    self.assertEqual(sim.active_conn_count - before, 1, f"{where}: duplicate entries")
                    absorbed = sum(1 for k, o in outcomes if o == "absorb")
                    self.assertEqual(len(recorder.pended(flow)), absorbed, where)
                    pended += absorbed
            self.assertEqual(injects.wait_count(pended, transport=True, inbound=False), pended)

    def test_inbound_reauth_verdicts_race_clear_cache(self):
        """Inbound reauthorizations cannot be pended either; ALE holds the packet and blocks it,
        and after the verdict the filters are reset to let the connection go
        (`reset_filters_and_inject`). Only one reset can run at a time (one WFP transaction per
        session), so resets are queued and one thread at a time holds the drain claim. ClearCache
        uses the same queue. Here many reauthorized accepts are answered by the agent (accept and
        block: a blocked one is released too) while the script sends ClearCache again and again
        on another thread. Every held packet must be injected exactly once, the queue must end
        empty with the claim given back (a later reauthorization still gets released)."""
        recorder = Recorder(
            lambda e: Verdict.PERMANENT_ACCEPT if e.flow.remote_port % 2 == 0 else Verdict.PERMANENT_BLOCK
        )
        per_thread = scale(40, 400)
        ports = iter(range(2000, 60000))
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            done = threading.Event()

            def accepts(seed: int):
                def run() -> int:
                    rng = random.Random(seed)
                    held = 0
                    for _ in range(per_thread):
                        flow = new_flow(rng.choice(["tcp", "udp"]), rng.random() < 0.5, remote_port=next(ports))
                        outcome = outcome_name(ale(sim, "inbound", flow, reauth=True))
                        assert outcome == "absorb", f"{flow!r}: a reauthorized accept must be held, got {outcome}"
                        held += 1
                    return held

                return run

            def clearer() -> int:
                clears = 0
                while not done.is_set():
                    sim.send(CLEAR_CACHE)
                    clears += 1
                return clears

            clears: list[int] = []
            thread = threading.Thread(target=lambda: clears.append(clearer()), daemon=True)
            thread.start()
            try:
                held = sum(race(accepts(s) for s in range(THREADS)))
                self.assertTrue(wait_settled(sim), "held packets were never answered")
                released = injects.wait_count(held, transport=True, inbound=True)
            finally:
                done.set()
                thread.join(JOIN_TIMEOUT)
            self.assertFalse(thread.is_alive(), "ClearCache deadlocked against the reauthorization resets")
            time.sleep(0.2)
            self.assertEqual(injects.count(transport=True, inbound=True), held, "each held packet released exactly once")
            self.assertEqual(released, held)
            self.assertEqual(mem_stats(sim)["filter_reset_queue"], 0, "work left in the filter-reset queue")
            # The claim was given back: one more reauthorization is still released.
            probe = new_flow("udp", False, remote_port=2)
            self.assertEqual(outcome_name(ale(sim, "inbound", probe, reauth=True)), "absorb")
            self.assertEqual(
                injects.wait_count(held + 1, transport=True, inbound=True), held + 1, "the drain claim was never released"
            )
            self.assertGreater(clears[0], 3)


# ================================================================================================
# Shutdown and unload under load (each in a process of its own)
# ================================================================================================


def scenario_shutdown_while_classifying(seed: int) -> dict:
    """Own process. Nobody answers, so packets pile up pended while threads keep classifying
    (connects, accepts, ICMP); then the agent's Shutdown command runs on the script thread."""
    recorder = Recorder(never_answer)
    with attached(recorder) as (sim, _agent):
        injects = Injects(sim)
        stop = threading.Event()
        shut = threading.Event()

        def traffic(index: int):
            def run() -> list:
                rng = random.Random(seed * 100 + index)
                calls = []
                while not stop.is_set():
                    after = shut.is_set()
                    kind = rng.choice(["connect", "accept", "icmp"])
                    v6 = rng.random() < 0.5
                    if kind == "connect":
                        flow = new_flow("udp", v6)
                        outcome = ale(sim, "outbound", flow)
                    elif kind == "accept":
                        flow = new_flow(rng.choice(["tcp", "udp"]), v6)
                        outcome = ale(sim, "inbound", flow)
                    else:
                        flow = icmp_flow(v6)
                        outcome = sim.packet(flow, "outbound", icmp_payload(v6, PAYLOAD))
                    calls.append((kind, flow, outcome_name(outcome), after))
                return calls

            return run

        def shutdown() -> list:
            try:
                assert wait_for(lambda: sim.packet_cache_len >= 300, timeout=20), "nothing pended"
                start = time.perf_counter()
                sim.send(SHUTDOWN)
                took = time.perf_counter() - start
                shut.set()
                time.sleep(0.3)
            finally:
                stop.set()
            return [("shutdown", took)]

        results = race([traffic(i) for i in range(THREADS)] + [shutdown])
        took = results[-1][0][1]
        calls = [c for r in results[:-1] for c in r]
        after = Counter(o for _, _, o, a in calls if a)
        ale_pended = [(k, f) for k, f, o, a in calls if k in ("connect", "accept") and o == "absorb"]
        left = sim.packet_cache_len
        live = sim.live_ids()
        verdicts = Counter(str(sim.verdict_for(f)) for _, f in ale_pended)
        out = injects.count(transport=True, inbound=False)
        inb = injects.count(transport=True, inbound=True)
        close_start = time.perf_counter()
    close_took = time.perf_counter() - close_start
    return {
        "shutdown_seconds": took,
        "close_seconds": close_took,
        "calls": len(calls),
        "after_shutdown_outcomes": after,
        "left_pended": left,
        "live_ids": live[:10],
        "connect_pended": sum(1 for k, _ in ale_pended if k == "connect"),
        "accept_pended": sum(1 for k, _ in ale_pended if k == "accept"),
        "released_outbound": out,
        "released_inbound": inb,
        "pended_verdicts": verdicts,
    }


def scenario_close_while_classifying() -> dict:
    """Own process. Threads classify flat out while the sim is closed under them (the driver is
    run down and unloaded, like a service stop), and another thread waits in next_event."""
    recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
    # Not `attached`: its exit joins the PipeAgent, which re-raises the OSError of a verdict it
    # was writing when the endpoint went away (see the test).
    with Sim() as sim:
        agent = PipeAgent(sim.serve(endpoint_name()), recorder)
        assert sim.wait_agent(timeout=5), "the agent did not attach"

        def traffic(index: int):
            def run() -> tuple:
                rng = random.Random(index)
                calls = 0
                try:
                    while True:
                        v6 = rng.random() < 0.5
                        flow = new_flow(rng.choice(["tcp", "udp"]), v6)
                        ale(sim, rng.choice(["outbound", "inbound"]), flow)
                        sim.packet(flow, "outbound", PAYLOAD)
                        sim.endpoint_close(flow)
                        calls += 3
                except Exception as err:  # noqa: BLE001 - the expected way out
                    return calls, f"{type(err).__name__}: {err}"

            return run

        def waiter() -> tuple:
            while True:
                event = sim.next_event(timeout=None)
                if event is None:
                    return 0, "next_event returned None"

        def closer() -> tuple:
            time.sleep(0.5)
            start = time.perf_counter()
            sim.close()
            return time.perf_counter() - start, "closed"

        results = race([traffic(i) for i in range(THREADS)] + [waiter, closer], timeout=60)
    try:
        agent.join()
        agent_exit = "clean"
    except OSError as err:
        agent_exit = f"OSError: {err}"
    return {
        "exits": Counter(r[1] for r in results[:THREADS]),
        "calls": sum(r[0] for r in results[:THREADS]),
        "waiter": results[THREADS][1],
        "close_seconds": results[-1][0],
        "agent_exit": agent_exit,
    }


class ShutdownRaceTests(unittest.TestCase):
    def test_shutdown_command_while_classifying(self):
        """The agent sends Shutdown (command 0) while packets are pended and classifies keep
        coming on other CPUs. Device::shutdown sets `shutdown_started` first; from then on every
        callout permits without pending, and `complete_pending_packets` drains the packet cache
        in ten passes, 10 ms apart, to catch a classify that was already on its way to pend. After
        the shutdown: nothing pended, every pended connect / accept released exactly once and its
        connection PERMANENT_BLOCK, every call that started after Shutdown returned permitted,
        and the sim still closes."""
        r = run_isolated("scenario_shutdown_while_classifying", 1)
        self.assertEqual(r["left_pended"], 0, f"pended after shutdown (ids {r['live_ids']}): {r}")
        self.assertEqual(set(r["after_shutdown_outcomes"]), {"permit"}, f"a classify after shutdown did not permit: {r}")
        self.assertEqual(r["released_outbound"], r["connect_pended"], f"pended connects released once: {r}")
        self.assertEqual(r["released_inbound"], r["accept_pended"], f"pended accepts released once: {r}")
        self.assertEqual(
            r["pended_verdicts"],
            {str(Verdict.PERMANENT_BLOCK): r["connect_pended"] + r["accept_pended"]},
            f"a connection drained at shutdown must be PERMANENT_BLOCK: {r}",
        )
        self.assertLess(r["shutdown_seconds"], 5, r)
        self.assertLess(r["close_seconds"], 10, r)

    def test_sim_close_while_classifying(self):
        """The driver is unloaded (Sim.close: DriverUnload after the shutdown) while threads
        classify flat out and another waits for the next event. The process must not crash, the
        unload must finish, every classifying thread must end with the sim's "Sim is closed"
        error (no other exception, no hang) and the waiting reader must be woken up."""
        r = run_isolated("scenario_close_while_classifying")
        self.assertEqual(set(r["exits"]), {"RuntimeError: Sim is closed"}, f"unexpected exits: {r}")
        self.assertEqual(r["waiter"], "next_event returned None", r)
        self.assertLess(r["close_seconds"], 10, r)
        self.assertGreater(r["calls"], 100, f"the threads barely ran before the close: {r}")


# ================================================================================================
# The pipe: verdicts, commands and the event stream under load
# ================================================================================================


class PipeRaceTests(unittest.TestCase):
    def test_agent_and_script_answer_the_same_packets(self):
        """Two writers answer the same pended packets at once: the agent through its pipe and
        the script (another user-space writer, as with two agent threads) through `Sim.send`,
        for every id it sees pended. `IdCache::pop_id` hands each packet to exactly one of them;
        the other's verdict finds nothing and is logged ("Verdict invalid id"). So: every
        packet released exactly once, and the invalid-id lines are exactly the verdicts that
        lost."""
        recorder = Recorder(lambda event: Verdict.ACCEPT)
        per_thread = scale(60, 100)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            stop = threading.Event()

            def traffic(seed: int):
                def run() -> int:
                    rng = random.Random(seed)
                    for _ in range(per_thread):
                        v6 = rng.random() < 0.5
                        sim.packet(icmp_flow(v6), "outbound", icmp_payload(v6, PAYLOAD))
                    return per_thread

                return run

            def script_answers() -> int:
                answered: set[int] = set()
                while not stop.is_set() or sim.packet_cache_len:
                    for packet_id in sim.live_ids():
                        if packet_id not in answered:
                            answered.add(packet_id)
                            sim.send(verdict_command(packet_id, Verdict.ACCEPT))
                    if stop.is_set() and not sim.live_ids():
                        break
                    time.sleep(0.0005)  # let the traffic threads have the GIL
                return len(answered)

            script: list[int] = []
            thread = threading.Thread(target=lambda: script.append(script_answers()), daemon=True)
            thread.start()
            try:
                pends = sum(race(traffic(s) for s in range(THREADS)))
                self.assertTrue(wait_settled(sim))
            finally:
                stop.set()
                thread.join(JOIN_TIMEOUT)
            self.assertFalse(thread.is_alive())
            wait_for(lambda: len(recorder.pended()) >= pends)
            time.sleep(0.3)  # the agent's last answers
            self.assertEqual(injects.wait_count(pends, transport=False), pends)
            time.sleep(0.2)
            self.assertEqual(injects.count(transport=False), pends, "a packet was injected twice")
            sent = script[0] + sum(recorder.verdicts_sent.values())
            lines = invalid_id_lines(logs_after(sim))
            self.assertEqual(len(lines), sent - pends, f"{sent} verdicts for {pends} packets")
            self.assertGreater(script[0], 0, "the script never raced the agent")

    def test_agent_verdicts_interleave_with_script_commands(self):
        """The agent answers a stream of pended connects through its pipe (the sim's command pump
        applies them) while the script, on another thread, keeps sending other commands: updates
        for decided connections, GetConnectionsUpdate, PrintMemoryStats, CleanEndedConnections,
        GetLogs. Both writers run Device::write at once. Every pended packet is answered exactly
        once and released, every verdict the agent wrote reached the driver (the pipe tee shows
        each), and the updates stick."""
        recorder = Recorder(lambda event: Verdict.PERMANENT_ACCEPT)
        per_thread = scale(50, 500)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            decided = [new_flow("udp", v6) for _, v6 in FAMILIES for _ in range(4)]
            connect_and_settle(self, sim, decided)
            stop = threading.Event()

            def traffic(seed: int):
                def run() -> int:
                    rng = random.Random(seed)
                    for _ in range(per_thread):
                        flow = new_flow("udp", rng.random() < 0.5)
                        assert outcome_name(ale(sim, "outbound", flow)) == "absorb"
                    return per_thread

                return run

            def commands() -> int:
                sent = 0
                while not stop.is_set():
                    for flow in decided:
                        sim.send(update_command(flow, Verdict.PERMANENT_BLOCK))
                    # A cursor in the future: the whole cache is walked, nothing is reported (keeps
                    # the event volume down).
                    sim.send(struct.pack("<BQ", 5, 2**63))
                    sim.send(CLEAN_ENDED_CONNECTIONS)
                    if sent % 5 == 0:
                        sim.send(PRINT_MEMORY_STATS)
                        sim.send(GET_LOGS)
                    sent += 1
                    time.sleep(0.002)
                return sent

            sent: list[int] = []
            thread = threading.Thread(target=lambda: sent.append(commands()), daemon=True)
            thread.start()
            try:
                pended = sum(race(traffic(s) for s in range(THREADS)))
                self.assertTrue(wait_settled(sim))
            finally:
                stop.set()
                thread.join(JOIN_TIMEOUT)
            self.assertFalse(thread.is_alive(), "Device::write deadlocked between the two writers")
            total = pended + len(decided)
            self.assertEqual(injects.wait_count(total, transport=True, inbound=False), total)
            self.assertEqual(set(recorder.verdicts_sent.values()), {1})
            teed = 0
            while (command := sim.next_command(timeout=0.5)) is not None:
                teed += command.name == "verdict"
            self.assertEqual(teed, sum(recorder.verdicts_sent.values()), "agent verdicts missing from the pipe")
            for flow in decided:
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_BLOCK)
            self.assertGreater(sent[0], 2)

    def test_event_stream_under_heavy_production(self):
        """Many CPUs produce events at once (each packet of an ICMP 'flow' or of a temporary
        verdict goes to the agent; sizes up to several kilobytes, so events are split across the
        agent's 4 KiB reads and finished by the next one) while the script adds log and
        memory-stats events, and the agent reads and answers. Every event must arrive whole and
        decodable, exactly once, carrying exactly the packet that was pended, and every accepted
        packet must be injected exactly once with the same bytes. device.rs read / write_event,
        pending_event.rs, the event queue."""
        recorder = Recorder(lambda event: Verdict.ACCEPT)
        per_thread = scale(120, 1200)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            accept_flows = [new_flow("udp", v6) for _, v6 in FAMILIES]
            for flow in accept_flows:
                ale(sim, "outbound", flow)
            self.assertTrue(wait_settled(sim))
            stop = threading.Event()

            def traffic(index: int):
                def run() -> dict:
                    rng = random.Random(index)
                    sent = {}
                    for seq in range(per_thread):
                        size = rng.choice([1, 40, 600, 1400, 3000, 5000, 9000])
                        tag = struct.pack("<II", index, seq)
                        body = tag + bytes(rng.randrange(256) for _ in range(size))
                        kind = rng.random()
                        v6 = rng.random() < 0.5
                        if kind < 0.6:
                            payload = icmp_payload(v6, body)
                            outcome = sim.packet(icmp_flow(v6), "outbound", payload)
                        else:
                            payload = body
                            outcome = sim.packet(accept_flows[int(v6)], "outbound", payload)
                        assert outcome.absorb, outcome
                        sent[(index, seq)] = payload
                    return sent

                return run

            def noise() -> int:
                n = 0
                while not stop.is_set():
                    sim.send(PRINT_MEMORY_STATS)
                    sim.send(GET_LOGS)
                    n += 1
                    time.sleep(0.002)
                return n

            extra: list[int] = []
            thread = threading.Thread(target=lambda: extra.append(noise()), daemon=True)
            thread.start()
            try:
                sent: dict = {}
                for part in race(traffic(i) for i in range(THREADS)):
                    sent.update(part)
                self.assertTrue(wait_settled(sim, timeout=30), f"{sim.packet_cache_len} never answered")
            finally:
                stop.set()
                thread.join(JOIN_TIMEOUT)
            events = recorder.events()
            unknown = [e for e in events if e.kind == "unknown"]
            self.assertEqual(unknown[:3], [], "frames that do not decode: the stream was corrupted")
            copies = [e for e in events if e.kind == "connection" and e.id != PACKET_MISSING_ID][len(accept_flows):]
            ids = Counter(e.id for e in copies)
            self.assertEqual([i for i, n in ids.items() if n > 1], [], "an event was delivered twice")
            self.assertEqual(len(copies), len(sent), "events lost or invented")
            wrong = []
            for event in copies:
                # The event payload is the packet from its IP header on. ICMP: the echo message
                # that was sent (4-byte header, then the tag); UDP: an 8-byte header, then the body.
                start = (40 if event.flow.is_v6 else 20) + (0 if event.flow.protocol in (1, 58) else 8)
                tag_at = start + (4 if event.flow.protocol in (1, 58) else 0)
                key = struct.unpack_from("<II", event.payload, tag_at)
                if event.payload[start:] != sent.get(key):
                    wrong.append(key)
            self.assertEqual(wrong[:5], [], f"{len(wrong)} events carried a payload other than their packet's")
            self.assertEqual(injects.wait_count(len(copies), transport=False), len(copies))
            injected = Counter(bytes(i.data) for i in injects.items if not i.transport)
            pended = Counter(bytes(e.payload) for e in copies)
            self.assertEqual(injected, pended, "the injected packets are not the ones the agent accepted")

    # ZF-12 (docs/sim-findings.md)
    @unittest.expectedFailure  # FINDING: logger::flush loses lines that are being added concurrently
    def test_log_lines_survive_concurrent_flushes(self):
        """Callouts and commands log on any thread (`logger::add_line` reserves a slot with a
        fetch_add, then stores the line) while GetLogs flushes on another (`logger::flush` swaps
        the slots out up to the end index, then moves the start index past them). Here the agent
        writes bogus verdicts (each logs "Verdict invalid id") while the script flushes as fast as
        it can. Every logged line must be delivered exactly once.

        Observed: about 1-3 % of the lines never arrive (the pipe delivered every command and the
        event queue dropped nothing, both checked). driver/src/logger.rs: when `flush` runs
        between an `add_line`'s `END_INDEX.fetch_add` and its `swap` into the slot (the line's
        Box is allocated in between), `flush` finds the slot still empty, moves START_INDEX past
        it, and the line stored a moment later is never flushed (it is freed when the ring comes
        round, or delivered out of order by a later flush). Classification: driver bug, low
        severity (diagnostic log lines only, no memory safety issue). Remove the expectedFailure
        once a flush cannot skip a reserved slot."""
        bogus_per_event = 3
        counter = iter(range(1, 10**9))

        def decide(event):
            return [verdict_command(2**62 + next(counter), Verdict.ACCEPT) for _ in range(bogus_per_event)] + [
                verdict_command(event.id, Verdict.ACCEPT)
            ]

        recorder = Recorder(decide)
        per_thread = scale(80, 800)
        with attached(recorder) as (sim, _agent):
            stop = threading.Event()

            def traffic(seed: int):
                def run() -> int:
                    rng = random.Random(seed)
                    for _ in range(per_thread):
                        v6 = rng.random() < 0.5
                        sim.packet(icmp_flow(v6), "outbound", icmp_payload(v6, PAYLOAD))
                        time.sleep(0.0002)
                    return per_thread

                return run

            def flusher() -> int:
                n = 0
                while not stop.is_set():
                    sim.send(GET_LOGS)
                    n += 1
                return n

            flushes: list[int] = []
            thread = threading.Thread(target=lambda: flushes.append(flusher()), daemon=True)
            thread.start()
            try:
                events = sum(race(traffic(s) for s in range(THREADS)))
                self.assertTrue(wait_settled(sim))
                wait_for(lambda: len(recorder.pended()) >= events)
                time.sleep(0.3)
            finally:
                stop.set()
                thread.join(JOIN_TIMEOUT)
            self.assertFalse(thread.is_alive())
            sim.send(GET_LOGS)
            time.sleep(0.5)
            lines = invalid_id_lines(recorder.logs())
            stats = mem_stats(sim)
            # A full event queue would drop log events too, and the pipe could lose commands;
            # neither may be the explanation.
            self.assertEqual(stats["dropped"], 0, f"the event queue dropped events: {stats}")
            bogus = 0
            while (command := sim.next_command(timeout=0.2)) is not None:
                bogus += command.name == "verdict" and (command.id or 0) > 2**62
            self.assertEqual(bogus, events * bogus_per_event, "the pipe did not deliver every bogus verdict")
            ids = Counter(int(line.rsplit(" ", 1)[-1]) for line in lines)
            self.assertEqual([i for i, n in ids.items() if n > 1], [], "a log line was delivered twice")
            expected = events * bogus_per_event
            lost = sorted(set(range(2**62 + 1, 2**62 + 1 + expected)) - set(ids))
            self.assertEqual(
                len(lines),
                expected,
                f"{len(lost)} of {expected} log lines lost while flushing ({flushes[0]} flushes), e.g. the "
                f"lines for bogus ids {[i - 2**62 for i in lost[:8]]} (offsets from 2**62)",
            )

    def test_backlog_under_concurrent_classifies(self):
        """A stalled agent lets the event queue fill up while every CPU keeps classifying. The
        callouts check `is_backlogged` and fail closed; between the check and the push other CPUs
        can fill the last slots, so a push can still fail (`queue_packet`): a packet-layer copy
        is then taken out again at once, a pended ALE packet is left to expire. Once the agent
        reads on and answers everything: no packet-layer copy is left pended, every connection
        event that arrived was answered, and at most one ALE packet per racing thread is left for
        the expiry (the documented overshoot)."""
        gate = threading.Event()

        def decide(event):
            gate.wait(120)
            return Verdict.BLOCK

        recorder = Recorder(decide)
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            stop = threading.Event()

            def flood(seed: int):
                def run() -> Counter:
                    rng = random.Random(seed)
                    seen = Counter()
                    after_full = 0
                    while after_full < 300 and not stop.is_set():
                        v6 = rng.random() < 0.5
                        if rng.random() < 0.25:
                            outcome = outcome_name(ale(sim, "outbound", new_flow("udp", v6)))
                            seen[("ale", outcome)] += 1
                            if outcome == "block":
                                after_full += 1
                        else:
                            sim.packet(icmp_flow(v6), "outbound", icmp_payload(v6, b"x"))
                            seen[("icmp", "sent")] += 1
                            if sim.packet_cache_len >= 32_000 or after_full:
                                after_full += 1
                    return seen

                return run

            totals = sum(race([flood(s) for s in range(THREADS)], timeout=180), Counter())
            gate.set()
            # The agent works through ~32k events; wait until the cache stops shrinking.
            last, still = -1, 0
            deadline = time.monotonic() + 120
            while still < 10 and time.monotonic() < deadline:
                now = sim.packet_cache_len
                still = still + 1 if now == last else 0
                last = now
                time.sleep(0.1)
            pended_ale = totals[("ale", "absorb")]
            ale_events = sum(1 for e in recorder.pended() if e.flow.protocol == 17)
            orphans = pended_ale - ale_events
            left = sim.packet_cache_len
            self.assertEqual(totals[("ale", "permit")], 0, totals)
            self.assertGreater(totals[("ale", "block")], 0, f"the backlog was never reached: {totals}")
            self.assertEqual(left, orphans, f"pended without an event: {left}, ALE pends without event {orphans}")
            self.assertLessEqual(orphans, THREADS, f"more overshoot than racing threads: {orphans}")
            self.assertEqual(
                injects.wait_count(ale_events, transport=True, inbound=False), ale_events, "answered connects released"
            )


# ================================================================================================
# Everything at once
# ================================================================================================

CHAOS_VERDICTS = [
    Verdict.PERMANENT_ACCEPT,
    Verdict.PERMANENT_BLOCK,
    Verdict.ACCEPT,
    Verdict.BLOCK,
    Verdict.DROP,
    Verdict.PERMANENT_DROP,
    Verdict.REDIRECT_NAME_SERVER,
    Verdict.REDIRECT_TUNNEL,
    Verdict.UNDETERMINABLE,
    Verdict.FAILED,
]


class ChaosTest(unittest.TestCase):
    SECONDS = 60.0 if SOAK else 2.5

    def test_random_mix_of_everything(self):
        """Seeded random traffic on every thread for a while: new connects and accepts (TCP / UDP,
        IPv4 / IPv6) on a small pool of shared local ports, held reauthorized accepts,
        reauthorized connects, connects of known flows again, data both ways, ICMP, endpoint
        closures and port releases; the agent answers every pended packet with a verdict picked
        from all of them (redirects included) by the packet id; the script sends ClearCache,
        updates, GetConnectionsUpdate, CleanEndedConnections and PrintMemoryStats / GetLogs at
        random on another thread. Afterwards: no crash or deadlock, nothing pended, every new
        connect / accept released exactly once, every pended packet answered once and its verdict
        applied (no "Verdict invalid id"), every frame decodable, the filter-reset queue empty,
        and a final ClearCache empties the cache."""
        recorder = Recorder(lambda event: random.Random(event.id).choice(CHAOS_VERDICTS))
        ports = [50000 + i for i in range(12)]
        known: list[Flow] = []
        with attached(recorder) as (sim, _agent):
            injects = Injects(sim)
            deadline = time.monotonic() + self.SECONDS
            stop = threading.Event()

            def worker(seed: int):
                def run() -> Counter:
                    rng = random.Random(seed)
                    mine: list[tuple[str, Flow]] = []
                    tally: Counter = Counter()
                    while time.monotonic() < deadline:
                        op = rng.choices(
                            ["connect", "accept", "held", "reauth", "again", "data", "close", "release", "icmp"],
                            weights=[14, 8, 5, 4, 4, 40, 8, 2, 15],
                        )[0]
                        v6 = rng.random() < 0.5
                        protocol = rng.choice(["tcp", "udp"])
                        if op in ("connect", "accept", "held", "reauth"):
                            flow = new_flow(protocol, v6, local_port=rng.choice(ports))
                            direction = "outbound" if op in ("connect", "reauth") else "inbound"
                            outcome = outcome_name(ale(sim, direction, flow, reauth=op in ("held", "reauth")))
                            expected = "permit" if op == "reauth" else "absorb"
                            assert outcome == expected, f"{op} {flow!r}: {outcome}, expected {expected}"
                            if outcome == "absorb":
                                if direction == "inbound":
                                    tally["release_in"] += 1
                                elif protocol == "udp":
                                    tally["release_out"] += 1
                            mine.append((direction, flow))
                            known.append(flow)
                        elif not mine:
                            continue
                        elif op == "again":
                            # TCP only: a UDP connect that pends again would be released again.
                            tcp = [f for d, f in mine if d == "outbound" and f.protocol == 6]
                            if tcp:
                                sim.ale_connect(rng.choice(tcp), pid=4242)
                        elif op == "data":
                            direction, flow = rng.choice(mine)
                            sim.packet(flow, rng.choice([direction, "inbound", "outbound"]), PAYLOAD)
                        elif op == "close":
                            _, flow = rng.choice(mine)
                            sim.endpoint_close(flow, pid=4242)
                        elif op == "release":
                            _, flow = rng.choice(mine)
                            sim.resource_release(flow.protocol, flow.local_port, v6=flow.is_v6)
                        else:
                            sim.packet(icmp_flow(v6), rng.choice(["outbound", "inbound"]), icmp_payload(v6, PAYLOAD))
                        tally[op] += 1
                    return tally

                return run

            def commands() -> Counter:
                rng = random.Random(99)
                tally: Counter = Counter()
                while not stop.is_set():
                    op = rng.choices(["clear", "update", "gcu", "clean", "stats"], weights=[3, 40, 10, 10, 1])[0]
                    if op == "clear":
                        sim.send(CLEAR_CACHE)
                    elif op == "update" and known:
                        sim.send(update_command(rng.choice(known), rng.choice(CHAOS_VERDICTS)))
                    elif op == "gcu":
                        sim.send(struct.pack("<BQ", 5, 2**63))
                    elif op == "clean":
                        sim.send(CLEAN_ENDED_CONNECTIONS)
                    elif op == "stats":
                        sim.send(PRINT_MEMORY_STATS)
                        sim.send(GET_LOGS)
                    tally[op] += 1
                    time.sleep(0.001)
                return tally

            script: list[Counter] = []
            thread = threading.Thread(target=lambda: script.append(commands()), daemon=True)
            thread.start()
            try:
                totals = sum(race(worker(s) for s in range(THREADS)), Counter())
            finally:
                stop.set()
                thread.join(JOIN_TIMEOUT)
            self.assertFalse(thread.is_alive(), "the command thread deadlocked")
            self.assertTrue(wait_settled(sim), f"{sim.packet_cache_len} packets left pended")
            self.assertEqual(
                injects.wait_count(totals["release_out"], transport=True, inbound=False),
                totals["release_out"],
                f"pended UDP connects released exactly once ({dict(totals)})",
            )
            self.assertEqual(
                injects.wait_count(totals["release_in"], transport=True, inbound=True),
                totals["release_in"],
                f"pended and held accepts released exactly once ({dict(totals)})",
            )
            self.assertEqual(set(recorder.verdicts_sent.values()) - {1}, set())
            self.assertEqual([e for e in recorder.events() if e.kind == "unknown"][:3], [], "undecodable frames")
            sim.send(CLEAR_CACHE)
            stats = mem_stats(sim)
            self.assertEqual(
                (stats["active"], stats["ended"], stats["packet_cache"], stats["filter_reset_queue"]),
                (0, 0, 0, 0),
                f"after the final ClearCache: {stats}",
            )
            self.assertEqual(invalid_id_lines(logs_after(sim)), [], "a verdict lost its packet")
            if SOAK:
                print(f"\nchaos: {dict(totals)} commands: {dict(script[0])}")


if __name__ == "__main__":
    unittest.main()
