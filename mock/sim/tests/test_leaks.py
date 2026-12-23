"""Leaks and double frees: every kernel resource the driver takes from the mock kernel must be given
back, once.

On real hardware Driver Verifier bugchecks when the driver unloads with a pool allocation, a packet
copy (NBL, MDL, buffer), a pended classify, a callout or a filter still outstanding, or frees
something twice. The mock kernel keeps the same books (mock/wdk/src/accounting.rs, exposed as
`Sim.resources()` and `zfsim.last_unload_report()`), and the extension counts the driver's heap
(the allocations made while driver code runs). Each test here drives one kind of scenario with a
`PipeAgent` attached over the real pipe, closes the `Sim` (which unloads the driver) and asserts the
unload left nothing behind and nothing was released twice. The steady-state tests check that once
the flows are over and cleaned the driver is back where it started, and that churn does not grow it.

Scenarios that move the clock (expiry, eviction of ended and stale connections) run in a process of
their own: `Sim.advance_clock` moves the mock clock for the rest of the process. Heavier variants run
with `ZF_SOAK=1`.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import textwrap
import time
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from support import (
    CLEAN_ENDED_CONNECTIONS,
    CLEAR_CACHE,
    GET_LOGS,
    PACKET_MISSING_ID,
    PRINT_MEMORY_STATS,
    SHUTDOWN,
    accept_all,
    attached,
    drain_events,
    endpoint_name,
    outcome_name,
    update_command,
    wait_injected,
)

import zfsim
from zfsim import Event, Flow, Sim, Verdict, verdict_command, wait_event, wait_for, wait_verdict
from zfsim.agents import PipeAgent

SOAK = os.environ.get("ZF_SOAK") == "1"

MAX_PENDING_PACKETS = 32_768  # driver/src/id_cache.rs
TIMEOUT_MS = 30_000  # driver/src/device.rs PACKET_VERDICT_TIMEOUT_MS (pended ALE packets only)
UDP_STALE_MS = 5 * 60_000  # driver/src/connection_cache.rs UDP_STALE_MS
TCP_STALE_MS = (2 * 60 + 4) * 60_000  # driver/src/connection_cache.rs TCP_STALE_MS
DECIDING = [v for v in Verdict if v != Verdict.UNDECIDED]

# What a loaded driver holds for its whole life (driver_entry to unload).
PER_DRIVER = {
    "io_queue": 1,
    "device_object": 1,
    "symbolic_link": 1,
    "filter_engine_session": 1,
    "sublayer": 1,
    "callout": 12,
    "filter": 12,
    "injection_handle": 3,
    "nbl_pool": 1,
    "system_thread": 1,
}
# What a packet or a connection holds while it is in flight. All zero once nothing is.
PER_PACKET = ("net_buffer_list", "classify_pend", "filter_held_connection", "event_queue_entry")


# ---- Policies -------------------------------------------------------------------


def answer_with(verdict: int) -> Callable[[Event], int | None]:
    """Answers every pended packet (not the info-only events) with `verdict`."""

    def policy(event: Event) -> int | None:
        if event.kind == "connection" and event.id != PACKET_MISSING_ID:
            return verdict
        return None

    return policy


def holding(event: Event) -> None:
    """Never answers."""
    return None


# ---- Reading the books -------------------------------------------------------------


def describe_errors(report: dict) -> list[str]:
    """One line per accounting error (a bad release, a teardown mistake) and for driver heap blocks
    freed twice or not allocated by the allocator."""
    problems = [
        f"{error['error']}: {error['kind']} #{error['id']} at {error['site']} in {error['context']}"
        f" (acquired at {error['acquired_at'] or '?'}): {error['detail']}"
        for error in report["errors"]
    ]
    if report["errors_dropped"]:
        problems.append(f"{report['errors_dropped']} more accounting errors not kept")
    heap = report["heap"]
    if heap["double_frees"]:
        problems.append(f"{heap['double_frees']} driver heap block(s) freed twice")
    if heap["unknown_frees"]:
        problems.append(f"{heap['unknown_frees']} free(s) of a heap block not allocated by the allocator")
    return problems


def describe_problems(report: dict) -> list[str]:
    """One line per leaked resource kind (with where it was acquired), per accounting error, and
    for the driver heap left over. Empty for a clean report."""
    problems = describe_errors(report)
    for kind, count in report["live"].items():
        if count:
            sites = "; ".join(
                f"{group['count']} acquired at {group['site']} in {group['context']}"
                for group in report["leaks"]
                if group["kind"] == kind
            )
            problems.append(f"{count} {kind} still live ({sites})")
    heap = report["heap"]
    blocks = heap["live_allocs"] - heap["live_allocs_at_load"]
    if blocks:
        contexts = "; ".join(
            f"{name}: {ctx['live_allocs']} block(s), {ctx['live_bytes']} bytes"
            for name, ctx in heap["by_context"].items()
            if ctx["live_allocs"]
        )
        problems.append(
            f"{blocks} driver heap block(s), {heap['live_bytes'] - heap['live_bytes_at_load']} bytes,"
            f" still allocated ({contexts})"
        )
    return problems


def settle(sim: Sim) -> dict:
    """Lets the driver come to rest and returns its books: its log is flushed to the agent (log
    lines are heap blocks until then) and every queued event was read. Fails if it does not come
    to rest within 10 s."""
    sim.send(GET_LOGS)
    rested = wait_for(lambda: sim.resources()["live"]["event_queue_entry"] == 0, timeout=10)
    if not rested:
        raise AssertionError(f"events never drained: {sim.resources()['live']}")
    time.sleep(0.05)  # the pump's next read
    return sim.resources()


def footprint(report: dict) -> dict:
    """What a steady-state comparison looks at: the per-packet kinds and the driver heap."""
    return {
        "per_packet": {kind: report["live"][kind] for kind in PER_PACKET},
        "heap_allocs": report["heap"]["live_allocs"],
        "heap_bytes": report["heap"]["live_bytes"],
        "heap_by_context": {
            name: ctx["live_allocs"] for name, ctx in report["heap"]["by_context"].items() if ctx["live_allocs"]
        },
    }


class LeakTestCase(unittest.TestCase):
    maxDiff = None

    @contextmanager
    def checked(self, policy: Callable[[Event], object] = accept_all, what: str = "") -> Iterator[tuple[Sim, PipeAgent]]:
        """`attached(policy)`, then: the unload report is this sim's, and it is clean."""
        with attached(policy) as (sim, agent):
            generation = sim.resources()["generation"]
            yield sim, agent
        self.assertCleanUnload(generation, what)

    def assertCleanUnload(self, generation: int | None = None, what: str = "", report: dict | None = None) -> None:
        report = report if report is not None else zfsim.last_unload_report()
        self.assertIsNotNone(report, "no Sim was closed")
        assert report is not None
        if generation is not None:
            self.assertEqual(report["generation"], generation, "the report is not this Sim's")
        problems = describe_problems(report)
        self.assertEqual(
            problems, [], f"{what}: the driver unloaded with resources outstanding or released twice:\n  "
            + "\n  ".join(problems)
        )

    def assertNoErrors(self, report: dict, what: str = "") -> None:
        errors = describe_errors(report)
        self.assertEqual(errors, [], f"{what}: accounting errors:\n  " + "\n  ".join(errors))

    def assertPerPacketReleased(self, report: dict, what: str) -> None:
        """Nothing in flight: no packet copy, pended classify, held connection or queued event."""
        live = {kind: report["live"][kind] for kind in PER_PACKET if report["live"][kind]}
        sites = [
            f"{g['count']} {g['kind']} acquired at {g['site']} in {g['context']}"
            for g in report["leaks"]
            if g["kind"] in PER_PACKET
        ]
        self.assertEqual(live, {}, f"{what}: still live: {sites}")
        self.assertNoErrors(report, what)

    def assertBackToBaseline(self, baseline: dict, report: dict, what: str) -> None:
        """Per-packet kinds all released and the driver heap at the baseline block count."""
        self.assertPerPacketReleased(report, what)
        now = footprint(report)
        self.assertEqual(
            now["heap_allocs"],
            baseline["heap_allocs"],
            f"{what}: driver heap blocks {baseline['heap_allocs']} -> {now['heap_allocs']}"
            f" ({baseline['heap_bytes']} -> {now['heap_bytes']} bytes); by context"
            f" {baseline['heap_by_context']} -> {now['heap_by_context']}",
        )


# ---- Subprocess scenarios (they move the clock) -----------------------------------------

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PRELUDE = textwrap.dedent("""
    import json, sys, time
    import zfsim
    from zfsim import Flow, Sim, Verdict, verdict_command, wait_for, wait_verdict
    from zfsim.agents import PipeAgent
    from support import CLEAN_ENDED_CONNECTIONS, CLEAR_CACHE, GET_LOGS, endpoint_name, accept_all
    from test_leaks import answer_with, holding, settle, footprint

    def attach(sim, policy):
        agent = PipeAgent(sim.serve(endpoint_name()), policy)
        assert sim.wait_agent(timeout=5), "PipeAgent did not attach"
        return agent

    def done(**result):
        result["unload"] = zfsim.last_unload_report()
        print(json.dumps(result))
""")


def run_isolated(body: str, timeout: float = 120) -> dict:
    """Runs `body` (after PRELUDE) in a fresh Python process, where `test_leaks` and `support`
    import; returns the JSON it prints last (`done(...)`, which adds the unload report)."""
    package = os.path.dirname(os.path.dirname(os.path.abspath(zfsim.__file__)))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([package, TESTS_DIR, os.environ.get("PYTHONPATH", "")]))
    result = subprocess.run(
        [sys.executable, "-c", PRELUDE + textwrap.dedent(body)],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=TESTS_DIR,
        env=env,
    )
    if result.returncode != 0:
        raise AssertionError(f"scenario failed (exit {result.returncode}):\n{result.stderr}")
    return json.loads(result.stdout.strip().splitlines()[-1])


# =====================================================================================
# The leak report every unload prints
# =====================================================================================


class LeakReportTests(unittest.TestCase):
    """An unload that is not clean is reported whoever runs the sim, as `ZF_LEAK_REPORT` says. Each
    case is a fresh process (the report goes to its stderr); the leak is 12 callouts left registered
    (every FwpsCalloutUnregisterById0 fails), a clean unload is a load and close with nothing armed."""

    SCRIPT = textwrap.dedent("""
        import sys
        from zfsim import Sim, last_unload_problems
        leak = sys.argv[1] == "leak"
        try:
            with Sim() as sim:
                if leak:
                    sim.fail("unregister_callouts", every=1)
        except RuntimeError as err:
            print("raised:", str(err).splitlines()[0])
        print("problems:", len(last_unload_problems()))
    """)

    def run_script(self, what: str, mode: str | None) -> subprocess.CompletedProcess[str]:
        package = os.path.dirname(os.path.dirname(os.path.abspath(zfsim.__file__)))
        env = dict(os.environ, PYTHONPATH=package)
        env.pop("ZF_LEAK_REPORT", None)
        if mode is not None:
            env["ZF_LEAK_REPORT"] = mode
        result = subprocess.run(
            [sys.executable, "-c", self.SCRIPT, what], capture_output=True, text=True, timeout=60, env=env
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_default_prints_the_problems_to_stderr(self):
        result = self.run_script("leak", None)
        self.assertRegex(result.stderr, r"zfsim: the driver \(load #\d+\) unloaded with 1 problem\(s\):")
        self.assertRegex(result.stderr, r"\n  12 callout still live \(12 acquired at .* in driver_entry\)\n")
        self.assertEqual(result.stdout, "problems: 1\n", "close() must not raise in print mode")

    def test_fail_mode_also_raises_from_close(self):
        result = self.run_script("leak", "fail")
        self.assertIn("unloaded with 1 problem(s)", result.stderr)
        self.assertRegex(result.stdout, r"^raised: zfsim: the driver \(load #\d+\) unloaded with 1 problem\(s\):\n")
        self.assertTrue(result.stdout.endswith("problems: 1\n"), result.stdout)

    def test_off_mode_reports_nothing_but_keeps_the_books(self):
        result = self.run_script("leak", "off")
        self.assertNotIn("zfsim:", result.stderr)
        self.assertEqual(result.stdout, "problems: 1\n")

    def test_clean_unload_reports_nothing(self):
        for mode in (None, "fail"):
            with self.subTest(mode=mode):
                result = self.run_script("clean", mode)
                self.assertNotIn("zfsim:", result.stderr)
                self.assertEqual(result.stdout, "problems: 0\n")

    def test_set_leak_report_validates_and_returns_the_previous_mode(self):
        with self.assertRaises(ValueError):
            zfsim.set_leak_report("loud")
        try:
            zfsim.set_leak_report("fail")
            self.assertEqual(zfsim.set_leak_report("off"), "fail")
            self.assertEqual(zfsim.set_leak_report(None), "off")
        finally:
            zfsim.set_leak_report(None)


# =====================================================================================
# A clean unload after each kind of scenario
# =====================================================================================


class LoadUnloadTests(LeakTestCase):
    def test_idle_driver_unloads_clean(self):
        """Load, attach an agent, close. While loaded the driver holds exactly its per-driver objects
        (device object and symbolic link, the filter engine session, its sublayer, 12 callouts and 12
        filters, 3 injection handles, the NBL pool, the event queue and the maintenance thread) plus
        the agent's pended read IRP, and no packet resource. The unload must give every one of them
        back: the teardown removes the filters, completes what is pended, removes the callouts, and
        the drops free the rest."""
        with self.checked(what="idle") as (sim, _agent):
            wait_for(lambda: sim.resources()["live"]["irp"] == 1)
            report = sim.resources()
            held = {kind: report["live"][kind] for kind in PER_DRIVER}
            self.assertEqual(held, PER_DRIVER, "the loaded driver holds its per-driver objects")
            self.assertEqual(report["live"]["irp"], 1, "the agent's read waits in the driver")
            self.assertPerPacketReleased(report, "idle")

    def test_sequential_loads_each_unload_clean(self):
        """Three Sims, one after the other, each with one decided flow. The books are per load: each
        unload report covers its own Sim (its generation), and each must be clean, so nothing one
        load left behind (a heap block, a counted object) surfaces in the next."""
        for round_ in range(3):
            with self.subTest(round=round_), self.checked(what=f"load {round_}") as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                self.assertEqual(sim.resources()["heap"]["live_allocs_at_load"], 0, "the previous load left heap")


class VerdictLeakTests(LeakTestCase):
    """Each verdict, outbound and inbound: the pended packet copy (UDP carries its datagram) and the
    pended classify are released once the verdict lands, the data packets that follow (copied to the
    agent for temporary verdicts, redirected copies for redirects) are freed or injected, and the
    unload is clean."""

    def test_outbound_each_verdict(self):
        """UDP outbound connect with a payload (a packet copy and a pended classify), the agent's
        verdict, then three data packets each way. After the verdict and once the agent answered
        every copy, nothing per-packet is live; the unload is clean."""
        for verdict in DECIDING:
            with self.subTest(verdict=verdict.name), self.checked(answer_with(verdict), verdict.name) as (sim, _a):
                flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"first").absorb)
                self.assertEqual(wait_verdict(sim, flow), verdict)
                for i in range(3):
                    sim.packet(flow, "outbound", b"out %d" % i)
                    sim.packet(flow, "inbound", b"in %d" % i)
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0), "copies answered")
                self.assertPerPacketReleased(settle(sim), verdict.name)

    def test_inbound_each_verdict(self):
        """UDP inbound accept with a payload: the accept's copy is retreated over the IP and UDP
        headers and pended with a completion handle. Released with the verdict whatever it is; the
        data packets after it, and a second accept of the same flow, take nothing that stays."""
        for verdict in DECIDING:
            with self.subTest(verdict=verdict.name), self.checked(answer_with(verdict), verdict.name) as (sim, _a):
                flow = Flow("udp", "10.0.0.5", 4000, "93.184.215.14", 50000)
                self.assertTrue(sim.ale_accept(flow, pid=1, payload=b"first").absorb)
                self.assertEqual(wait_verdict(sim, flow), verdict)
                for i in range(3):
                    sim.packet(flow, "inbound", b"in %d" % i)
                    sim.packet(flow, "outbound", b"out %d" % i)
                sim.ale_accept(flow, pid=1, payload=b"again")
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0), "copies answered")
                self.assertPerPacketReleased(settle(sim), verdict.name)

    def test_tcp_and_ipv6(self):
        """TCP connects (no packet data at ALE: only a pended classify) and IPv6 flows of both
        protocols, both directions, under an accepting and a blocking verdict."""
        flows = [
            ("connect", Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)),
            ("accept", Flow("tcp", "10.0.0.5", 443, "93.184.215.14", 50001)),
            ("connect", Flow("tcp", "fd00::5", 50002, "2606:4700::1111", 443)),
            ("accept", Flow("tcp", "fd00::5", 443, "2606:4700::1111", 50003)),
            ("connect", Flow("udp", "fd00::5", 50004, "2606:4700::1111", 4000)),
            ("accept", Flow("udp", "fd00::5", 4000, "2606:4700::1111", 50005)),
        ]
        for verdict in (Verdict.PERMANENT_ACCEPT, Verdict.PERMANENT_BLOCK, Verdict.ACCEPT, Verdict.DROP):
            with self.subTest(verdict=verdict.name), self.checked(answer_with(verdict), verdict.name) as (sim, _a):
                for side, flow in flows:
                    callout = sim.ale_connect if side == "connect" else sim.ale_accept
                    self.assertTrue(callout(flow, pid=1, payload=b"x").absorb, flow)
                    self.assertEqual(wait_verdict(sim, flow), verdict, flow)
                    sim.packet(flow, "outbound", b"data")
                    sim.packet(flow, "inbound", b"data")
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
                self.assertPerPacketReleased(settle(sim), verdict.name)

    def test_temporary_verdicts_free_every_copy(self):
        """ACCEPT, BLOCK and DROP are asked again for every packet: each one is copied (a packet
        copy and an event), pended, answered, and the copy injected (ACCEPT) or freed. 200 packets
        per verdict; after the last answer no copy is live, so each round frees what it made."""
        for verdict in (Verdict.ACCEPT, Verdict.BLOCK, Verdict.DROP):
            with self.subTest(verdict=verdict.name), self.checked(answer_with(verdict), verdict.name) as (sim, _a):
                flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"first").absorb)
                self.assertEqual(wait_verdict(sim, flow), verdict)
                before = sim.resources()["acquired"].get("net_buffer_list", 0)
                for i in range(100):
                    self.assertTrue(sim.packet(flow, "outbound", b"o%d" % i).absorb)
                    self.assertTrue(sim.packet(flow, "inbound", b"i%d" % i).absorb)
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=10), sim.packet_cache_len)
                report = settle(sim)
                self.assertEqual(report["acquired"]["net_buffer_list"] - before, 200, "every packet was copied")
                self.assertPerPacketReleased(report, verdict.name)
                sim.drain_injected()

    def test_redirects(self):
        """REDIRECT_NAME_SERVER and REDIRECT_TUNNEL, outbound and inbound, v4 and v6: the pended
        connect is released, and every data packet after it is copied, rewritten and injected (the
        original absorbed). Each redirected copy must be freed by its injection."""
        flows = [
            ("connect", Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 53)),
            ("accept", Flow("udp", "10.0.0.5", 53, "93.184.215.14", 50001)),
            ("connect", Flow("tcp", "fd00::5", 50002, "2606:4700::1111", 443)),
        ]
        for verdict in (Verdict.REDIRECT_NAME_SERVER, Verdict.REDIRECT_TUNNEL):
            with self.subTest(verdict=verdict.name), self.checked(answer_with(verdict), verdict.name) as (sim, _a):
                for side, flow in flows:
                    callout = sim.ale_connect if side == "connect" else sim.ale_accept
                    self.assertTrue(callout(flow, pid=1, payload=b"q").absorb)
                    self.assertEqual(wait_verdict(sim, flow), verdict)
                    for _ in range(5):
                        self.assertTrue(sim.packet(flow, "outbound", b"query").absorb)
                        sim.packet(flow, "inbound", b"answer")
                report = settle(sim)
                self.assertGreater(len(sim.drain_injected()), 0, "redirected copies went out")
                self.assertPerPacketReleased(report, verdict.name)


class CalloutPathLeakTests(LeakTestCase):
    """The callout paths besides the plain round trip."""

    def test_reauthorized_outbound(self):
        """A reauthorized outbound connect cannot pend: ALE records the connection, sends an
        info-only event and permits; the packet layer copies the real packet and holds it until the
        verdict. Nothing ALE took (no classify pend) and nothing the packet layer copied may stay."""
        with self.checked(what="reauth outbound") as (sim, _agent):
            for i, flow in enumerate(
                [Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443), Flow("udp", "fd00::5", 50001, "2606:4700::1111", 53)]
            ):
                self.assertEqual(outcome_name(sim.ale_connect(flow, pid=7, reauth=True)), "permit")
                self.assertEqual(sim.resources()["live"]["classify_pend"], 0, "a reauthorization does not pend")
                self.assertTrue(sim.packet(flow, "outbound", b"data %d" % i).absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            self.assertPerPacketReleased(settle(sim), "reauth outbound")

    def test_reauthorized_inbound_is_held_by_the_filter(self):
        """A reauthorized new inbound connection has no completion handle: it is blocked and held by
        the filter (a `filter_held_connection`) with a copy of its packet, until the verdict comes
        and the driver resets the filters, which lets go of it, and injects the copy. Both must be
        released after the verdict (and the filters back at 12)."""
        decide: list[int] = []

        def policy(event: Event) -> int | None:
            if event.kind == "connection" and event.id != PACKET_MISSING_ID and decide:
                return decide[0]
            return None

        with self.checked(policy, "reauth inbound") as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 4000, "93.184.215.14", 50000)
            self.assertTrue(sim.ale_accept(flow, pid=1, reauth=True, payload=b"hello").absorb)
            held = sim.resources()
            self.assertEqual(held["live"]["filter_held_connection"], 1, "held by the filter")
            self.assertEqual(held["live"]["classify_pend"], 0, "no completion handle")
            self.assertEqual(held["live"]["net_buffer_list"], 1, "its packet is copied")
            [pended] = sim.live_ids()
            sim.send(verdict_command(pended, Verdict.PERMANENT_ACCEPT))
            self.assertEqual(len(wait_injected(sim)), 1, "the copy is injected after the reset")
            report = settle(sim)
            self.assertEqual(report["live"]["filter"], 12, "the reset re-added every filter")
            self.assertPerPacketReleased(report, "reauth inbound")

    def test_loopback(self):
        """Inbound loopback is accepted at ALE with an info-only event (nothing pended), outbound
        loopback pends like any connect; their data packets follow their verdicts. Nothing stays."""
        with self.checked(what="loopback") as (sim, _agent):
            inbound = Flow("tcp", "127.0.0.1", 8080, "127.0.0.1", 50000)
            self.assertEqual(outcome_name(sim.ale_accept(inbound, pid=31, payload=b"syn")), "permit")
            self.assertEqual(sim.resources()["live"]["classify_pend"], 0)
            outbound = Flow("udp", "127.0.0.1", 50001, "127.0.0.1", 53)
            self.assertTrue(sim.ale_connect(outbound, pid=31, payload=b"q").absorb)
            self.assertEqual(wait_verdict(sim, outbound), Verdict.PERMANENT_ACCEPT)
            v6 = Flow("udp", "::1", 50002, "::1", 53)
            self.assertTrue(sim.ale_connect(v6, pid=31, payload=b"q").absorb)
            self.assertEqual(wait_verdict(sim, v6), Verdict.PERMANENT_ACCEPT)
            for flow in (inbound, outbound, v6):
                sim.packet(flow, "outbound", b"data")
                sim.packet(flow, "inbound", b"data")
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            self.assertPerPacketReleased(settle(sim), "loopback")

    def test_icmp_igmp_icmpv6(self):
        """Protocols without a connection: ALE permits them without taking anything, and the
        packet layer copies every packet to the agent (a temporary verdict each time). 20 of each,
        answered ACCEPT then BLOCK: every copy must be injected or freed, and no event left queued."""
        flows = [
            (Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0), b"\x08\x00\xf7\xff\x00\x00\x00\x00"),
            (Flow("igmp", "10.0.0.5", 0, "224.0.0.1", 0), b"\x11\x64\xee\x9b\x00\x00\x00\x00"),
            (Flow("icmpv6", "fd00::5", 0, "fd00::1", 0), b"\x80\x00\x00\x00\x00\x00\x00\x00"),
        ]
        for verdict in (Verdict.ACCEPT, Verdict.BLOCK):
            with self.subTest(verdict=verdict.name), self.checked(answer_with(verdict), verdict.name) as (sim, _a):
                for flow, body in flows:
                    self.assertEqual(outcome_name(sim.ale_connect(flow, pid=1)), "permit")
                    for _ in range(10):
                        self.assertTrue(sim.packet(flow, "outbound", body).absorb)
                        self.assertTrue(sim.packet(flow, "inbound", body).absorb)
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=10))
                report = settle(sim)
                self.assertEqual(report["acquired"].get("net_buffer_list", 0), 60, "every packet copied")
                self.assertPerPacketReleased(report, verdict.name)
                sim.drain_injected()

    def test_malformed_packets(self):
        """Packets the packet layer cannot parse (truncated or inconsistent headers, both families,
        both directions): none may be copied or held, the inbound retreat over the IP header must be
        undone on every exit path (the NBL goes back to the OS with its offset unchanged:
        `unbalanced_retreat`), and nothing may be released twice."""
        tcp = struct.pack(">HHIIBBHHH", 50000, 443, 0, 0, 0x50, 0x18, 0, 0, 0)
        malformed = [
            b"",
            b"\x45",
            ipv4(6, b"\x00\x01"),  # truncated TCP header
            ipv4(17, b"\x00\x35"),  # truncated UDP header
            ipv4(6, bytes(20), ihl=3),  # IHL below 5
            ipv4(6, bytes(8), ihl=15)[:30],  # IHL past the buffer
            ipv4(6, tcp, total=10),  # total length below the header
            ipv4(6, tcp, total=4000),  # total length past the buffer
            bytes(40),  # version 0
            b"\x60" + bytes(30),  # truncated IPv6 header
            b"\x60" + bytes(5) + b"\x06" + bytes(33),  # IPv6 TCP without a TCP header
            b"\xff" * 60,
        ]
        with self.checked(what="malformed") as (sim, _agent):
            for data in malformed:
                for direction in ("outbound", "inbound"):
                    sim.packet_bytes(data, direction)
                    sim.packet_bytes(data, direction, injected_by_self=True)
            # One that parses as an IP packet of an unknown protocol is copied to the agent, which
            # answers it; nothing may stay.
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            self.assertPerPacketReleased(settle(sim), "malformed")

    def test_self_injected_packets(self):
        """What the driver injects comes back through the packet layer marked as its own and must
        pass without being copied again: replay every injected network packet (temporary ACCEPT
        verdicts inject a copy of each packet) and check the copies made did not grow."""
        with self.checked(answer_with(Verdict.ACCEPT), "self-injected") as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
            self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"first").absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.ACCEPT)
            for i in range(20):
                self.assertTrue(sim.packet(flow, "outbound", b"o%d" % i).absorb)
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            copies = sim.resources()["acquired"]["net_buffer_list"]
            injected = wait_injected(sim, 21)
            network = [p for p in injected if not p.transport]
            self.assertEqual(len(network), 20)
            for packet in network:
                outcome = sim.packet_bytes(packet.data, "inbound" if packet.inbound else "outbound", injected_by_self=True)
                self.assertEqual(outcome_name(outcome), "permit")
            report = settle(sim)
            self.assertEqual(report["acquired"]["net_buffer_list"], copies, "a self-injected packet is not copied")
            self.assertPerPacketReleased(report, "self-injected")

    def test_endpoint_close_and_resource_release(self):
        """Connections ended by endpoint closure and by a port's resource release: the end events
        are queued and read, and the ended connections stay cached (freed by the agent's
        CleanEndedConnections, see the steady-state tests) until the unload, which must free them."""
        with self.checked(what="ends") as (sim, _agent):
            flows = [Flow("udp", "10.0.0.5", 50000 + i, "93.184.215.14", 4000) for i in range(10)]
            flows += [Flow("tcp", "fd00::5", 51000 + i, "2606:4700::1111", 443) for i in range(10)]
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            for flow in flows[:5] + flows[10:15]:
                sim.endpoint_close(flow, pid=1)
            for flow in flows[5:10] + flows[15:]:
                sim.resource_release(flow.protocol, flow.local_port, v6=flow.is_v6)
            self.assertEqual(sim.active_conn_count, 0)
            self.assertPerPacketReleased(settle(sim), "ends")


class CommandLeakTests(LeakTestCase):
    """Every command the agent can send, around pended and decided connections."""

    def test_clear_cache_with_packets_pended(self):
        """ClearCache forgets every connection but not the pended packets: they keep their copies
        and pended classifies until their verdicts come, which must then release them (the redirect
        has nowhere to go any more and is blocked). Then a second ClearCache with nothing pended."""
        decide: list[int] = []

        def policy(event: Event) -> int | None:
            if event.kind == "connection" and event.id != PACKET_MISSING_ID and decide:
                return decide[0]
            return None

        with self.checked(policy, "clear cache") as (sim, _agent):
            flows = [
                Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 53),
                Flow("udp", "10.0.0.5", 4000, "93.184.215.14", 50001),
                Flow("tcp", "fd00::5", 50002, "2606:4700::1111", 443),
            ]
            sim.ale_connect(flows[0], pid=1, payload=b"q")
            sim.ale_accept(flows[1], pid=1, payload=b"q")
            sim.ale_connect(flows[2], pid=1)
            ids = sim.live_ids()
            self.assertEqual(len(ids), 3)
            sim.send(CLEAR_CACHE)
            self.assertEqual(sim.resources()["live"]["classify_pend"], 3, "the clear keeps the pended packets")
            for id_, verdict in zip(ids, (Verdict.REDIRECT_NAME_SERVER, Verdict.PERMANENT_ACCEPT, Verdict.PERMANENT_BLOCK)):
                sim.send(verdict_command(id_, verdict))
            self.assertEqual(sim.packet_cache_len, 0)
            sim.send(CLEAR_CACHE)
            self.assertPerPacketReleased(settle(sim), "clear cache")

    def test_updates(self):
        """UpdateV4 / UpdateV6 on decided connections, to permanent and temporary verdicts, and for
        connections the driver does not know: an update takes nothing, and the temporary verdicts it
        sets make the next packets go to the agent, whose copies must be released."""
        with self.checked(what="updates") as (sim, _agent):
            flows = [Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000), Flow("udp", "fd00::5", 50001, "2606:4700::1111", 4000)]
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            for verdict in (Verdict.PERMANENT_BLOCK, Verdict.ACCEPT, Verdict.REDIRECT_TUNNEL, Verdict.DROP, 200):
                for flow in flows:
                    sim.send(update_command(flow, verdict))
                    sim.packet(flow, "outbound", b"data")
                    sim.packet(flow, "inbound", b"data")
            sim.send(update_command(Flow("tcp", "10.9.9.9", 1, "10.9.9.8", 2), Verdict.PERMANENT_BLOCK))
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            self.assertPerPacketReleased(settle(sim), "updates")

    def test_connection_updates_and_info_commands(self):
        """GetConnectionsUpdate (one event per active connection plus an end marker), GetLogs and
        PrintMemoryStats (log lines: heap blocks in the driver's log ring until flushed). Every
        event they queue must be freed once read, and the flushed log lines with them."""
        with self.checked(what="info commands") as (sim, _agent):
            for i in range(20):
                flow = Flow("udp", "10.0.0.5", 50000 + i, "93.184.215.14", 4000)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                sim.packet(flow, "outbound", b"data")
            baseline = footprint(settle(sim))
            for _ in range(5):
                sim.send(b"\x05" + struct.pack("<Q", 0))  # GetConnectionsUpdate since 0
                sim.send(PRINT_MEMORY_STATS)
                sim.send(b"\x09")  # an unknown command: one error line
                sim.send(GET_LOGS)
            self.assertBackToBaseline(baseline, settle(sim), "info commands")

    def test_unknown_and_repeated_verdicts(self):
        """A verdict for an id that was never pended, and a second verdict for a packet already
        answered: the driver finds nothing in its packet cache and must not release the packet (its
        copy, its pended classify) a second time."""
        sent: list[int] = []

        def policy(event: Event) -> list[bytes] | None:
            if event.kind == "connection" and event.id != PACKET_MISSING_ID:
                sent.append(event.id)
                return [
                    verdict_command(event.id, Verdict.PERMANENT_ACCEPT),
                    verdict_command(event.id, Verdict.PERMANENT_BLOCK),
                    verdict_command(event.id + 1_000_000, Verdict.PERMANENT_ACCEPT),
                ]
            return None

        with self.checked(policy, "repeated verdicts") as (sim, _agent):
            for i in range(10):
                flow = Flow("udp", "10.0.0.5", 50000 + i, "93.184.215.14", 4000)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            self.assertTrue(wait_for(lambda: len(sent) == 10))
            self.assertPerPacketReleased(settle(sim), "repeated verdicts")

    def test_shutdown_command(self):
        """The agent's Shutdown with every kind of packet pended (outbound and inbound ALE copies with
        pended classifies, an inbound reauthorization held by the filter, packet-layer copies). The
        driver stays loaded but must give back everything but its device: every pended packet
        resolved, the filters and callouts removed (after the pends were completed, or the real
        unregistration would fail), the maintenance thread stopped, the event queue run down and the
        agent's read IRP completed. The unload then frees the rest."""
        with self.checked(holding, "shutdown") as (sim, agent):
            pend_every_kind(self, sim)
            sim.send(SHUTDOWN)
            agent.join()
            report = sim.resources()
            self.assertPerPacketReleased(report, "after Shutdown")
            for kind in ("callout", "filter", "system_thread", "irp"):
                self.assertEqual(report["live"][kind], 0, f"{kind} after Shutdown: {report['leaks']}")
            for kind in ("device_object", "filter_engine_session", "injection_handle", "nbl_pool", "io_queue"):
                self.assertEqual(report["live"][kind], PER_DRIVER[kind], f"{kind} is freed by the unload, not before")
            # A second Shutdown has nothing left to remove, and must not remove anything twice.
            sim.send(SHUTDOWN)
            self.assertNoErrors(sim.resources(), "second Shutdown")
            # Traffic after the shutdown is permitted without taking anything.
            late = Flow("udp", "10.0.0.5", 50100, "93.184.215.14", 4000)
            self.assertEqual(outcome_name(sim.ale_connect(late, pid=1, payload=b"x")), "permit")
            self.assertEqual(outcome_name(sim.packet(late, "outbound", b"x")), "permit")
            self.assertPerPacketReleased(sim.resources(), "traffic after Shutdown")


def ipv4(protocol: int, body: bytes, *, ihl: int = 5, total: int | None = None) -> bytes:
    """An IPv4 packet 10.0.0.5 -> 1.2.3.4 around `body`, with header fields to break."""
    total = 20 + len(body) if total is None else total
    header = struct.pack(
        ">BBHHHBBH4s4s", 0x40 | ihl, 0, total & 0xFFFF, 0, 0, 64, protocol, 0, bytes([10, 0, 0, 5]), bytes([1, 2, 3, 4])
    )
    return header + bytes(max(ihl - 5, 0) * 4) + body


def pend_every_kind(test: unittest.TestCase, sim: Sim) -> dict:
    """Pends one packet of every kind the driver can hold, under a holding agent, and checks the
    books show them: outbound UDP and TCP connects, an inbound UDP accept (pended classifies, UDP
    ones with a copy), an inbound reauthorized accept (held by the filter, with a copy), and
    packet-layer copies (a reauthorized outbound flow's data packet, ICMP, ICMPv6). Returns the
    books."""
    test.assertTrue(sim.ale_connect(Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000), pid=1, payload=b"a").absorb)
    test.assertTrue(sim.ale_connect(Flow("tcp", "fd00::5", 50001, "2606:4700::1111", 443), pid=1).absorb)
    test.assertTrue(sim.ale_accept(Flow("udp", "10.0.0.5", 4000, "93.184.215.14", 50002), pid=1, payload=b"b").absorb)
    test.assertTrue(
        sim.ale_accept(Flow("udp", "10.0.0.5", 4001, "93.184.215.14", 50003), pid=1, reauth=True, payload=b"c").absorb
    )
    reauth = Flow("tcp", "10.0.0.5", 50004, "93.184.215.14", 443)
    test.assertEqual(outcome_name(sim.ale_connect(reauth, pid=1, reauth=True)), "permit")
    test.assertTrue(sim.packet(reauth, "outbound", b"d").absorb)
    test.assertTrue(sim.packet(Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0), "outbound", b"\x08\x00\xf7\xff\x00\x00\x00\x00").absorb)
    test.assertTrue(sim.packet(Flow("icmpv6", "fd00::5", 0, "fd00::1", 0), "inbound", b"\x80\x00\x00\x00\x00\x00\x00\x00").absorb)
    report = sim.resources()
    test.assertEqual(sim.packet_cache_len, 7)
    test.assertEqual(report["live"]["classify_pend"], 3, report["leaks"])
    test.assertEqual(report["live"]["filter_held_connection"], 1, report["leaks"])
    test.assertEqual(report["live"]["net_buffer_list"], 6, report["leaks"])
    return report


class TeardownLeakTests(LeakTestCase):
    """The driver going away, or its agent, with packets in flight."""

    def test_close_with_packets_pended(self):
        """Close (unload) with one packet of every kind pended: the teardown must complete every
        pended classify before it removes the callouts (`callout_unregistered_with_pended_operation`
        otherwise: STATUS_DEVICE_BUSY on real hardware), release the held connection, free or inject
        every copy, and the unload must leave nothing."""
        with self.checked(holding, "close with packets pended") as (sim, _agent):
            pend_every_kind(self, sim)

    def test_agent_disconnects_with_packets_pended(self):
        """The agent hangs up with packets pended. The driver does nothing on the handle's close
        (entry.rs `driver_open_close`: pended ALE packets wait for the 30 s verdict timeout,
        packet-layer copies for a verdict or the unload), so they stay held; the unload must still
        resolve and free all of them, and the agent's read IRP must have been completed."""
        with Sim() as sim:
            generation = sim.resources()["generation"]
            agent = PipeAgent(sim.serve(endpoint_name()), holding)
            self.assertTrue(sim.wait_agent(timeout=5))
            pend_every_kind(self, sim)
            self.assertTrue(wait_for(lambda: len(agent.events) >= 7))
            agent.stop()
            self.assertTrue(wait_for(lambda: not sim.agent_connected))
            report = sim.resources()
            self.assertEqual(report["live"]["classify_pend"], 3, "still held after the agent left")
            self.assertNoErrors(report, "agent gone")
        self.assertCleanUnload(generation, "agent gone with packets pended")

    def test_close_while_the_agent_is_answering(self):
        """Close while verdicts are in flight: 300 UDP connects and 300 ICMP packets back to back,
        and the Sim closed at once while the agent is still answering them. Whatever was pended,
        answered or half-way (a verdict racing the teardown's drain) must be released exactly
        once."""
        with self.checked(what="close under load") as (sim, _agent):
            for i in range(300):
                flow = Flow("udp", f"10.0.{i // 200}.{i % 200 + 1}", 20000 + i, "93.184.215.14", 4000)
                sim.ale_connect(flow, pid=1, payload=b"x")
                sim.packet(Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0), "outbound", b"\x08\x00\xf7\xff\x00\x00\x00\x00")

    def test_event_queue_full_with_the_agent_gone(self):
        """The agent hangs up and traffic goes on: inbound loopback accepts are permitted with an
        info-only event each, which nobody reads, until the event queue holds its maximum (32768).
        Then the driver is backlogged: a UDP connect is blocked and an ICMP packet absorbed without
        taking a copy or a pended classify. The 32768 queued events (each a heap block) must be
        freed when the unload runs the queue down."""
        with Sim() as sim:
            generation = sim.resources()["generation"]
            agent = PipeAgent(sim.serve(endpoint_name()), holding)
            self.assertTrue(sim.wait_agent(timeout=5))
            agent.stop()
            self.assertTrue(wait_for(lambda: not sim.agent_connected))

            def accept(port: int) -> None:
                flow = Flow("tcp", "127.0.0.1", 8080, "127.0.0.1", port)
                self.assertEqual(outcome_name(sim.ale_accept(flow, pid=1)), "permit")

            # The sim's event pump is still blocked in a read, and only finds the agent gone when it
            # writes what it read. Give it one event to end on: `next_event` returns once that read
            # is over, and the pump never reads again, so from here on nothing leaves the queue.
            accept(9999)
            self.assertIsNotNone(sim.next_event(timeout=5), "the pump's last read")
            self.assertEqual(sim.resources()["live"]["event_queue_entry"], 0)
            for i in range(MAX_PENDING_PACKETS):
                accept(10000 + i)
            report = sim.resources()
            self.assertEqual(report["live"]["event_queue_entry"], MAX_PENDING_PACKETS, "every event is queued")
            accept(10000 + MAX_PENDING_PACKETS)
            report = sim.resources()
            self.assertEqual(report["live"]["event_queue_entry"], MAX_PENDING_PACKETS, "the queue is full")
            udp = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
            self.assertEqual(outcome_name(sim.ale_connect(udp, pid=1, payload=b"x")), "block")
            icmp = Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0)
            self.assertEqual(outcome_name(sim.packet(icmp, "outbound", b"\x08\x00\xf7\xff\x00\x00\x00\x00")), "absorb")
            report = sim.resources()
            for kind in ("net_buffer_list", "classify_pend", "filter_held_connection"):
                self.assertEqual(report["live"][kind], 0, f"{kind} taken while backlogged: {report['leaks']}")
            self.assertEqual(report["acquired"].get("net_buffer_list", 0), 0, "nothing was copied")
            self.assertNoErrors(report, "event queue full")
        self.assertCleanUnload(generation, "event queue full, agent gone")

    def test_backlog_limit(self):
        """A holding agent and MAX_PENDING_PACKETS (32768) pended TCP connects: the packet cache is
        full, so the next connect, accept and ICMP packet are refused without taking anything (no
        classify pend, no copy). The 32768 pended classifies must all be completed at close, and the
        unload must be clean."""
        with self.checked(holding, "backlog") as (sim, _agent):
            for i in range(MAX_PENDING_PACKETS):
                flow = Flow("tcp", f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", 20000 + i % 40000, "93.184.215.14", 443)
                self.assertTrue(sim.ale_connect(flow, pid=1).absorb, i)
            report = sim.resources()
            self.assertEqual(report["live"]["classify_pend"], MAX_PENDING_PACKETS)
            copies = report["acquired"].get("net_buffer_list", 0)
            over = Flow("udp", "10.200.0.1", 1, "93.184.215.14", 4000)
            self.assertEqual(outcome_name(sim.ale_connect(over, pid=1, payload=b"x")), "block")
            self.assertEqual(outcome_name(sim.ale_accept(Flow("udp", "10.0.0.5", 443, "93.184.215.99", 50002), pid=1, payload=b"x")), "block")
            self.assertEqual(
                outcome_name(sim.packet(Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0), "outbound", b"\x08\x00\xf7\xff\x00\x00\x00\x00")),
                "absorb",
            )
            report = sim.resources()
            self.assertEqual(report["live"]["classify_pend"], MAX_PENDING_PACKETS, "nothing more is pended")
            self.assertEqual(report["acquired"].get("net_buffer_list", 0), copies, "nothing more is copied")
            self.assertNoErrors(report, "backlog")


class LogRingLeakTests(LeakTestCase):
    # The logger ring race (driver/src/logger.rs): a `flush` that ran between an `add_line`'s
    # reservation and its store used to move past the slot, so the line was never delivered and,
    # unless the ring wrapped over it, never freed (a pool leak at unload). `flush` now keeps its
    # start index at a slot it found still empty, one flush at a time.
    # ZF-12 (docs/sim-findings.md), fixed
    def test_log_lines_logged_while_flushing_are_freed(self):
        """In a process of its own (the log ring is a static, it outlives a `Sim` in this process):
        the test sends commands the driver rejects with an error line (an unknown command type), as
        fast as it can, while the agent answers every log line it reads with GetLogs, so lines are
        added while another thread flushes the ring. Rounds of 20000 lines, up to 5, until a flushed
        and drained driver still holds log-line heap blocks. Every line must be delivered or freed:
        at unload no driver heap may be left."""
        result = run_isolated("""
            from support import GET_LOGS
            def flush_on_log(event):
                return GET_LOGS if event.kind == "log" else None
            with Sim() as sim:
                generation = sim.resources()["generation"]
                attach(sim, flush_on_log)
                rounds = 0
                held = 0
                while rounds < 5 and not held:
                    for i in range(20_000):
                        sim.send(b"\\x09")
                        if i % 50 == 0:
                            sim.send(GET_LOGS)
                    rounds += 1
                    held = settle(sim)["heap"]["by_context"]["irp:write"]["live_allocs"]
            done(generation=generation, rounds=rounds, held=held)
        """)
        self.assertEqual(result["held"], 0, f"log-line heap blocks after {result['rounds']} round(s) of 20000 lines")
        self.assertCleanUnload(result["generation"], "log lines added while flushing", report=result["unload"])


class ExpiryLeakTests(LeakTestCase):
    """Only pended ALE-layer packets expire (device.rs PACKET_VERDICT_TIMEOUT_MS): each holds a
    connecting thread or a connection, so it must be released even when nobody answers. A
    packet-layer copy holds nothing up and never expires; it is held until its verdict, a drain or
    the unload."""

    def test_expiry_releases_every_kind(self):
        """In a process of its own: one packet of every kind pended under a holding agent, then the
        clock moved past the 30 s verdict timeout. The maintenance thread must take every ALE one
        out and release it while the driver is still loaded (pended classifies completed, the held
        connection released by a filter reset, their copies injected and freed) and leave the
        three packet-layer copies held. Verdicts for two of the copies then free them; the last one
        is freed by the unload, which must be clean."""
        result = run_isolated(f"""
            import unittest
            from test_leaks import pend_every_kind
            test = unittest.TestCase()
            with Sim() as sim:
                generation = sim.resources()["generation"]
                attach(sim, holding)
                pend_every_kind(test, sim)
                sim.advance_clock({TIMEOUT_MS + 1_000})
                # The four ALE-layer packets (three pended classifies and the held accept) go.
                expired = wait_for(lambda: sim.packet_cache_len == 3, timeout=10)
                time.sleep(1.5)  # another maintenance pass must not take the copies either
                after = settle(sim)
                held = sim.packet_cache_len
                copies = sim.live_ids()
                sim.send(verdict_command(copies[0], int(Verdict.ACCEPT)))
                sim.send(verdict_command(copies[1], int(Verdict.BLOCK)))
                answered = wait_for(lambda: sim.packet_cache_len == 1, timeout=5)
                last = settle(sim)
            done(generation=generation, expired=bool(expired), held=held, after=after,
                 answered=bool(answered), last=last)
        """)
        self.assertTrue(result["expired"], "the ALE-layer packets did not expire")
        self.assertEqual(result["held"], 3, "the packet-layer copies must still wait for their verdicts")
        after = result["after"]
        self.assertEqual(
            {kind: after["live"][kind] for kind in PER_PACKET},
            {"net_buffer_list": 3, "classify_pend": 0, "filter_held_connection": 0, "event_queue_entry": 0},
            f"after expiry, still loaded: {after['leaks']}",
        )
        self.assertNoErrors(after, "after expiry, still loaded")
        self.assertTrue(result["answered"], "the verdicts for the held copies did not take them")
        self.assertEqual(result["last"]["live"]["net_buffer_list"], 1, result["last"]["leaks"])
        self.assertNoErrors(result["last"], "copies answered after the expiry")
        self.assertCleanUnload(result["generation"], "expiry", report=result["unload"])

    def test_agent_gone_then_expiry(self):
        """In a process of its own: the agent hangs up with 50 connects and an ICMP copy pended,
        nobody will answer; once the verdict timeout passes the connects expire and are released
        while the driver stays loaded. The copy stays held (it never expires) and the unload frees
        it."""
        result = run_isolated(f"""
            with Sim() as sim:
                generation = sim.resources()["generation"]
                agent = attach(sim, holding)
                for i in range(50):
                    assert sim.ale_connect(Flow("udp", "10.0.0.5", 50000 + i, "93.184.215.14", 4000), pid=1, payload=b"x").absorb
                assert sim.packet(Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0), "outbound", b"\\x08\\x00\\xf7\\xff\\x00\\x00\\x00\\x00").absorb
                assert wait_for(lambda: len(agent.events) == 51)
                agent.stop()
                assert wait_for(lambda: not sim.agent_connected)
                sim.advance_clock({TIMEOUT_MS + 1_000})
                expired = wait_for(lambda: sim.packet_cache_len == 1, timeout=10)
                time.sleep(1.5)  # another maintenance pass must not take the copy either
                after = sim.resources()
                held = sim.packet_cache_len
            done(generation=generation, expired=bool(expired), held=held, after=after)
        """)
        self.assertTrue(result["expired"], "the connects did not expire")
        self.assertEqual(result["held"], 1, "the ICMP copy must still wait for its verdict")
        after = result["after"]
        # Nobody reads the event queue any more: the events of those packets stay queued until the
        # unload runs it down. The connects' classifies and copies must be gone; the ICMP copy
        # stays.
        for kind, live in (("net_buffer_list", 1), ("classify_pend", 0), ("filter_held_connection", 0)):
            self.assertEqual(after["live"][kind], live, f"{kind} after expiry: {after['leaks']}")
        self.assertNoErrors(after, "agent gone, expired")
        self.assertCleanUnload(result["generation"], "agent gone then expiry", report=result["unload"])


# =====================================================================================
# Steady state: back to the baseline once the flows are over
# =====================================================================================


VERDICT_MIX = [
    Verdict.PERMANENT_ACCEPT,
    Verdict.ACCEPT,
    Verdict.PERMANENT_BLOCK,
    Verdict.DROP,
    Verdict.REDIRECT_TUNNEL,
    Verdict.PERMANENT_DROP,
    Verdict.BLOCK,
    Verdict.REDIRECT_NAME_SERVER,
]


def mixed_policy(event: Event) -> int | None:
    """Answers each flow with one of VERDICT_MIX, picked by its local port, so a run of flows covers
    permanent, temporary (every packet copied and asked again) and redirect (every packet copied,
    rewritten and injected) verdicts."""
    if event.kind != "connection" or event.id == PACKET_MISSING_ID or event.flow is None:
        return None
    return VERDICT_MIX[event.flow.local_port % len(VERDICT_MIX)]


def run_flows(sim: Sim, flows: list[tuple[str, Flow]], data_packets: int = 2) -> None:
    """Authorizes each flow (connect or accept), waits for the agent's verdict, sends data packets
    both ways, then ends it (endpoint closure), and waits until every copy sent to the agent was
    answered."""
    for side, flow in flows:
        callout = sim.ale_connect if side == "connect" else sim.ale_accept
        callout(flow, pid=1, payload=b"hello" if flow.protocol == 17 else None)
    for side, flow in flows:
        if wait_verdict(sim, flow, timeout=10) is None:
            raise AssertionError(f"no verdict for {flow}")
        for i in range(data_packets):
            sim.packet(flow, "outbound", b"o%d" % i)
            sim.packet(flow, "inbound", b"i%d" % i)
    for _side, flow in flows:
        sim.endpoint_close(flow, pid=1)
    if not wait_for(lambda: sim.packet_cache_len == 0, timeout=30):
        raise AssertionError(f"{sim.packet_cache_len} packets never answered")


def mixed_flows(round_: int, count: int) -> list[tuple[str, Flow]]:
    """`count` flows of every kind (TCP/UDP, v4/v6, connect/accept), unique within a round and
    reusing the same ports every round."""
    flows = []
    for i in range(count):
        port = 20000 + i
        kind = i % 4
        if kind == 0:
            flows.append(("connect", Flow("tcp", "10.0.0.5", port, f"93.184.{round_ % 200}.{i % 250 + 1}", 443)))
        elif kind == 1:
            flows.append(("connect", Flow("udp", "10.0.0.5", port, f"93.184.{round_ % 200}.{i % 250 + 1}", 53)))
        elif kind == 2:
            flows.append(("accept", Flow("tcp", "fd00::5", port, f"2606:4700::{round_ % 200:x}:{i:x}", 50000)))
        else:
            flows.append(("accept", Flow("udp", "fd00::5", port, f"2606:4700::{round_ % 200:x}:{i:x}", 50000)))
    return flows


class SteadyStateTests(LeakTestCase):
    def test_flows_back_to_baseline_after_clear_cache(self):
        """Measure the driver at rest, run 200 flows of every kind (TCP/UDP, v4/v6, both directions,
        accepted with data both ways, then ended), let the agent's ClearCache drop the connection
        cache: every per-packet resource must be released and the driver heap back at the baseline
        block count (connections, per-port lists, log lines all freed)."""
        with self.checked(mixed_policy, "clear cache steady state") as (sim, _agent):
            baseline = footprint(settle(sim))
            run_flows(sim, mixed_flows(0, 200))
            sim.send(CLEAR_CACHE)
            self.assertBackToBaseline(baseline, settle(sim), "200 flows then ClearCache")
            drain_events(sim, quiet=0.05)

    def test_churn_does_not_grow(self):
        """Thousands of flows opened and closed in rounds (400 flows a round, 6 rounds; 25 rounds
        with ZF_SOAK=1), each round ended with the agent's ClearCache. After a warm-up round the
        driver heap block count is the same after every round: nothing per flow accumulates."""
        rounds, per_round = (25, 1000) if SOAK else (6, 400)
        with self.checked(mixed_policy, "churn") as (sim, _agent):
            run_flows(sim, mixed_flows(0, per_round))
            sim.send(CLEAR_CACHE)
            baseline = footprint(settle(sim))
            drain_events(sim, quiet=0.05)
            for round_ in range(1, rounds):
                run_flows(sim, mixed_flows(round_, per_round))
                sim.send(CLEAR_CACHE)
                self.assertBackToBaseline(baseline, settle(sim), f"after churn round {round_}")
                drain_events(sim, quiet=0.05)
                sim.drain_injected()

    def test_clean_ended_connections_back_to_baseline(self):
        """In a process of its own: rounds of 200 flows, ended by endpoint closure; the clock moves
        past a minute and the agent sends CleanEndedConnections, which frees the ended connections.
        The driver heap must be back at the baseline after every round, the way an agent that never
        sends ClearCache keeps it bounded."""
        rounds = 8 if SOAK else 3
        result = run_isolated(f"""
            from test_leaks import run_flows, mixed_flows, mixed_policy
            rounds = []
            with Sim() as sim:
                generation = sim.resources()["generation"]
                attach(sim, mixed_policy)
                baseline = footprint(settle(sim))
                for round_ in range({rounds}):
                    run_flows(sim, mixed_flows(round_, 200))
                    sim.advance_clock(61_000)
                    sim.send(CLEAN_ENDED_CONNECTIONS)
                    report = settle(sim)
                    rounds.append(dict(footprint(report), active=sim.active_conn_count, errors=report["errors"]))
                    while sim.next_event(timeout=0.01) is not None:
                        pass
            done(generation=generation, baseline=baseline, rounds=rounds)
        """)
        for round_, after in enumerate(result["rounds"]):
            self.assertEqual(after["errors"], [], f"round {round_}")
            self.assertEqual(after["per_packet"], {k: 0 for k in PER_PACKET}, f"round {round_}")
            self.assertEqual(
                after["heap_allocs"],
                result["baseline"]["heap_allocs"],
                f"round {round_}: driver heap blocks {result['baseline']['heap_allocs']} -> {after['heap_allocs']};"
                f" by context {result['baseline']['heap_by_context']} -> {after['heap_by_context']}",
            )
        self.assertCleanUnload(result["generation"], "CleanEndedConnections churn", report=result["unload"])

    def test_stale_connections_are_evicted(self):
        """In a process of its own: 300 connections that never end (no closure event ever comes).
        Once they saw no traffic for their protocol's stale window, CleanEndedConnections evicts
        them, at most 100 per IP version per call, reporting each one ended: past the UDP window (5
        min) only the 150 UDP ones, past the TCP window (2 h 4 min) the TCP ones too. Repeated
        calls must bring the driver heap back to the baseline."""
        result = run_isolated(f"""
            from test_leaks import mixed_flows
            with Sim() as sim:
                generation = sim.resources()["generation"]
                attach(sim, accept_all)
                baseline = footprint(settle(sim))
                flows = mixed_flows(0, 300)
                for side, flow in flows:
                    (sim.ale_connect if side == "connect" else sim.ale_accept)(flow, pid=1, payload=b"x")
                for _, flow in flows:
                    assert wait_verdict(sim, flow, timeout=10) is not None, flow
                loaded = footprint(settle(sim))
                # Nothing looks the connections up from here on: `verdict_for` would refresh them.
                sim.advance_clock({UDP_STALE_MS + 1_000})
                for _ in range(3):
                    sim.send(CLEAN_ENDED_CONNECTIONS)
                past_udp = sim.active_conn_count
                sim.advance_clock({TCP_STALE_MS - UDP_STALE_MS})
                calls = 0
                while sim.active_conn_count and calls < 10:
                    sim.send(CLEAN_ENDED_CONNECTIONS)
                    calls += 1
                after = settle(sim)
                active = sim.active_conn_count
            done(generation=generation, baseline=baseline, loaded=loaded, after=footprint(after),
                 errors=after["errors"], calls=calls, active=active, past_udp=past_udp)
        """)
        self.assertEqual(result["past_udp"], 150, "past the UDP window only the 150 UDP connections go")
        self.assertEqual(result["active"], 0, "every stale connection was evicted")
        self.assertGreater(result["loaded"]["heap_allocs"], result["baseline"]["heap_allocs"], "the connections took heap")
        self.assertEqual(result["errors"], [])
        self.assertEqual(
            result["after"]["heap_allocs"],
            result["baseline"]["heap_allocs"],
            f"driver heap blocks {result['baseline']['heap_allocs']} -> {result['after']['heap_allocs']} after"
            f" {result['calls']} CleanEndedConnections; by context {result['baseline']['heap_by_context']}"
            f" -> {result['after']['heap_by_context']}",
        )
        self.assertCleanUnload(result["generation"], "stale eviction", report=result["unload"])


if __name__ == "__main__":
    unittest.main()
