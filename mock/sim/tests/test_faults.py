"""The driver's error paths, reached by making the mock kernel fail (zfsim.faults).

Against the real kernel every allocation, packet copy, inject, pend and filter-engine transaction
can fail; the mock answers all of them with success unless a test arms a fault. Each test here
arms one fault on the call a scenario reaches, drives the scenario with a PipeAgent attached over
the real pipe, and checks what the driver owes whatever happens:

- no packet stays pended forever: every pended operation is completed, with a verdict;
- nothing is injected twice, and nothing is injected that should not be;
- the connection cache stays sane (the verdict the agent gave, or none);
- the failure is logged (GetLogs, or the driver log read directly during the teardown);
- the driver keeps working once the fault clears.

A test whose assertion fails because the driver does something wrong is kept, asserting the right
behaviour, and marked `expectedFailure` with the issue named. Scenarios that can take the process
down (an allocation the driver cannot handle) or that move the driver's clock run in a process of
their own. `ZF_SOAK=1` runs the randomized fault mix longer and with more seeds.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import textwrap
import time
import unittest
from pathlib import Path

from support import (
    CLEAR_CACHE,
    PACKET_MISSING_ID,
    PRINT_MEMORY_STATS,
    SHUTDOWN,
    attached,
    drain_events,
    driver_logs,
    outcome_name,
    wait_injected,
)

import zfsim
from zfsim import Flow, Sim, Verdict, faults, verdict_command, wait_event, wait_for, wait_verdict

SOAK = os.environ.get("ZF_SOAK") == "1"
TESTS_DIR = Path(__file__).resolve().parent

CALLOUTS = 12  # callouts the driver registers (driver/src/callouts.rs)
RESET_MAX_ATTEMPTS = 20  # device.rs reset_filters_and_inject
VERDICT_TIMEOUT_MS = 30_000  # device.rs PACKET_VERDICT_TIMEOUT_MS (pended ALE packets only)


# ---- Policies ---------------------------------------------------------------------------------------


def answer_with(verdict: int):
    """A policy answering every pended packet (not info-only events) with `verdict`."""

    def policy(event):
        if event.kind == "connection" and event.id != PACKET_MISSING_ID:
            return verdict
        return None

    return policy


def holding(event):
    """A policy that never answers."""
    return None


# ---- Observing ----------------------------------------------------------------------------------------


def logged(lines: list[str], text: str) -> list[str]:
    """The log lines containing `text`."""
    return [line for line in lines if text in line]


def log_text(lines) -> str:
    return "\n".join(line if isinstance(line, str) else line[1] for line in lines) or "(nothing logged)"


MEMSTATS = re.compile(
    r"MemStats: connections active=(\d+) ended=(\d+) \| packet_cache=(\d+) expired=(\d+) \| "
    r"events queued=(\d+) dropped=(\d+) \| filter_reset_queue=(\d+)"
)


def mem_stats(sim: Sim) -> dict[str, int]:
    """The driver's own counters (PrintMemoryStats, read back with GetLogs)."""
    drain_events(sim, quiet=0.1)
    sim.send(PRINT_MEMORY_STATS)
    for line in driver_logs(sim):
        match = MEMSTATS.search(line)
        if match:
            keys = ("active", "ended", "packet_cache", "expired", "queued", "dropped", "filter_reset_queue")
            return dict(zip(keys, map(int, match.groups())))
    raise AssertionError("PrintMemoryStats wrote no MemStats line")


def tagged(injected, tag: bytes) -> list:
    """The injected packets carrying `tag`."""
    return [packet for packet in injected if tag in packet.data]


def stat(op: str) -> dict:
    return faults.fault_stats()[op]


# ---- Isolated processes -------------------------------------------------------------------------------

PRELUDE = textwrap.dedent(f"""
    import json, sys, time
    sys.path.insert(0, {str(TESTS_DIR)!r})
    from support import PACKET_MISSING_ID, attached, drain_events, driver_logs, wait_injected
    from zfsim import Flow, Sim, Verdict, faults, wait_event, wait_for, wait_verdict

    def answer_with(verdict):
        def policy(event):
            if event.kind == "connection" and event.id != PACKET_MISSING_ID:
                return verdict
            return None
        return policy

    def holding(event):
        return None
""")


def run_isolated(body: str, timeout: float = 90) -> subprocess.CompletedProcess:
    """Runs `body` (after PRELUDE) in a fresh Python process."""
    script = PRELUDE + textwrap.dedent(body)
    return subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=timeout)


def run_isolated_json(body: str, timeout: float = 90) -> dict:
    """Runs `body` isolated; it must succeed, and the JSON it prints last is returned."""
    result = run_isolated(body, timeout)
    if result.returncode != 0:
        raise AssertionError(f"scenario failed (exit {result.returncode}):\n{result.stderr}")
    return json.loads(result.stdout.strip().splitlines()[-1])


# ---- Base -------------------------------------------------------------------------------------------------


class FaultTest(unittest.TestCase):
    """Every test starts and ends with no fault armed and the counters at zero."""

    def setUp(self):
        faults.clear_faults()

    def tearDown(self):
        faults.clear_faults()

    def assert_still_works(self, sim: Sim, port: int = 59000):
        """The fault is gone: a new outbound UDP connect pends, the agent's verdict lands, and the
        pended datagram is released exactly once. Needs a policy that answers."""
        flow = Flow("udp", "10.9.9.9", port, "198.51.100.7", 53)
        tag = b"after-the-fault-%d" % port
        outcome = sim.ale_connect(flow, pid=99, payload=tag)
        self.assertTrue(outcome.absorb, f"a new connect must pend once the fault is gone, got {outcome!r}")
        self.assertIsNotNone(wait_verdict(sim, flow), "the agent's verdict never landed after the fault")
        released = tagged(wait_injected(sim), tag)
        self.assertEqual(len(released), 1, "the pended connect must be released exactly once")
        self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0), "a packet stayed pended after the fault")

    def assert_load_fails(self, op: str, **rule):
        """Arms `op` before the load: the load must fail and `Sim` raise, having hit the fault."""
        faults.fail(op, **rule)
        with self.assertRaises(RuntimeError, msg=f"a failing {op} must fail the load"):
            Sim()
        self.assertGreaterEqual(stat(op)["failures"], 1, f"the load never reached {op}")
        self.assertFalse(stat(op)["armed"], "a failed load must disarm its faults for the next one")

    def assert_next_load_works(self):
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            self.assertTrue(sim.filter_engine()["committed"], "the next load did not commit its filters")
            self.assert_still_works(sim)


# ==== Loading (driver_entry) ===============================================================================


class LoadFaultTests(FaultTest):
    """driver_entry (entry.rs) and Device::new (device.rs): any step can fail. The load must then
    fail cleanly (DriverEntry returns an error and the Sim raises), leave nothing registered with
    WFP and no thread behind, and a later load must succeed."""

    def test_create_device_fails(self):
        """IoCreateDevice / IoCreateSymbolicLink fail (e.g. STATUS_OBJECT_NAME_COLLISION: a device of
        the same name is left from an instance that did not unload). Real: interface::
        init_driver_object returns the error. entry.rs:36 returns STATUS_FAILED_DRIVER_ENTRY before
        anything else is created."""
        self.assert_load_fails("create_device")
        self.assertEqual(stat("ioqueue_new")["calls"], 0, "nothing may be created after the device failed")
        self.assert_next_load_works()

    def test_event_queue_allocation_fails(self):
        """The event queue's preallocation (IOQueue::new, MAX_EVENTS entries of nonpaged pool) fails.
        Device::new (device.rs:107) fails before the filter engine is opened; entry.rs:61 deletes the
        device again."""
        self.assert_load_fails("ioqueue_new")
        self.assertEqual(stat("filter_engine_open")["calls"], 0, "the engine must not be opened after it")
        self.assert_next_load_works()

    def test_filter_engine_open_fails(self):
        """FwpmEngineOpen0 fails (the Base Filtering Engine is not running, or out of memory).
        device.rs:110 maps it to a load failure before anything is registered."""
        self.assert_load_fails("filter_engine_open")
        self.assertEqual(stat("commit")["calls"], 0, "nothing may be registered without an engine")
        self.assert_next_load_works()

    def test_commit_fails(self):
        """The registration transaction fails (a callout or filter add, or the commit itself, e.g.
        STATUS_FWP_ALREADY_EXISTS for a sublayer left by a crashed instance). device.rs:115 fails the
        load; the dropped engine's failsafe (FilterEngine::drop) leaves nothing registered."""
        self.assert_load_fails("commit", status="STATUS_FWP_ALREADY_EXISTS")
        self.assertEqual(stat("worker_start")["calls"], 0, "the worker must not start after a failed commit")
        report = faults.engine_drop_report()
        self.assertEqual(
            (report["filters_left"], report["callouts_left"]), (0, 0), "a failed load left WFP registrations"
        )
        self.assert_next_load_works()

    def test_commit_waits_out_a_transaction_in_progress(self):
        """FwpmTransactionBegin0 returns STATUS_FWP_TXN_IN_PROGRESS (another transaction holds the
        session, e.g. a filter reset). The real begin_write_retrying waits 10 ms and tries again, up
        to 20 times; three busy attempts must not fail the load."""
        faults.fail("commit", count=3, status="STATUS_FWP_TXN_IN_PROGRESS")
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            self.assertEqual(
                stat("commit"), {"calls": 4, "failures": 3, "armed": False}, "commit retried wrong"
            )
            self.assertTrue(sim.filter_engine()["committed"])
            self.assert_still_works(sim)

    def test_commit_gives_up_on_a_transaction_that_never_ends(self):
        """The session stays busy: after 20 attempts the commit gives up and the load fails cleanly,
        after exactly 20 attempts (bounded, not a hang)."""
        self.assert_load_fails("commit", every=1, status="STATUS_FWP_TXN_IN_PROGRESS")
        self.assertEqual(stat("commit")["calls"], RESET_MAX_ATTEMPTS, "the commit must try exactly 20 times")
        self.assert_next_load_works()

    def test_callout_registration_fails_midway(self):
        """FwpsCalloutRegister fails for the 6th callout (e.g. STATUS_FWP_ALREADY_EXISTS: a callout
        GUID still registered by an instance that did not unload). Callout registration is not part
        of the transaction: the five registered before stay registered while their filters are
        rolled back. device.rs:115 fails the load, and the engine's drop must unregister those five,
        or they would stay registered for a driver that is gone."""
        self.assert_load_fails("register_callout", skip=5, status="STATUS_FWP_ALREADY_EXISTS")
        report = faults.engine_drop_report()
        self.assertEqual(
            (report["filters_left"], report["callouts_left"]), (0, 0), "a failed load stranded callouts"
        )
        self.assertEqual(
            stat("unregister_callouts")["calls"], 5, "exactly the five registered callouts are removed"
        )
        self.assert_next_load_works()

    def test_maintenance_thread_creation_fails(self):
        """PsCreateSystemThread fails for the maintenance worker (device.rs:121). By then the callouts
        and filters are registered; the load must fail and drop them (the engine's failsafe), not leave
        them registered for an unloaded driver."""
        self.assert_load_fails("worker_start")
        report = faults.engine_drop_report()
        self.assertEqual(
            (report["filters_left"], report["callouts_left"]), (0, 0), "a failed load left WFP registrations"
        )
        self.assert_next_load_works()

    def test_connection_cache_allocation_fails(self):
        """One of the four 64K-port arrays of the connection cache (alloc_zeroed, about 1.5 MB each)
        is refused: connection_cache.rs:33 returns the error, device.rs:128 fails the load after the
        filter engine and the worker were created, and both must be undone (the worker stops when
        dropped, the engine's failsafe unregisters). The first large allocation at load is the packet
        cache's (see the next test), so the arrays are the 2nd to 5th."""
        for skip in (1, 2, 3, 4):
            with self.subTest(port_array=skip):
                faults.clear_faults()
                self.assert_load_fails("alloc_large", skip=skip)
                report = faults.engine_drop_report()
                self.assertEqual((report["filters_left"], report["callouts_left"]), (0, 0))
        faults.clear_faults()
        self.assert_next_load_works()

    # ZF-14 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_packet_cache_allocation_fails(self):
        """ISSUE (driver bug, low): the packet cache preallocates MAX_PENDING_PACKETS entries (about
        3.5 MB, id_cache.rs:44 `VecDeque::with_capacity`) with an infallible allocation, so a refused
        allocation at load is a panic (a bugcheck in the kernel) instead of a failed load like the
        connection cache's (connection_cache.rs:33 checks for null). Nonpaged pool can run short at
        boot. Expected: DriverEntry fails cleanly, the Sim raises, and the process survives."""
        result = run_isolated("""
            faults.fail("alloc_large")
            try:
                Sim()
                print("loaded")
            except RuntimeError as err:
                print("load failed:", err)
            with Sim() as sim:
                print("next load works")
        """)
        self.assertEqual(
            result.returncode, 0, f"the process died on the refused allocation:\n{result.stderr.strip()}"
        )
        self.assertIn("load failed", result.stdout)
        self.assertIn("next load works", result.stdout)


# ==== ALE: pending the first packet =========================================================================


class AlePendFaultTests(FaultTest):
    """FwpsPendOperation0 fails at the ALE auth layers (STATUS_FWP_CANNOT_PEND: the classify cannot
    be pended, e.g. a completion handle already used; or out of resources). save_packet_outbound /
    save_packet_inbound return the error and the callout logs it (ale_callouts.rs:273, :339, :417)
    and blocks the packet."""

    FLOWS = {
        "outbound udp v4": ("connect", Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 53)),
        "outbound tcp v4": ("connect", Flow("tcp", "10.0.0.5", 50001, "93.184.215.14", 443)),
        "outbound udp v6": ("connect", Flow("udp", "fd00::5", 50002, "2606:4700::1111", 53)),
        "inbound udp v4": ("accept", Flow("udp", "10.0.0.5", 5353, "93.184.215.20", 40000)),
        "inbound tcp v6": ("accept", Flow("tcp", "fd00::5", 8443, "2606:4700::2222", 40001)),
    }

    def classify(self, sim, kind, flow, payload):
        run = sim.ale_connect if kind == "connect" else sim.ale_accept
        return run(flow, pid=77, payload=payload)

    def test_pend_failure_blocks_and_is_logged(self):
        """The packet is blocked (not permitted unseen), nothing is left in the packet cache that no
        event announces, nothing is injected, the error is logged, and new connections still pend."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            for port, (name, (kind, flow)) in enumerate(self.FLOWS.items()):
                with self.subTest(name):
                    faults.clear_faults()
                    drain_events(sim, quiet=0.1)
                    sim.fail("pend_operation")
                    outcome = self.classify(sim, kind, flow, b"first-" + name.encode())
                    self.assertFalse(
                        outcome.permit, f"a packet that could not be pended was let through: {outcome!r}"
                    )
                    self.assertTrue(
                        outcome.block, f"a packet that could not be pended must be blocked: {outcome!r}"
                    )
                    self.assertEqual(
                        sim.packet_cache_len, 0, "a packet that was never pended sits in the cache"
                    )
                    events = [
                        e for e in drain_events(sim) if e.kind == "connection" and e.id != PACKET_MISSING_ID
                    ]
                    self.assertEqual(events, [], "the agent was asked about a packet that is not pended")
                    lines = driver_logs(sim)
                    self.assertTrue(
                        logged(lines, "failed to pend packet") and logged(lines, "STATUS_FWP_CANNOT_PEND"),
                        f"the failed pend was not logged:\n{log_text(lines)}",
                    )
                    self.assertEqual(
                        sim.drain_injected(), [], "nothing may be injected for an unpended packet"
                    )
                    self.assert_still_works(sim, port=59000 + port)

    # ZF-15 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_outbound_retry_after_a_failed_pend_is_pended_again(self):
        """ISSUE (driver bug, low): ale_callouts.rs:267 caches the connection (UNDECIDED) before
        pending it, and the error path (:272-274) leaves it there. The application's retry then finds
        an UNDECIDED connection and takes the "existed before the driver" branch (:201): it is
        PERMITTED at ALE with an info-only event instead of being pended for a verdict (the packet
        layer still holds its data packets, so traffic is not let out unseen, but the connect itself
        is no longer held). The backlog path right above (:261-264) fails closed *without caching*
        so that "a retry is classified afresh"; a failed pend should do the same. Expected: nothing
        cached, and the retry pends with a real packet id."""
        with attached(holding) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 50010, "93.184.215.14", 53)
            sim.fail("pend_operation")
            sim.ale_connect(flow, pid=5, payload=b"first")
            self.assertIsNone(
                sim.verdict_for(flow), "a connection that could not be pended stays cached (UNDECIDED)"
            )
            retry = sim.ale_connect(flow, pid=5, payload=b"retry")
            self.assertTrue(
                retry.absorb, f"the retry must be pended for a verdict, got {outcome_name(retry)}"
            )
            asked = wait_event(sim, lambda e: e.kind == "connection" and e.flow == flow, timeout=2)
            self.assertIsNotNone(asked)
            self.assertNotEqual(asked.id, PACKET_MISSING_ID, "the retry was only announced, not pended")

    def test_event_queue_refuses_the_pend_event(self):
        """A connect and an accept are pended but the event queue refuses their events (it filled up
        after the callout checked is_backlogged). Device::queue_packet leaves a pended ALE operation
        in the cache rather than completing it inside its own classify (which would reenter it), so
        the agent never hears of it and it waits out the verdict timeout: the drops are counted, and
        after 30 s the maintenance pass releases each exactly once (Device::resolve_unanswered). The
        connect's connection stays UNDECIDED, so the connect goes on and its next packet is held at
        the packet layer for a verdict; the accept's is FAILED (the release is blocked by it). Runs
        in its own process: it moves the clock."""
        state = run_isolated_json(f"""
            with Sim() as sim:
                connect = Flow("udp", "10.0.0.5", 50030, "93.184.215.15", 53)
                accept = Flow("udp", "10.0.0.5", 5354, "93.184.215.16", 40030)
                faults.fail("ioqueue_push", count=2)
                assert sim.ale_connect(connect, pid=5, payload=b"unheard-out").absorb
                assert sim.ale_accept(accept, pid=5, payload=b"unheard-in").absorb
                held = sim.packet_cache_len
                sim.send(bytes([7]))  # PrintMemoryStats
                stats = [line for _, line in faults.take_driver_log() if "MemStats" in line]
                time.sleep(1.5)  # a maintenance pass before the timeout must not touch them
                still_held = sim.packet_cache_len
                sim.advance_clock({VERDICT_TIMEOUT_MS + 1000})
                wait_for(lambda: sim.packet_cache_len == 0)
                time.sleep(1.5)
                injected = sim.drain_injected()
                pending = sim.packet_cache_len
                verdicts = [int(sim.verdict_for(connect)), int(sim.verdict_for(accept))]
                log = [line for _, line in faults.take_driver_log()]
                next_packet = sim.packet(connect, "outbound", b"next").absorb
                print(json.dumps({{
                    "held": held, "still_held": still_held, "stats": stats,
                    "pending": pending,
                    "verdicts": verdicts,
                    "released": [sum(b"unheard-out" in p.data for p in injected),
                                 sum(b"unheard-in" in p.data for p in injected)],
                    "log": log,
                    "next_held": [next_packet, sim.packet_cache_len],
                }}))
        """)
        self.assertEqual(
            (state["held"], state["still_held"]), (2, 2), "the pended packets must wait for their timeout"
        )
        self.assertTrue(
            state["stats"] and "dropped=2" in state["stats"][0],
            f"the refused events were not counted: {state['stats']}",
        )
        self.assertEqual(state["pending"], 0, "the unheard packets never expired")
        self.assertEqual(state["verdicts"], [Verdict.UNDECIDED, Verdict.FAILED])
        self.assertEqual(state["released"], [1, 1], "each expired packet must be released exactly once")
        self.assertTrue(logged(state["log"], "no verdict for 2 pended ALE packet(s)"), log_text(state["log"]))
        self.assertEqual(
            state["next_held"], [True, 1], "the connect's next packet must be held for a verdict"
        )

    def test_inbound_retry_after_a_failed_pend_reaches_the_agent(self):
        """Inbound, the retry after a failed pend finds the stale UNDECIDED entry and is captured as
        "another packet of a pended connection" (ale_callouts.rs:323, pend_filter_rest): the agent
        still gets it with a packet id, and its verdict releases it through a filter reset exactly
        once."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 5353, "93.184.215.21", 40010)
            sim.fail("pend_operation")
            sim.ale_accept(flow, pid=5, payload=b"first")
            self.assertTrue(sim.ale_accept(flow, pid=5, payload=b"retry").absorb, "the retry must be held")
            self.assertEqual(wait_verdict(sim, flow), Verdict.ACCEPT)
            released = tagged(wait_injected(sim), b"retry")
            self.assertEqual(len(released), 1, "the retried packet must be released exactly once")
            self.assertEqual(
                tagged(sim.drain_injected(), b"first"), [], "the packet that failed to pend reappeared"
            )
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))


# ==== ALE: capturing the packet (clone, retreat) ===========================================================


class AleCaptureFaultTests(FaultTest):
    """The pended packet is copied for its later reinjection (create_packet_list,
    ale_callouts.rs:490): inbound the net buffer is first retreated over the IP and transport headers
    (NdisRetreatNetBufferDataStart, NDIS_STATUS_RESOURCES when it would need an allocation), then
    cloned (Injector::from_ale_callout: FwpsAllocateCloneNetBufferList / buffer allocation). Either
    can fail under memory pressure. The connection is then pended without a packet: the agent still
    decides, but nothing can be reinjected."""

    CASES = {
        "outbound clone": (
            "connect", "clone_net_buffer", Flow("udp", "10.0.0.5", 50020, "93.184.215.14", 53)
        ),
        "inbound clone": (
            "accept", "clone_net_buffer", Flow("udp", "10.0.0.5", 5354, "93.184.215.22", 40020)
        ),
        "inbound retreat": ("accept", "retreat", Flow("udp", "10.0.0.5", 5355, "93.184.215.23", 40021)),
    }

    def run_case(self, sim, kind, op, flow):
        sim.fail(op)
        run = sim.ale_connect if kind == "connect" else sim.ale_accept
        outcome = run(flow, pid=8, payload=b"captured")
        self.assertEqual(stat(op)["failures"], 1, f"the capture never reached {op}")
        return outcome

    def test_capture_failure_still_resolves_the_connection(self):
        """The pend itself works, so the connection must still be decided by the agent and the pended
        operation completed: the packet leaves the cache, the verdict is stored, and nothing (in
        particular no empty or stale packet) is injected for it."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            for port, (name, (kind, op, flow)) in enumerate(self.CASES.items()):
                with self.subTest(name):
                    faults.clear_faults()
                    outcome = self.run_case(sim, kind, op, flow)
                    self.assertTrue(outcome.absorb, f"the connection must still pend: {outcome!r}")
                    self.assertEqual(
                        wait_verdict(sim, flow), Verdict.ACCEPT, "the agent's verdict never landed"
                    )
                    self.assertTrue(
                        wait_for(lambda: sim.packet_cache_len == 0), "the pended operation was not completed"
                    )
                    self.assertEqual(
                        wait_injected(sim, count=0, settle=0.3), [],
                        "a packet that was never captured was injected",
                    )
                    self.assert_still_works(sim, port=59010 + port)

    def test_failed_retreat_is_logged(self):
        """ale_callouts.rs:532 logs the failed retreat."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            kind, op, flow = self.CASES["inbound retreat"]
            self.run_case(sim, kind, op, flow)
            lines = driver_logs(sim)
            self.assertTrue(logged(lines, "failed to retreat net buffer"), f"not logged:\n{log_text(lines)}")

    # ZF-16 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_failed_clone_is_logged(self):
        """ISSUE (driver bug, low: a silent failure): create_packet_list ends with
        `Injector::from_ale_callout(...).ok()` (ale_callouts.rs:543-553), discarding the clone's
        error. The connection is pended without its packet and, once allowed, its first datagram
        (UDP) or SYN payload is silently lost: nothing in the log says why. Expected: the error is
        logged like the retreat failure right above it."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            for name in ("outbound clone", "inbound clone"):
                kind, op, flow = self.CASES[name]
                self.run_case(sim, kind, op, flow)
                wait_verdict(sim, flow)
                lines = driver_logs(sim)
                self.assertTrue(
                    logged(lines, "clone"), f"{name}: the failed copy was not logged:\n{log_text(lines)}"
                )


# ==== The IP packet layer ===================================================================================


class PacketLayerFaultTests(FaultTest):
    """packet_callouts.rs ip_packet_layer: inbound packets are retreated to their IP header, and
    packets of connections with a temporary verdict (and every non-TCP/UDP packet) are cloned and
    sent to the agent; redirected connections get a redirected clone injected in place of the
    original. A failure must block the packet (fail closed), log it, and leave nothing pended."""

    def accepted_flow(self, sim, flow, direction="connect"):
        """A connection the agent ACCEPTed (temporary: its packets are still sent to the agent)."""
        run = sim.ale_connect if direction == "connect" else sim.ale_accept
        self.assertTrue(run(flow, pid=3, payload=b"open").absorb)
        self.assertEqual(wait_verdict(sim, flow), Verdict.ACCEPT)
        wait_injected(sim)  # the released ALE packet
        drain_events(sim, quiet=0.1)

    def assert_blocked_quietly(self, sim, outcome, error: str):
        self.assertTrue(
            outcome.block and outcome.absorb, f"the packet must be blocked and absorbed: {outcome!r}"
        )
        self.assertEqual(
            sim.packet_cache_len, 0, "nothing may stay pended for a packet that was not captured"
        )
        events = [e for e in drain_events(sim) if e.kind == "connection"]
        self.assertEqual(events, [], "the agent was asked about a packet that was not captured")
        lines = driver_logs(sim)
        self.assertTrue(logged(lines, error), f"{error!r} was not logged:\n{log_text(lines)}")
        self.assertEqual(sim.drain_injected(), [], "a packet that failed was injected anyway")

    def test_inbound_retreat_fails(self):
        """The retreat back to the IP header fails (packet_callouts.rs:184): the packet cannot be
        parsed, so it is blocked (:186) rather than classified from a shifted buffer."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 5400, "93.184.215.30", 40100)
            self.accepted_flow(sim, flow, "accept")
            sim.fail("retreat")
            outcome = sim.packet(flow, "inbound", b"lost")
            self.assert_blocked_quietly(sim, outcome, "failed to retreat net buffer")
            # The next packet is inspected again.
            self.assertTrue(sim.packet(flow, "inbound", b"next").absorb)
            self.assertEqual(
                len(tagged(wait_injected(sim), b"next")), 1, "the next packet must go through once"
            )

    def test_temporary_verdict_clone_fails(self):
        """Cloning a packet of an ACCEPTed (temporary) connection for the agent fails
        (packet_callouts.rs:304): the packet is already blocked (:286, "if clone fails, it should not
        allow the packet")."""
        for direction, flow in (
            ("outbound", Flow("udp", "10.0.0.5", 50100, "93.184.215.31", 53)),
            ("inbound", Flow("udp", "10.0.0.5", 5401, "93.184.215.32", 40101)),
        ):
            with self.subTest(direction), attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
                self.accepted_flow(sim, flow, "connect" if direction == "outbound" else "accept")
                sim.fail("clone_net_buffer")
                outcome = sim.packet(flow, direction, b"lost")
                self.assert_blocked_quietly(sim, outcome, "failed to clone packet")
                self.assertTrue(sim.packet(flow, direction, b"next").absorb)
                self.assertEqual(
                    len(tagged(wait_injected(sim), b"next")), 1, "the next packet must go through once"
                )

    def test_icmp_clone_fails(self):
        """Every ICMP packet is a temporary verdict sent to the agent; a failed clone blocks it."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            flow = Flow("icmp", "10.0.0.5", 0, "93.184.215.33", 0)
            sim.fail("clone_net_buffer")
            outcome = sim.packet(flow, "outbound", bytes([8, 0, 0, 0, 0, 1, 0, 1]) + b"lost")
            self.assert_blocked_quietly(sim, outcome, "failed to clone packet")
            sim.packet(flow, "outbound", bytes([8, 0, 0, 0, 0, 1, 0, 2]) + b"next")
            self.assertEqual(len(tagged(wait_injected(sim), b"next")), 1)

    def redirected_flow(self, sim):
        flow = Flow("udp", "10.0.0.5", 50110, "93.184.215.34", 53)
        self.assertTrue(sim.ale_connect(flow, pid=3, payload=b"open").absorb)
        self.assertEqual(wait_verdict(sim, flow), Verdict.REDIRECT_NAME_SERVER)
        wait_injected(sim)
        drain_events(sim, quiet=0.1)
        return flow

    def test_redirect_clone_fails(self):
        """A REDIRECT_NAME_SERVER connection: each packet's clone is rewritten and injected, the
        original absorbed (packet_callouts.rs:239-263). When the clone fails the original is still
        absorbed (it must not reach the original destination) and the failure logged (:257)."""
        with attached(answer_with(Verdict.REDIRECT_NAME_SERVER)) as (sim, _agent):
            flow = self.redirected_flow(sim)
            sim.fail("clone_net_buffer")
            outcome = sim.packet(flow, "outbound", b"lost")
            self.assert_blocked_quietly(sim, outcome, "failed to clone packet")
            sim.packet(flow, "outbound", b"next")
            self.assertEqual(
                len(tagged(wait_injected(sim), b"next")), 1, "the next packet must be redirected once"
            )

    def test_redirect_inject_fails(self):
        """The redirected clone's injection (FwpsInjectNetworkSendAsync0) fails, e.g.
        STATUS_FWP_INJECT_HANDLE_CLOSING while the stack tears down: the original stays absorbed and
        the failure is logged (packet_callouts.rs:254)."""
        with attached(answer_with(Verdict.REDIRECT_NAME_SERVER)) as (sim, _agent):
            flow = self.redirected_flow(sim)
            sim.fail("inject_network", status="STATUS_FWP_INJECT_HANDLE_CLOSING")
            outcome = sim.packet(flow, "outbound", b"lost")
            self.assert_blocked_quietly(sim, outcome, "failed to inject packet")
            sim.packet(flow, "outbound", b"next")
            self.assertEqual(len(tagged(wait_injected(sim), b"next")), 1)

    def test_event_queue_refuses_a_packet_event(self):
        """The event queue refuses the event of a captured packet-layer packet (it filled up after
        the callout checked is_backlogged). device.rs:172 drops the copy from the packet cache: the
        packet stays blocked, nothing waits for a verdict nobody will send, and the drop is counted
        (PrintMemoryStats `dropped`)."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 50120, "93.184.215.35", 53)
            self.accepted_flow(sim, flow)
            sim.fail("ioqueue_push")
            outcome = sim.packet(flow, "outbound", b"lost")
            self.assertTrue(outcome.absorb, f"the packet must stay blocked: {outcome!r}")
            self.assertEqual(sim.packet_cache_len, 0, "a packet nobody heard of waits for a verdict")
            self.assertEqual(mem_stats(sim)["dropped"], 1, "the refused event was not counted")
            self.assertEqual(sim.drain_injected(), [])
            sim.packet(flow, "outbound", b"next")
            self.assertEqual(len(tagged(wait_injected(sim), b"next")), 1)

    def test_event_queue_refuses_a_connection_end_event(self):
        """The queue refuses an endpoint-closure event: the connection must still end (it is not
        kept active forever), only its end report is lost, and counted as dropped."""
        with attached(answer_with(Verdict.PERMANENT_ACCEPT)) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50130, "93.184.215.36", 443)
            sim.ale_connect(flow, pid=3)
            wait_verdict(sim, flow)
            active = sim.active_conn_count
            sim.fail("ioqueue_push")
            sim.endpoint_close(flow, pid=3)
            self.assertEqual(sim.active_conn_count, active - 1, "the connection must end without its event")
            self.assertEqual([e for e in drain_events(sim) if e.kind == "connection_end"], [])
            self.assertEqual(mem_stats(sim)["dropped"], 1)


# ==== Releasing pended packets (the verdict) ===============================================================


class VerdictInjectFaultTests(FaultTest):
    """The agent's verdict releases the pended packet: an ALE packet is completed
    (FwpsCompleteOperation0) and reinjected (FwpsInjectTransport*Async), a packet-layer copy is
    injected (FwpsInjectNetwork*Async0) if accepted. An inject can fail (STATUS_FWP_INJECT_HANDLE_
    CLOSING / _STALE, STATUS_INSUFFICIENT_RESOURCES). The operation was completed either way, so
    nothing may stay pended; the failure must be logged (device.rs:330, :342, :349, :355)."""

    def test_ale_release_inject_fails(self):
        """For an accepting, a blocking and a redirecting verdict: the verdict is stored, the pended
        connect completed (gone from the packet cache), nothing injected, the failure logged."""
        for verdict in (Verdict.ACCEPT, Verdict.PERMANENT_ACCEPT, Verdict.BLOCK, Verdict.PERMANENT_DROP,
                        Verdict.REDIRECT_TUNNEL):
            with self.subTest(verdict=verdict.name), attached(answer_with(verdict)) as (sim, _agent):
                faults.clear_faults()
                flow = Flow("udp", "10.0.0.5", 50200, "93.184.215.40", 53)
                sim.fail("inject_transport", status="STATUS_FWP_INJECT_HANDLE_STALE")
                self.assertTrue(sim.ale_connect(flow, pid=4, payload=b"held").absorb)
                self.assertEqual(wait_verdict(sim, flow), verdict, "the verdict must be stored")
                self.assertTrue(
                    wait_for(lambda: sim.packet_cache_len == 0), "the pended connect was not completed"
                )
                self.assertEqual(
                    wait_injected(sim, count=0, settle=0.3), [], "a failed inject still showed up"
                )
                lines = driver_logs(sim)
                self.assertTrue(
                    logged(lines, "failed to inject packet")
                    and logged(lines, "STATUS_FWP_INJECT_HANDLE_STALE"),
                    f"the failed release was not logged:\n{log_text(lines)}",
                )
                self.assertEqual(stat("inject_transport")["failures"], 1)

    def test_packet_layer_release_inject_fails(self):
        """A packet-layer copy the agent accepts (temporary verdict) fails to inject: logged, gone from
        the packet cache, the next one goes out once."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 50210, "93.184.215.41", 53)
            sim.ale_connect(flow, pid=4, payload=b"open")
            wait_verdict(sim, flow)
            wait_injected(sim)
            sim.fail("inject_network")
            self.assertTrue(sim.packet(flow, "outbound", b"lost").absorb)
            self.assertTrue(
                wait_for(lambda: stat("inject_network")["failures"] == 1), "the verdict never injected"
            )
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            lines = driver_logs(sim)
            self.assertTrue(logged(lines, "failed to inject packet"), f"not logged:\n{log_text(lines)}")
            self.assertEqual(sim.drain_injected(), [])
            sim.packet(flow, "outbound", b"next")
            self.assertEqual(len(tagged(wait_injected(sim), b"next")), 1)

    def test_packet_layer_redirect_verdict_inject_fails(self):
        """A packet-layer packet answered with a redirect (device.rs:335-343): the redirected copy
        fails to inject; logged and nothing left pended."""
        with attached(answer_with(Verdict.REDIRECT_NAME_SERVER)) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 50220, "93.184.215.42", 53)
            # Reauthorized: cached UNDECIDED without a pend, so the data packet is the one pended.
            self.assertTrue(sim.ale_connect(flow, pid=4, reauth=True).permit)
            sim.fail("inject_network")
            self.assertTrue(sim.packet(flow, "outbound", b"lost").absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.REDIRECT_NAME_SERVER)
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            lines = driver_logs(sim)
            self.assertTrue(logged(lines, "failed to inject packet"), f"not logged:\n{log_text(lines)}")
            self.assertEqual(sim.drain_injected(), [])

    def test_expiry_release_inject_fails(self):
        """An unanswered pended connect expires after 30 s (device.rs expire_unanswered_packets): it
        is reinjected and its connection left UNDECIDED (Device::resolve_unanswered); that inject
        fails. Logged ("failed to inject packet"), and the packet does not come back on the next
        maintenance pass."""
        state = run_isolated_json(f"""
            with Sim() as sim:
                flow = Flow("udp", "10.0.0.5", 50230, "93.184.215.43", 53)
                assert sim.ale_connect(flow, pid=4, payload=b"held").absorb
                faults.fail("inject_transport")
                sim.advance_clock({VERDICT_TIMEOUT_MS + 1000})
                wait_for(lambda: faults.fault_stats()["inject_transport"]["failures"] == 1)
                time.sleep(1.5)  # another maintenance pass
                print(json.dumps({{
                    "pending": sim.packet_cache_len,
                    "verdict": int(sim.verdict_for(flow)),
                    "injected": len(sim.drain_injected()),
                    "inject_calls": faults.fault_stats()["inject_transport"]["calls"],
                    "log": [line for _, line in faults.take_driver_log()],
                }}))
        """)
        self.assertEqual(state["pending"], 0, "the expired packet is still pended")
        self.assertEqual(state["verdict"], Verdict.UNDECIDED)
        self.assertEqual(state["injected"], 0)
        self.assertEqual(state["inject_calls"], 1, "the expired packet was released more than once")
        self.assertTrue(logged(state["log"], "no verdict for 1 pended ALE packet(s)"), log_text(state["log"]))
        self.assertTrue(logged(state["log"], "failed to inject packet"), log_text(state["log"]))


# ==== The filter reset (reauthorized connections) ===========================================================


class FilterResetFaultTests(FaultTest):
    """A reauthorized inbound connection cannot be pended (no completion handle): it is held by the
    filter that blocked it (pend_filter_rest) until all filters are reset, which WFP does in a write
    transaction (FilterEngine::reset_all_filters). Only one transaction can be open per session, so
    the reset can fail with STATUS_FWP_TXN_IN_PROGRESS; device.rs reset_filters_and_inject and
    filter_reset_queue.rs queue the held connections and retry every 10 ms, up to 20 attempts per
    batch, then give up on the batch. Any other failure drops the batch at once."""

    def reauth(self, sim, port: int, tag: bytes) -> Flow:
        flow = Flow("tcp", "10.0.0.5", 443, "93.184.215.50", port)
        outcome = sim.ale_accept(flow, pid=6, reauth=True, payload=tag)
        self.assertTrue(outcome.absorb, f"a reauthorized inbound connection must be held: {outcome!r}")
        return flow

    def released(self, sim, tag: bytes, count: int = 1) -> list:
        return tagged(wait_injected(sim, count=count, settle=0.4), tag)

    def assert_queue_empty(self, sim):
        self.assertEqual(
            mem_stats(sim)["filter_reset_queue"], 0, "connections were left in the filter reset queue"
        )

    def test_reset_retried_after_a_transaction_in_progress(self):
        """One busy attempt: the reset is retried and the held packet released exactly once."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("reset_all_filters", count=1)
            flow = self.reauth(sim, 41000, b"held-1")
            self.assertEqual(wait_verdict(sim, flow), Verdict.ACCEPT)
            self.assertEqual(len(self.released(sim, b"held-1")), 1, "the held packet must be released once")
            self.assertEqual(stat("reset_all_filters")["calls"], 2)
            self.assert_queue_empty(sim)
            lines = driver_logs(sim)
            self.assertEqual(
                logged(lines, "filter reset"), [], f"a retried reset is not an error:\n{log_text(lines)}"
            )

    def test_reset_succeeds_on_the_last_attempt(self):
        """19 busy attempts: the 20th still runs and releases the packet (the bound is inclusive)."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("reset_all_filters", count=RESET_MAX_ATTEMPTS - 1)
            flow = self.reauth(sim, 41001, b"held-19")
            self.assertEqual(wait_verdict(sim, flow), Verdict.ACCEPT)
            self.assertEqual(len(self.released(sim, b"held-19")), 1)
            self.assertEqual(stat("reset_all_filters")["calls"], RESET_MAX_ATTEMPTS)
            self.assert_queue_empty(sim)

    def test_reset_gives_up_after_twenty_attempts(self):
        """20 busy attempts: the batch is given up, logged with its size, its packet freed (never
        injected later), the queue emptied and the drain claim released: the next held connection is
        reset and released normally."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("reset_all_filters", count=RESET_MAX_ATTEMPTS)
            flow = self.reauth(sim, 41002, b"held-20")
            self.assertEqual(
                wait_verdict(sim, flow), Verdict.ACCEPT, "the verdict is stored even if the reset fails"
            )
            self.assertTrue(wait_for(lambda: stat("reset_all_filters")["calls"] == RESET_MAX_ATTEMPTS))
            self.assertEqual(self.released(sim, b"held-20", count=0), [], "a given-up packet was injected")
            lines = driver_logs(sim)
            self.assertTrue(
                logged(lines, "giving up on the filter reset after 20 attempts, dropping 1 packet(s)"),
                f"the given-up reset was not logged:\n{log_text(lines)}",
            )
            self.assert_queue_empty(sim)
            self.assertEqual(sim.packet_cache_len, 0)
            # The fault is used up: the next held connection goes through.
            self.reauth(sim, 41003, b"held-next")
            self.assertEqual(
                len(self.released(sim, b"held-next")), 1, "the next held connection was not released"
            )
            self.assertEqual(self.released(sim, b"held-20", count=0), [], "the given-up packet came back")
            self.assert_still_works(sim)

    def test_reset_never_succeeding_does_not_hang(self):
        """The session stays busy for good: every batch gives up after 20 attempts (about 200 ms),
        the verdict write returns, and the agent's next verdicts are still applied: the command path
        is never stuck in the retry loop."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("reset_all_filters", every=1)
            started = time.monotonic()
            self.reauth(sim, 41010, b"forever-1")
            self.reauth(sim, 41011, b"forever-2")
            self.assertTrue(
                wait_for(lambda: stat("reset_all_filters")["calls"] >= 2 * RESET_MAX_ATTEMPTS, timeout=5),
                f"the resets did not end: {stat('reset_all_filters')}",
            )
            self.assertLess(time.monotonic() - started, 5, "giving up took far too long")
            # A regular pend is still answered and released while the resets keep failing.
            flow = Flow("udp", "10.0.0.5", 50300, "93.184.215.51", 53)
            sim.ale_connect(flow, pid=6, payload=b"regular")
            self.assertEqual(wait_verdict(sim, flow), Verdict.ACCEPT)
            self.assertEqual(len(tagged(wait_injected(sim), b"regular")), 1)
            self.assertEqual(
                stat("reset_all_filters")["calls"], 2 * RESET_MAX_ATTEMPTS, "a batch was retried past 20"
            )
            lines = driver_logs(sim)
            self.assertEqual(len(logged(lines, "giving up on the filter reset")), 2, log_text(lines))
            self.assert_queue_empty(sim)
            sim.clear_faults()
            self.reauth(sim, 41012, b"forever-3")
            self.assertEqual(
                len(self.released(sim, b"forever-3")), 1, "no reset worked once the session was free"
            )

    def test_reset_hard_failure_drops_the_batch(self):
        """A failure that is not TXN_IN_PROGRESS (e.g. a filter add failing in the transaction) is not
        retried: the batch is dropped and logged with the status, the queue emptied."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("reset_all_filters", status="STATUS_INSUFFICIENT_RESOURCES")
            self.reauth(sim, 41020, b"hard")
            self.assertTrue(wait_for(lambda: stat("reset_all_filters")["failures"] == 1))
            self.assertEqual(self.released(sim, b"hard", count=0), [])
            self.assertEqual(stat("reset_all_filters")["calls"], 1, "a hard failure must not be retried")
            lines = driver_logs(sim)
            self.assertTrue(
                logged(lines, "failed to reset filters") and logged(lines, "STATUS_INSUFFICIENT_RESOURCES"),
                f"the failed reset was not logged:\n{log_text(lines)}",
            )
            self.assert_queue_empty(sim)
            self.reauth(sim, 41021, b"after-hard")
            self.assertEqual(len(self.released(sim, b"after-hard")), 1)

    def test_inject_after_reset_fails(self):
        """The reset works but the released packet's injection fails: logged (device.rs:689), the
        queue is empty, nothing is retried."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("inject_transport")
            self.reauth(sim, 41030, b"reset-ok")
            self.assertTrue(wait_for(lambda: stat("inject_transport")["failures"] == 1))
            self.assertEqual(self.released(sim, b"reset-ok", count=0), [])
            lines = driver_logs(sim)
            self.assertTrue(logged(lines, "failed to inject packet after filter reset"), log_text(lines))
            self.assert_queue_empty(sim)

    def test_concurrent_verdicts_share_one_reset(self):
        """Two held connections answered from two threads while the first reset is still retrying:
        the second is queued behind the drain claim and released by the same successful reset. Each
        packet is injected exactly once, and no extra reset runs for the second (at most one more if
        its verdict arrived after the first batch finished)."""
        first = Flow("tcp", "10.0.0.5", 443, "93.184.215.50", 41040)

        def policy(event):  # the agent answers only `first`
            if event.kind == "connection" and event.flow == first and event.id != PACKET_MISSING_ID:
                return Verdict.ACCEPT
            return None

        with attached(policy) as (sim, _agent):
            second = self.reauth(sim, 41041, b"second")
            event = wait_event(sim, lambda e: e.kind == "connection" and e.flow == second)
            self.assertIsNotNone(event)
            sim.fail("reset_all_filters", count=15)
            self.reauth(sim, 41040, b"first")
            # The verdict for `first` is teed before it is applied; answer `second` right away from
            # this thread, while the agent's thread is in the retry loop.
            self.assertIsNotNone(wait_event_command(sim, "verdict"))
            sim.send(verdict_command(event.id, Verdict.ACCEPT))
            injected = wait_injected(sim, count=2, settle=0.4)
            self.assertEqual(
                len(tagged(injected, b"first")), 1, "the first held packet must be released once"
            )
            self.assertEqual(
                len(tagged(injected, b"second")), 1, "the second held packet must be released once"
            )
            self.assertIn(stat("reset_all_filters")["calls"], (16, 17), stat("reset_all_filters"))
            self.assert_queue_empty(sim)

    def test_shutdown_during_reset_retries(self):
        """The Shutdown command arrives while the agent's verdict is stuck retrying a busy reset. The
        teardown removes the filters between two attempts (the engine lock is only held per attempt),
        after which there is nothing to reset: the retrying thread's next attempt succeeds as a
        no-op and releases the held packet exactly once, instead of giving it up."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("reset_all_filters", every=1)
            self.reauth(sim, 41045, b"at-shutdown")
            self.assertIsNotNone(wait_event_command(sim, "verdict"), "the agent did not answer")
            time.sleep(0.03)  # a few attempts into the loop
            sim.send(SHUTDOWN)
            released = tagged(wait_injected(sim, count=1, settle=0.4), b"at-shutdown")
            self.assertEqual(len(released), 1, "the held packet must be released exactly once")
            self.assertLess(stat("reset_all_filters")["calls"], RESET_MAX_ATTEMPTS, "the batch was given up")
            log = [line for _, line in faults.take_driver_log()]
            self.assertEqual(logged(log, "giving up"), [], log_text(log))

    def test_clear_cache_reset_retried(self):
        """ClearCache resets the filters too (through the same queue, without a packet): a busy
        attempt is retried, the cache is cleared, and nothing is logged."""
        with attached(answer_with(Verdict.PERMANENT_ACCEPT)) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50400, "93.184.215.52", 443)
            sim.ale_connect(flow, pid=6)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            sim.fail("reset_all_filters", count=2)
            sim.send(CLEAR_CACHE)
            self.assertIsNone(sim.verdict_for(flow), "ClearCache must clear the cache")
            self.assertEqual(stat("reset_all_filters")["calls"], 3)
            lines = driver_logs(sim)
            self.assertEqual(logged(lines, "filter reset"), [], log_text(lines))
            self.assert_queue_empty(sim)

    # ZF-27 (docs/sim-findings.md)
    def test_clear_cache_reset_gives_up(self):
        """ClearCache while the session stays busy: the cache is still cleared, the reset given up
        and logged, the queue emptied. (The log line says "dropping 1 packet(s)" although the
        ClearCache entry carries no packet: cosmetic, device.rs:702 counts entries.)"""
        with attached(answer_with(Verdict.PERMANENT_ACCEPT)) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50401, "93.184.215.52", 443)
            sim.ale_connect(flow, pid=6)
            wait_verdict(sim, flow)
            sim.fail("reset_all_filters", every=1)
            sim.send(CLEAR_CACHE)
            self.assertIsNone(sim.verdict_for(flow))
            self.assertEqual(stat("reset_all_filters")["calls"], RESET_MAX_ATTEMPTS)
            lines = driver_logs(sim)
            self.assertTrue(logged(lines, "giving up on the filter reset"), log_text(lines))
            self.assert_queue_empty(sim)

    def test_sleep_failure_between_attempts(self):
        """The 10 ms wait between attempts fails (sleep_ms refuses above APC_LEVEL): logged
        (device.rs:716), and the retries stay bounded and still release the packet."""
        with attached(answer_with(Verdict.ACCEPT)) as (sim, _agent):
            sim.fail("reset_all_filters", count=3)
            sim.fail("sleep", count=3)
            self.reauth(sim, 41050, b"no-sleep")
            self.assertEqual(len(self.released(sim, b"no-sleep")), 1)
            self.assertEqual(stat("reset_all_filters")["calls"], 4)
            lines = driver_logs(sim)
            self.assertEqual(
                len(logged(lines, "failed to wait before the next filter reset")), 3, log_text(lines)
            )

    def test_expiry_of_a_held_connection_with_the_reset_failing(self):
        """A held connection nobody answers expires (30 s); its release needs a filter reset, run on
        the maintenance thread, and the session stays busy. The reset gives up (logged), the
        connection is FAILED, nothing stays pended, and the maintenance thread keeps working: once
        the session is free the next expired connection is released."""
        state = run_isolated_json(f"""
            with Sim() as sim:
                first = Flow("tcp", "10.0.0.5", 443, "93.184.215.53", 41060)
                assert sim.ale_accept(first, pid=6, reauth=True, payload=b"exp-1").absorb
                faults.fail("reset_all_filters", every=1)
                sim.advance_clock({VERDICT_TIMEOUT_MS + 1000})
                wait_for(lambda: faults.fault_stats()["reset_all_filters"]["calls"] >= 20, timeout=10)
                time.sleep(0.5)
                first_state = (sim.packet_cache_len, int(sim.verdict_for(first)), len(sim.drain_injected()))
                log = [line for _, line in faults.take_driver_log()]
                faults.clear_faults()
                second = Flow("tcp", "10.0.0.5", 443, "93.184.215.53", 41061)
                assert sim.ale_accept(second, pid=6, reauth=True, payload=b"exp-2").absorb
                sim.advance_clock({VERDICT_TIMEOUT_MS + 1000})
                wait_for(lambda: sim.packet_cache_len == 0, timeout=10)
                time.sleep(0.5)
                injected = [p.data for p in sim.drain_injected()]
                print(json.dumps({{
                    "first": first_state,
                    "log": log,
                    "second_pending": sim.packet_cache_len,
                    "second_verdict": int(sim.verdict_for(second)),
                    "second_released": sum(b"exp-2" in d for d in injected),
                    "first_released": sum(b"exp-1" in d for d in injected),
                }}))
        """)
        self.assertEqual(
            state["first"], [0, Verdict.FAILED, 0], "expiry with a failing reset left a bad state"
        )
        self.assertTrue(logged(state["log"], "giving up on the filter reset"), log_text(state["log"]))
        self.assertEqual(state["second_pending"], 0)
        self.assertEqual(state["second_verdict"], Verdict.FAILED)
        self.assertEqual(
            state["second_released"], 1, "the maintenance thread stopped releasing expired packets"
        )
        self.assertEqual(state["first_released"], 0, "a given-up packet came back")


def wait_event_command(sim: Sim, name: str, timeout: float = 5.0):
    """The next command named `name` the agent sent (others are dropped)."""
    deadline = time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        command = sim.next_command(timeout=left)
        if command is None:
            return None
        if command.name == name:
            return command
    return None


# ==== Teardown (Shutdown command, unload) ===================================================================


class TeardownFaultTests(FaultTest):
    """Device::shutdown (device.rs:537): remove the filters, run the event queue down, complete every
    pended packet, then unregister the callouts. It runs for the Shutdown command and again from
    the unload (Device::drop), and the real FilterEngine::drop is a last failsafe. Each step can fail;
    the teardown must still complete every pended operation and never leave a callout registered
    for an unloaded driver if it can help it. After the Shutdown command GetLogs no longer reaches
    the agent, so the log is read directly (faults.take_driver_log)."""

    def held(self, sim, port=50500, tag=b"held") -> Flow:
        flow = Flow("udp", "10.0.0.5", port, "93.184.215.60", 53)
        self.assertTrue(sim.ale_connect(flow, pid=9, payload=tag).absorb)
        self.assertIsNotNone(wait_event(sim, lambda e: e.kind == "connection" and e.flow == flow))
        return flow

    def shutdown(self, sim) -> list[str]:
        sim.send(SHUTDOWN)
        return [line for _, line in faults.take_driver_log()]

    def test_unregister_filters_fails(self):
        """Removing the filters fails (a transaction error). The pended packet must still be completed
        and released, the error logged, and the unload's engine failsafe removes the filters."""
        with attached(holding) as (sim, _agent):
            flow = self.held(sim)
            sim.fail("unregister_filters")
            lines = self.shutdown(sim)
            self.assertTrue(logged(lines, "failed to unregister filters on shutdown"), log_text(lines))
            self.assertEqual(sim.packet_cache_len, 0, "the teardown left a packet pended")
            self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_BLOCK)
            self.assertEqual(
                len(tagged(sim.drain_injected(), b"held")), 1, "the pended connect must be released once"
            )
        report = faults.engine_drop_report()
        self.assertEqual(
            (report["filters_left"], report["callouts_left"]), (0, 0), "the unload left registrations"
        )

    # ZF-13 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_callouts_stay_registered_while_their_filters_do(self):
        """ISSUE (driver bug, medium-low): when removing the filters fails, Device::shutdown
        (device.rs:545-561) still unregisters every callout, leaving filters whose action is an
        unregistered callout. The filters are added without FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_
        UNREGISTERED (wdk/src/filter_engine/ffi.rs:196), so WFP treats them as BLOCK: all traffic on
        the 12 layers is blocked from the Shutdown command until the driver unloads (the dynamic
        session's filters vanish then), and the second shutdown() from the unload never retries the
        filter removal (it is in the one-time part). Expected: no filter is left pointing at an
        unregistered callout (keep the callouts while their filters remain, or retry the removal)."""
        with attached(holding) as (sim, _agent):
            sim.fail("unregister_filters")
            self.shutdown(sim)
            filters, callouts = faults.wfp_registered()
            self.assertTrue(
                filters == 0 or callouts == CALLOUTS,
                f"{filters} filters left registered over {CALLOUTS - callouts} unregistered callouts",
            )

    def test_unregister_filters_waits_out_a_transaction_in_progress(self):
        """A busy session at teardown (a filter reset in flight on another thread): the removal waits
        and retries like the real begin_write_retrying, and succeeds without an error."""
        with attached(holding) as (sim, _agent):
            self.held(sim)
            sim.fail("unregister_filters", count=3, status="STATUS_FWP_TXN_IN_PROGRESS")
            lines = self.shutdown(sim)
            self.assertEqual(logged(lines, "unregister"), [], log_text(lines))
            self.assertEqual(faults.wfp_registered(), (0, 0), "the teardown left registrations")
            self.assertEqual(stat("unregister_filters")["calls"], 4)

    def test_unregister_callouts_busy_is_retried_by_the_unload(self):
        """FwpsCalloutUnregisterById0 returns STATUS_DEVICE_BUSY for one callout (an operation or flow
        context still referenced it). The Shutdown command logs it and leaves that one registered; the
        unload's shutdown() retries it (device.rs:559 runs on every call), so nothing is stranded."""
        with attached(holding) as (sim, _agent):
            self.held(sim)
            sim.fail("unregister_callouts")
            lines = self.shutdown(sim)
            self.assertTrue(logged(lines, "failed to unregister callouts on shutdown"), log_text(lines))
            self.assertTrue(logged(lines, "STATUS_DEVICE_BUSY"), log_text(lines))
            self.assertEqual(faults.wfp_registered(), (0, 1), "exactly the busy callout must remain")
            self.assertEqual(sim.packet_cache_len, 0)
        report = faults.engine_drop_report()
        self.assertEqual(report["callouts_left"], 0, "the unload did not retry the busy callout")
        self.assertEqual(stat("unregister_callouts")["calls"], CALLOUTS + 1)

    # ZF-26 (docs/sim-findings.md)
    def test_unregister_callouts_always_busy(self):
        """Every callout stays busy: there is nothing more the driver can do. The unload must still
        finish (no hang); what it strands is reported (the real engine drop DbgPrints it), and the
        unload's leak report names the callouts (not printed here: this leak is the point)."""
        previous = zfsim.set_leak_report("off")
        try:
            with attached(holding) as (sim, _agent):
                self.held(sim)
                sim.fail("unregister_callouts", every=1)
        finally:
            zfsim.set_leak_report(None)  # back to ZF_LEAK_REPORT
        self.assertEqual(previous, os.environ.get("ZF_LEAK_REPORT", "print").lower())
        report = faults.engine_drop_report()
        self.assertEqual((report["filters_left"], report["callouts_left"]), (0, CALLOUTS))
        stranded = [line for line in zfsim.last_unload_problems() if " callout still live " in line]
        self.assertEqual(len(stranded), 1, zfsim.last_unload_problems())
        self.assertRegex(stranded[0], rf"^{CALLOUTS} callout still live \({CALLOUTS} acquired at .* in driver_entry\)$")
        self.assertGreaterEqual(stat("unregister_callouts")["calls"], 3 * CALLOUTS, "the retries did not run")

    def test_drain_wait_fails(self):
        """complete_pending_packets waits 10 ms before each of its 10 passes; the wait failing must not
        stop the drain: logged, and every pended packet is still completed."""
        with attached(holding) as (sim, _agent):
            flows = [self.held(sim, port=50510 + i, tag=b"drain-%d" % i) for i in range(3)]
            sim.fail("sleep", every=1)
            lines = self.shutdown(sim)
            self.assertEqual(len(logged(lines, "failed to wait between drain passes")), 10, log_text(lines))
            self.assertEqual(sim.packet_cache_len, 0)
            self.assertEqual([sim.verdict_for(f) for f in flows], [Verdict.PERMANENT_BLOCK] * 3)
            injected = sim.drain_injected()
            for i in range(3):
                self.assertEqual(len(tagged(injected, b"drain-%d" % i)), 1)

    def test_shutdown_release_inject_fails(self):
        """Shutdown completes a pended connect and its reinjection fails: the operation is still
        completed (gone from the cache, PERMANENT_BLOCK stored), so nothing hangs."""
        with attached(holding) as (sim, _agent):
            flow = self.held(sim)
            sim.fail("inject_transport")
            self.shutdown(sim)
            self.assertEqual(
                stat("inject_transport")["failures"], 1, "the teardown never released the packet"
            )
            self.assertEqual(sim.packet_cache_len, 0)
            self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_BLOCK)
            self.assertEqual(sim.drain_injected(), [])

    # ZF-17 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_shutdown_release_inject_failure_is_logged(self):
        """ISSUE (questionable, low): complete_pending_packets discards the inject error
        (`_ = self.inject_blocked_packet(packet)`, device.rs:591), unlike every other release path,
        so a packet lost at teardown leaves no trace (in a debug build the log would reach DbgPrint).
        Expected: logged."""
        with attached(holding) as (sim, _agent):
            self.held(sim)
            sim.fail("inject_transport")
            lines = self.shutdown(sim)
            self.assertTrue(logged(lines, "inject"), f"the failed release was not logged:\n{log_text(lines)}")

    def test_held_connection_at_shutdown_with_the_reset_failing(self):
        """A reauthorized connection held by its filter at teardown: once the filters are removed the
        reset is a no-op (nothing to reset), so a busy session cannot block the teardown; the packet
        is released once."""
        with attached(holding) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 443, "93.184.215.61", 41100)
            self.assertTrue(sim.ale_accept(flow, pid=9, reauth=True, payload=b"held-reauth").absorb)
            sim.fail("reset_all_filters", every=1)
            self.shutdown(sim)
            self.assertEqual(stat("reset_all_filters")["calls"], 0, "a reset ran on removed filters")
            self.assertEqual(sim.packet_cache_len, 0)
            self.assertEqual(len(tagged(sim.drain_injected(), b"held-reauth")), 1)

    def test_unload_without_shutdown_command(self):
        """The service stops without the agent's Shutdown command (Device::drop runs the teardown) and
        the releases fail: the unload still completes and leaves nothing registered."""
        with attached(holding) as (sim, _agent):
            self.held(sim)
            sim.fail("inject_transport", every=1)
        self.assertEqual(stat("inject_transport")["failures"], 1)
        report = faults.engine_drop_report()
        self.assertEqual((report["filters_left"], report["callouts_left"]), (0, 0))


# ==== A random mix of faults ================================================================================

CHAOS = """
    import random
    SEED, FLOWS, P = {seed}, {flows}, {probability}
    OPS = ["pend_operation", "clone_net_buffer", "retreat", "inject_network", "inject_transport",
           "ioqueue_push", "reset_all_filters", "sleep"]
    rng = random.Random(SEED)
    sent = []
    with attached(answer_with(Verdict.ACCEPT)) as (sim, agent):
        for i, op in enumerate(OPS):
            faults.fail(op, probability=P, seed=SEED * 100 + i)
        for n in range(FLOWS):
            tag = b"T%06d" % n
            kind = rng.choice(["out_udp", "out_udp6", "out_tcp", "in_udp", "in_reauth", "icmp", "data"])
            port = 20000 + n
            if kind == "out_udp":
                sim.ale_connect(Flow("udp", "10.0.0.5", port, "93.184.216.1", 53), pid=1, payload=tag)
            elif kind == "out_udp6":
                sim.ale_connect(Flow("udp", "fd00::5", port, "2606:4700::53", 53), pid=1, payload=tag)
            elif kind == "out_tcp":
                sim.ale_connect(Flow("tcp", "10.0.0.5", port, "93.184.216.2", 443), pid=1)
            elif kind == "in_udp":
                flow = Flow("udp", "10.0.0.5", 5000 + n % 500, "93.184.216.3", port)
                sim.ale_accept(flow, pid=1, payload=tag)
            elif kind == "in_reauth":
                flow = Flow("tcp", "10.0.0.5", 443, "93.184.216.4", port)
                sim.ale_accept(flow, pid=1, reauth=True, payload=tag)
            elif kind == "icmp":
                sim.packet(Flow("icmp", "10.0.0.5", 0, "93.184.216.5", 0), "outbound", bytes(8) + tag)
            else:
                flow = Flow("udp", "10.0.0.5", 30000 + n % 50, "93.184.216.6", 53)
                if sim.verdict_for(flow) is None:
                    sim.ale_connect(flow, pid=1, payload=b"O%06d" % n)
                sim.packet(flow, "outbound", tag)
            sent.append(tag)
        time.sleep(0.5)
        stats = faults.fault_stats()
        faults.clear_faults()
        wait_for(lambda: sim.packet_cache_len == 0, timeout=5)
        # Pended ALE packets whose event was refused wait out the verdict timeout (a packet-layer
        # copy whose event was refused is dropped at once: it never expires).
        sim.advance_clock(31_000)
        drained = wait_for(lambda: sim.packet_cache_len == 0, timeout=10)
        time.sleep(0.3)
        injected = [p.data for p in sim.drain_injected()]
        lines = driver_logs(sim)
        # PrintMemoryStats logs a line per cached connection after its summary, and the driver's
        # log ring holds 1024 lines: with the soak's connections the summary would be overwritten.
        # Clearing the cache (its filter reset must work again now) keeps the output short.
        sim.send(bytes([4]))  # ClearCache
        sim.send(bytes([7]))  # PrintMemoryStats
        memstats = [l for l in driver_logs(sim) if "MemStats" in l]
        ok_flow = Flow("udp", "10.9.9.9", 59999, "198.51.100.7", 53)
        sim.ale_connect(ok_flow, pid=1, payload=b"final")
        final = wait_verdict(sim, ok_flow) is not None and wait_for(
            lambda: any(b"final" in p.data for p in sim.drain_injected()))
    counts = {{}}
    for data in injected:
        for tag in sent:
            if tag in data:
                counts[tag.decode()] = counts.get(tag.decode(), 0) + 1
    print(json.dumps({{
        "failures": {{op: s["failures"] for op, s in stats.items() if s["failures"]}},
        "drained": bool(drained),
        "duplicates": {{t: c for t, c in counts.items() if c > 1}},
        "memstats": memstats,
        "final": bool(final),
    }}))
"""


class RandomFaultMixTests(FaultTest):
    """Random traffic (outbound/inbound, v4/v6, TCP/UDP/ICMP, reauthorized, temporary verdicts) with
    every runtime operation failing at random (seeded, reproducible). Afterwards, with the faults
    cleared and the verdict timeout passed: nothing is left pended, nothing was injected twice, the
    filter reset queue is empty, and a new connection still works. ZF_SOAK=1: more seeds, more
    traffic, higher fault rates."""

    def test_random_fault_mix(self):
        seeds = range(1, 9) if SOAK else (1,)
        flows = 1500 if SOAK else 200
        for seed in seeds:
            for probability in ((0.05, 0.3) if SOAK else (0.15,)):
                with self.subTest(seed=seed, probability=probability):
                    state = run_isolated_json(
                        CHAOS.format(seed=seed, flows=flows, probability=probability), timeout=300
                    )
                    self.assertTrue(state["failures"], "no fault fired; the mix tested nothing")
                    self.assertTrue(state["drained"], "packets stayed pended after the faults cleared")
                    self.assertEqual(state["duplicates"], {}, "packets were injected more than once")
                    self.assertTrue(state["memstats"], "no MemStats line")
                    self.assertIn(
                        "filter_reset_queue=0", state["memstats"][-1], "the reset queue kept entries"
                    )
                    self.assertIn("packet_cache=0", state["memstats"][-1])
                    self.assertTrue(state["final"], "the driver stopped working after the faults")


# ==== The fault registry itself ============================================================================


class FaultApiTests(FaultTest):
    """zfsim.faults: the modes count / every / skip / probability, validation, and that a fault
    never outlives its Sim. Driven through ICMP packets, each of which is cloned once."""

    PING = Flow("icmp", "10.0.0.5", 0, "93.184.215.70", 0)

    def pings(self, sim, n) -> list[bool]:
        """Sends `n` pings; whether each one was captured (pended for the agent)."""
        captured = []
        for _ in range(n):
            before = sim.packet_cache_len
            sim.packet(self.PING, "outbound", bytes(8))
            captured.append(sim.packet_cache_len > before)
        return captured

    def test_validation(self):
        with self.assertRaises(ValueError):
            faults.fail("no_such_op")
        with self.assertRaises(ValueError):
            faults.fail("retreat", status="STATUS_NO_SUCH_THING")
        with self.assertRaises(ValueError):
            faults.fail("retreat", status=0)
        with self.assertRaises(ValueError):
            faults.fail("retreat", probability=1.5)
        with self.assertRaises(ValueError):
            faults.fail("retreat", count=0)
        self.assertEqual(sorted(faults.OPS), sorted(faults.fault_stats()))
        self.assertEqual(faults.STATUS["STATUS_FWP_TXN_IN_PROGRESS"], 0xC022000E)

    def test_modes(self):
        with attached(holding) as (sim, _agent):
            sim.fail("clone_net_buffer")
            self.assertEqual(self.pings(sim, 3), [False, True, True], "default: the next call fails once")
            sim.fail("clone_net_buffer", count=2, skip=1)
            self.assertEqual(self.pings(sim, 4), [True, False, False, True], "skip 1, then fail 2")
            sim.fail("clone_net_buffer", every=3)
            self.assertEqual(self.pings(sim, 6), [True, True, False, True, True, False], "every 3rd call")
            self.assertTrue(stat("clone_net_buffer")["armed"], "every= without count stays armed")
            sim.clear_faults()
            self.assertEqual(self.pings(sim, 2), [True, True])
            self.assertEqual(stat("clone_net_buffer"), {"calls": 2, "failures": 0, "armed": False})

    def test_probability_is_reproducible(self):
        with attached(holding) as (sim, _agent):
            runs = []
            for seed in (7, 7, 8):
                sim.fail("clone_net_buffer", probability=0.5, seed=seed)
                runs.append(self.pings(sim, 40))
            self.assertEqual(runs[0], runs[1], "the same seed must fail the same calls")
            self.assertNotEqual(runs[0], runs[2], "another seed should fail other calls")
            self.assertTrue(5 < runs[0].count(False) < 35, f"p=0.5 failed {runs[0].count(False)} of 40")

    def test_faults_do_not_outlive_the_sim(self):
        with attached(holding) as (sim, _agent):
            sim.fail("clone_net_buffer", every=1)
            self.assertEqual(self.pings(sim, 1), [False])
        self.assertFalse(stat("clone_net_buffer")["armed"], "closing the Sim must disarm its faults")
        with attached(holding) as (sim, _agent):
            self.assertEqual(self.pings(sim, 1), [True], "a fault from the previous Sim still fires")


if __name__ == "__main__":
    unittest.main()
