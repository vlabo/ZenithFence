"""A pended ALE packet nobody answers is released only once it has waited the driver's verdict
timeout (PACKET_VERDICT_TIMEOUT_MS, 30 s), however early after the driver's load it was queued, and
then it is. An outbound connect stays undecided and goes on with its packets held at the packet
layer, so a late verdict still decides it; an inbound connection is blocked and marked FAILED. A
packet-layer copy never expires: nothing waits on it, so it is held until its verdict arrives,
however long the agent is suspended."""
from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import unittest

from zfsim import Verdict

TIMEOUT_MS = 30_000

# Each scenario runs in a process of its own. The mock clock counts from its first read in the
# process (mock/wdk get_monotonic_ms), so only a fresh process queues its first packet at clock 0;
# and `Sim.advance_clock` moves the clock for the rest of the process. Loading the driver does not
# read the clock; the ALE connect's queueing is the first read. The maintenance pass that expires
# packets runs once a second, the first one a second after the load.
#
# The flows are UDP with a payload: a pended UDP connect keeps its datagram, so its release shows
# up in `drain_injected`; a TCP connect carries no data and releases nothing the mock records.
PRELUDE = textwrap.dedent("""
    import json
    import time
    from zfsim import Flow, Sim, Verdict, verdict_command

    def wait_injected(sim):
        '''Waits up to 5 s for the driver to inject something, then a little longer for a wrong
        extra injection to show. Returns how many packets it injected.'''
        injected = 0
        deadline = time.monotonic() + 5
        while not injected and time.monotonic() < deadline:
            time.sleep(0.05)
            injected += len(sim.drain_injected())
        time.sleep(0.2)
        return injected + len(sim.drain_injected())

    def state(sim, flow, injected):
        verdict = sim.verdict_for(flow)
        return {
            "pending": sim.packet_cache_len,
            "verdict": None if verdict is None else int(verdict),
            "injected": injected,
        }
""")


def run_isolated(body: str) -> dict:
    """Runs `body` (after PRELUDE) in a fresh Python process; returns the JSON it prints last."""
    script = PRELUDE + textwrap.dedent(body)
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        raise AssertionError(f"scenario failed:\n{result.stderr}")
    return json.loads(result.stdout.strip().splitlines()[-1])


class ExpiryTest(unittest.TestCase):
    def test_first_packet_waits_out_the_timeout(self):
        # During the clock's first 30 s the expiry cutoff saturates to 0. A packet queued at clock 0
        # must not count as older than that: it has waited no time at all, and expiring it marks its
        # connection FAILED within a second while the agent may still be deciding.
        state = run_isolated("""
            with Sim() as sim:
                flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 443)
                assert sim.ale_connect(flow, pid=1234, payload=b"hello").absorb, "the connect did not pend"
                # Long enough for two maintenance passes.
                time.sleep(2.5)
                print(json.dumps(state(sim, flow, len(sim.drain_injected()))))
        """)
        self.assertEqual(state["pending"], 1, "the packet must still wait for its verdict")
        self.assertEqual(state["verdict"], Verdict.UNDECIDED, "the connection must be undecided")
        self.assertEqual(state["injected"], 0, "nothing may be released yet")

    def test_packet_waits_just_under_the_timeout(self):
        # Close to the timeout but short of it, with the margin covering the real time the scenario
        # takes (well under the 5 s left).
        state = run_isolated(f"""
            with Sim() as sim:
                flow = Flow("udp", "10.0.0.5", 50001, "93.184.215.14", 443)
                assert sim.ale_connect(flow, pid=1234, payload=b"hello").absorb, "the connect did not pend"
                sim.advance_clock({TIMEOUT_MS - 5_000})
                time.sleep(2.5)
                print(json.dumps(state(sim, flow, len(sim.drain_injected()))))
        """)
        self.assertEqual(state["pending"], 1, "the packet must still wait for its verdict")
        self.assertEqual(state["verdict"], Verdict.UNDECIDED, "the connection must be undecided")
        self.assertEqual(state["injected"], 0, "nothing may be released yet")

    def test_unanswered_connect_goes_on_held_at_the_packet_layer(self):
        # Nobody answers an outbound connect: once it has waited past the timeout the next
        # maintenance pass releases it but leaves the connection undecided, so the app's connect
        # does not fail as blocked by the firewall. Its packets are held at the packet layer
        # instead, and a verdict that arrives late (the agent resuming after a sleep) still lets
        # them through.
        state = run_isolated(f"""
            with Sim() as sim:
                flow = Flow("udp", "10.0.0.5", 50002, "93.184.215.14", 443)
                assert sim.ale_connect(flow, pid=1234, payload=b"hello").absorb, "the connect did not pend"
                sim.advance_clock({TIMEOUT_MS + 1_000})
                released = wait_injected(sim)
                expired = state(sim, flow, released)
                held = sim.packet(flow, "outbound", b"retry").absorb
                held_pending = sim.packet_cache_len
                sim.send(verdict_command(sim.live_ids()[-1], int(Verdict.PERMANENT_ACCEPT)))
                passed = wait_injected(sim)
                print(json.dumps({{
                    "expired": expired,
                    "held": held,
                    "held_pending": held_pending,
                    "passed": passed,
                    "verdict": int(sim.verdict_for(flow)),
                    "pending": sim.packet_cache_len,
                }}))
        """)
        self.assertEqual(state["expired"]["pending"], 0, "the pended connect must have expired")
        self.assertEqual(state["expired"]["verdict"], Verdict.UNDECIDED, "it must stay undecided")
        self.assertEqual(state["expired"]["injected"], 1, "the pended connect must be released")
        self.assertTrue(state["held"], "its next packet must be held, not blocked or permitted")
        self.assertEqual(state["held_pending"], 1, "the held packet must wait for its verdict")
        self.assertEqual(state["passed"], 1, "the late verdict must let the held packet through")
        self.assertEqual(state["verdict"], Verdict.PERMANENT_ACCEPT)
        self.assertEqual(state["pending"], 0)

    def test_unanswered_accept_is_blocked_after_the_timeout(self):
        # Nobody answers an inbound connection: once it has waited past the timeout the next
        # maintenance pass fails it and releases it, blocked by the FAILED verdict when it is
        # classified again.
        state = run_isolated(f"""
            with Sim() as sim:
                flow = Flow("udp", "10.0.0.5", 443, "93.184.215.14", 50004)
                assert sim.ale_accept(flow, pid=1234, payload=b"hello").absorb, "the accept did not pend"
                sim.advance_clock({TIMEOUT_MS + 1_000})
                print(json.dumps(state(sim, flow, wait_injected(sim))))
        """)
        self.assertEqual(state["pending"], 0, "the packet must have expired")
        self.assertEqual(state["verdict"], Verdict.FAILED, "the connection must be FAILED")
        self.assertEqual(state["injected"], 1, "the pended accept must be released")

    def test_packet_layer_copy_never_expires(self):
        # A packet-layer copy (ICMP has no ALE classify) whose original was already absorbed holds
        # nothing up, so an agent suspended for far longer than the timeout - a Modern Standby stretch
        # - must still find it waiting for its verdict when it resumes.
        state = run_isolated(f"""
            with Sim() as sim:
                flow = Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0)
                assert sim.packet(flow, "outbound", b"\\x08\\x00\\x00\\x00").absorb, "the packet was not held"
                sim.advance_clock({10 * TIMEOUT_MS})
                time.sleep(2.5)  # long enough for two maintenance passes
                print(json.dumps({{"pending": sim.packet_cache_len, "injected": len(sim.drain_injected())}}))
        """)
        self.assertEqual(state["pending"], 1, "the copy must still wait for its verdict")
        self.assertEqual(state["injected"], 0, "nothing may be released")

    def test_pended_connect_behind_a_held_copy_expires(self):
        # A copy that never expires sits at the front of the cache, ahead of a pended connect queued
        # after it. The connect must still expire and be released, and the copy must stay.
        state = run_isolated(f"""
            with Sim() as sim:
                held = Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0)
                assert sim.packet(held, "outbound", b"\\x08\\x00\\x00\\x00").absorb, "the packet was not held"
                flow = Flow("udp", "10.0.0.5", 50003, "93.184.215.14", 443)
                assert sim.ale_connect(flow, pid=1234, payload=b"hello").absorb, "the connect did not pend"
                sim.advance_clock({TIMEOUT_MS + 1_000})
                print(json.dumps(state(sim, flow, wait_injected(sim))))
        """)
        self.assertEqual(state["pending"], 1, "only the held copy may remain")
        self.assertEqual(state["verdict"], Verdict.UNDECIDED, "the connect must stay undecided")
        self.assertEqual(state["injected"], 1, "the pended connect must be released")


if __name__ == "__main__":
    unittest.main()
