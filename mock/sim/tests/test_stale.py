"""A flow that goes quiet is never cut off. Flows end with their socket; the stale windows are only a
fallback, at the RFC minimums: a UDP flow quiet for 5 min (RFC 4787) and a TCP connection quiet for
2 h 4 min (RFC 5382) are evicted and reported ended. Either way, when an evicted flow sends again its
outbound packet goes to the agent, which decides the flow anew, instead of being dropped by the
driver."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import unittest

from zfsim import Verdict

UDP_STALE_MS = 5 * 60 * 1000
TCP_STALE_MS = (2 * 60 + 4) * 60 * 1000

# Each scenario runs in a process of its own: `Sim.advance_clock` moves the mock clock for the rest
# of the process, which would age every other test's connections too.
PRELUDE = textwrap.dedent(f"""
    import json
    import sys
    import time
    sys.path.insert(0, {os.path.dirname(os.path.abspath(__file__))!r})
    from support import accept_all, attached
    from zfsim import Flow, wait_for, wait_verdict

    CLEAN_ENDED_CONNECTIONS = bytes([8])  # what the agent sends every 2 s

    def drain_events(sim):
        events = []
        while (event := sim.next_event(timeout=0.3)) is not None:
            if event.kind != "log":
                events.append(event)
        return events

    def outcome(o):
        return "permit" if o.permit else "absorb" if o.absorb else "block" if o.block else str(o.action)

    def idle_then_send(sim, flow, idle_ms):
        '''Lets `flow` sit idle for `idle_ms`, runs the agent's clean-up, then sends an outbound
        packet. Returns what happened, as a dict.'''
        sim.advance_clock(idle_ms)
        sim.send(CLEAN_ENDED_CONNECTIONS)
        ended = [e.kind for e in drain_events(sim)]
        after = outcome(sim.packet(flow, "outbound", b"after idle"))
        asked = [e for e in drain_events(sim) if e.kind == "connection"]
        verdict = wait_verdict(sim, flow)
        injected = []
        wait_for(lambda: injected.extend(sim.drain_injected()) or injected)
        return {{
            "ended": ended,
            "after": after,
            "asked": [[e.direction, e.pid] for e in asked],
            "verdict": None if verdict is None else int(verdict),
            "injected": [[i.inbound, i.transport] for i in injected],
            "next": outcome(sim.packet(flow, "outbound", b"next")),
        }}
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


class StaleTest(unittest.TestCase):
    def test_idle_tcp_is_kept_past_the_udp_window(self):
        # An idle TCP connection (an SSH session nobody types into) outlives the UDP window by far:
        # it stays cached, nothing reports it ended, and its next packet passes on its verdict.
        state = run_isolated(f"""
            with attached(accept_all) as (sim, _agent):
                flow = Flow("tcp", "10.0.0.5", 50100, "10.0.0.9", 22)
                assert sim.ale_connect(flow, pid=4242).absorb
                assert wait_verdict(sim, flow)
                drain_events(sim)
                sim.advance_clock({10 * UDP_STALE_MS})
                sim.send(CLEAN_ENDED_CONNECTIONS)
                ended = [e.kind for e in drain_events(sim)]
                after = outcome(sim.packet(flow, "outbound", b"keystroke"))
                print(json.dumps({{"ended": ended, "after": after, "active": sim.active_conn_count}}))
        """)
        self.assertEqual(state["ended"], [], "an idle TCP connection must not be reported ended")
        self.assertEqual(state["after"], "permit", "its next packet must pass on its verdict")
        self.assertEqual(state["active"], 1)

    def test_idle_udp_is_kept_within_its_window(self):
        # A UDP flow quiet for less than its window (a VPN tunnel between keepalives) stays cached,
        # nothing reports it ended, and its next datagram passes on its verdict.
        state = run_isolated(f"""
            with attached(accept_all) as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 50103, "10.0.0.9", 51820)
                assert sim.ale_connect(flow, pid=4242, payload=b"handshake").absorb
                assert wait_verdict(sim, flow)
                sim.drain_injected()
                drain_events(sim)
                sim.advance_clock({UDP_STALE_MS - 60_000})
                sim.send(CLEAN_ENDED_CONNECTIONS)
                ended = [e.kind for e in drain_events(sim)]
                after = outcome(sim.packet(flow, "outbound", b"keepalive"))
                print(json.dumps({{"ended": ended, "after": after}}))
        """)
        self.assertEqual(state["ended"], [], "a UDP flow within its window must not be reported ended")
        self.assertEqual(state["after"], "permit", "its next datagram must pass on its verdict")

    def test_tcp_evicted_past_its_window_is_decided_again(self):
        # Past even the TCP window the connection is evicted and reported ended. Its next outbound
        # packet goes to the agent (no process id: the packet layer has none), and once the agent
        # accepts, the packet is released and the flow carries on.
        state = run_isolated(f"""
            with attached(accept_all) as (sim, _agent):
                flow = Flow("tcp", "10.0.0.5", 50101, "10.0.0.9", 22)
                assert sim.ale_connect(flow, pid=4242).absorb
                assert wait_verdict(sim, flow)
                drain_events(sim)
                print(json.dumps(idle_then_send(sim, flow, {TCP_STALE_MS + 60_000})))
        """)
        self.assert_decided_again(state)

    def test_udp_evicted_after_its_window_is_decided_again(self):
        # A UDP flow quiet past its window is evicted and reported ended while its socket may still
        # be open. A datagram it sends afterwards (a VPN tunnel, a call) is decided again by the agent
        # rather than dropped.
        state = run_isolated(f"""
            with attached(accept_all) as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 50102, "10.0.0.9", 51820)
                assert sim.ale_connect(flow, pid=4242, payload=b"handshake").absorb
                assert wait_verdict(sim, flow)
                sim.drain_injected()
                drain_events(sim)
                print(json.dumps(idle_then_send(sim, flow, {UDP_STALE_MS + 5_000})))
        """)
        self.assert_decided_again(state)

    def assert_decided_again(self, state: dict):
        self.assertEqual(state["ended"], ["connection_end"], "the evicted flow must be reported ended")
        self.assertEqual(state["after"], "absorb", "the packet must be held for the agent, not passed")
        self.assertEqual(state["asked"], [["outbound", 0]], "the agent must be asked, without a pid")
        self.assertEqual(state["verdict"], Verdict.PERMANENT_ACCEPT)
        self.assertEqual(state["injected"], [[False, False]], "the held packet must be released")
        self.assertEqual(state["next"], "permit", "the flow must carry on under its new verdict")


if __name__ == "__main__":
    unittest.main()
