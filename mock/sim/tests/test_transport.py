"""The agent's endpoint itself (`Sim.serve()`, the pumps and the pipe / Unix socket): event frames
split and joined across reads, large events, the agent arriving late, leaving early or writing
odd command messages, and the endpoint reused by the next `Sim` the way `scripts/serve.py` serves
one agent after another."""
from __future__ import annotations

import struct
import threading
import time
import unittest

from support import GET_LOGS, accept_all, attached, drain_events, endpoint_name, wait_injected

from zfsim import EventStream, Flow, Sim, Verdict, verdict_command, wait_event, wait_for, wait_verdict
from zfsim.agents import PipeAgent


def frame(info_type: int, payload: bytes) -> bytes:
    """An event frame as the driver writes it: `[type:u8, size:u32 LE, payload]`."""
    return struct.pack("<BI", info_type, len(payload)) + payload


def log_frame(message: str, severity: int = 3) -> bytes:
    return frame(0, bytes([severity]) + message.encode())


def holding(event):
    return None


class EventStreamTests(unittest.TestCase):
    """The agent reads a byte stream: one read may hold part of a frame or several frames."""

    def test_frame_split_byte_by_byte(self):
        stream = EventStream()
        data = log_frame("one") + log_frame("two")
        events = []
        for i in range(len(data)):
            events += stream.feed(data[i : i + 1])
            if i < 5 + 4 - 1:
                self.assertEqual(events, [], "nothing before the first frame is whole")
        self.assertEqual([(e.kind, e.message) for e in events], [("log", "one"), ("log", "two")])

    def test_frames_joined_in_one_read(self):
        stream = EventStream()
        data = b"".join(log_frame(f"line {i}") for i in range(50))
        events = stream.feed(data[:-3])
        self.assertEqual(len(events), 49, "the last frame is not whole yet")
        events += stream.feed(data[-3:])
        self.assertEqual([e.message for e in events], [f"line {i}" for i in range(50)])

    def test_real_events_reassembled(self):
        # Frames the driver wrote, fed back in odd-sized pieces, decode to the same events.
        with attached(holding) as (sim, _agent):
            flows = [
                Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 53),
                Flow("tcp", "fd00::5", 50001, "2606:4700::1111", 443),
            ]
            for flow in flows:
                sim.ale_connect(flow, pid=3, payload=b"q" * 300)
            originals = [e for e in drain_events(sim) if e.kind == "connection"]
        self.assertEqual(len(originals), 2)
        data = b"".join(frame(e.info_type, e.raw) for e in originals)
        stream = EventStream()
        decoded = []
        for start in range(0, len(data), 7):
            decoded += stream.feed(data[start : start + 7])
        self.assertEqual(
            [(e.id, e.pid, e.flow, e.payload) for e in decoded],
            [(e.id, e.pid, e.flow, e.payload) for e in originals],
        )

    def test_unknown_frame_type_is_kept(self):
        stream = EventStream()
        [event] = stream.feed(frame(200, b"\x01\x02\x03"))
        self.assertEqual((event.kind, event.info_type, event.raw), ("unknown", 200, b"\x01\x02\x03"))


class ServeTests(unittest.TestCase):
    def test_large_event_reaches_the_agent_whole(self):
        # Far more than one pump read (4 KiB) or one agent read: the frame spans many.
        payload = bytes(range(256)) * 234  # 59904 bytes, just under the largest UDP datagram
        with attached() as (sim, agent):
            flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
            self.assertTrue(sim.ale_connect(flow, pid=1, payload=payload).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            [seen] = [e for e in agent.events if e.kind == "connection"]
            self.assertTrue(seen.payload.endswith(payload))
            [released] = wait_injected(sim)
            self.assertTrue(released.data.endswith(payload))

    def test_events_wait_for_a_late_agent(self):
        # The OS does not wait for the agent: what the driver queued before it attached is
        # delivered once it does.
        with Sim() as sim:
            endpoint = sim.serve(endpoint_name())
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            agent = PipeAgent(endpoint, accept_all)
            self.assertTrue(sim.wait_agent(timeout=5))
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
        agent.join()

    def test_serve_is_once_per_sim(self):
        with Sim() as sim:
            sim.serve(endpoint_name())
            with self.assertRaisesRegex(RuntimeError, "already called"):
                sim.serve(endpoint_name())

    def test_endpoint_reused_by_the_next_sim(self):
        # scripts/serve.py: one agent per driver load, all on the same endpoint.
        endpoint = endpoint_name()
        for session in range(3):
            with self.subTest(session=session), Sim() as sim:
                agent = PipeAgent(sim.serve(endpoint), accept_all)
                self.assertTrue(sim.wait_agent(timeout=5))
                flow = Flow("tcp", "10.0.0.5", 50000 + session, "93.184.215.14", 443)
                self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            agent.join()

    def test_agent_leaving_with_packets_pended(self):
        with Sim() as sim:
            agent = PipeAgent(sim.serve(endpoint_name()), holding)
            self.assertTrue(sim.wait_agent(timeout=5))
            flows = [Flow("udp", "10.0.0.5", 50000 + i, "93.184.215.14", 4000) for i in range(5)]
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
            self.assertTrue(wait_for(lambda: len(agent.events) == len(flows)))
            agent.stop()
            self.assertTrue(wait_for(lambda: not sim.agent_connected))
            self.assertEqual(sim.packet_cache_len, len(flows), "the driver still holds them")
            started = time.monotonic()
        self.assertLess(time.monotonic() - started, 5, "close resolves them without waiting")


class CommandMessageTests(unittest.TestCase):
    """What the agent writes arrives as one command per message, whatever the message."""

    def test_empty_message_is_skipped(self):
        def policy(event):
            if event.kind == "connection":
                return [b"", verdict_command(event.id, Verdict.PERMANENT_ACCEPT)]
            return None

        with attached(policy) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            self.assertTrue(sim.agent_connected)

    def test_command_with_trailing_bytes(self):
        # The device takes a write of any length and parses the command from its start, so a
        # padded command still applies, and the session goes on. 70000 bytes is past the pump's
        # read buffer (64 KiB): the message is cut, and the next one must start clean.
        for padding in (4096, 70_000):

            def policy(event, padding=padding):
                if event.kind == "connection":
                    return verdict_command(event.id, Verdict.PERMANENT_ACCEPT) + bytes(padding)
                return None

            with self.subTest(padding=padding), attached(policy) as (sim, _agent):
                for port in (50000, 50001):
                    flow = Flow("tcp", "10.0.0.5", port, "93.184.215.14", 443)
                    self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
                    self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT, port)
                    self.assertTrue(sim.agent_connected, "the agent is still attached")

    def test_commands_are_teed_in_order(self):
        def policy(event):
            if event.kind == "connection":
                return [GET_LOGS, verdict_command(event.id, Verdict.PERMANENT_BLOCK)]
            return None

        with attached(policy) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_BLOCK)
            first, second = sim.next_command(timeout=5), sim.next_command(timeout=5)
            assert first is not None and second is not None
            self.assertEqual((first.name, second.name), ("get_logs", "verdict"))
            self.assertEqual(second.verdict, Verdict.PERMANENT_BLOCK)

    def test_script_and_agent_write_at_once(self):
        # The script's commands go straight to the driver while the agent's verdicts come over the
        # pipe; neither may lose or hold up the other.
        count = 300
        stop = threading.Event()

        def hammer():
            while not stop.is_set():
                sim.send(GET_LOGS)

        with attached() as (sim, _agent):
            thread = threading.Thread(target=hammer)
            thread.start()
            try:
                flows = [Flow("tcp", "10.0.0.5", 20000 + i, "93.184.215.14", 443) for i in range(count)]
                for flow in flows:
                    self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=20), sim.packet_cache_len)
            finally:
                stop.set()
                thread.join()
            for flow in flows:
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT)
            self.assertIsNotNone(wait_event(sim, lambda e: e.kind == "connection"))


if __name__ == "__main__":
    unittest.main()
