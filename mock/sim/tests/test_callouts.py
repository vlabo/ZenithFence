"""The callout paths the basic round trip does not take: reauthorized and loopback connections
(info-only events), inbound packets ahead of ALE, the bandwidth counters, protocols without a
connection, malformed and self-injected packets, many connections at once, and the backlog limit
where the driver stops pending and fails closed."""
from __future__ import annotations

import struct
import unittest

from support import (
    PACKET_MISSING_ID,
    accept_all,
    attached,
    drain_events,
    outcome_name,
    wait_injected,
)

from zfsim import Flow, Verdict, verdict_command, wait_event, wait_for, wait_verdict

MAX_PENDING_PACKETS = 32_768  # driver/src/id_cache.rs
TRANSPORT, NETWORK = 4, 3


def holding(event):
    """A policy that never answers."""
    return None


def connections(events):
    return [e for e in events if e.kind == "connection"]


def ipv4(protocol: int, body: bytes, *, ihl: int = 5, total: int | None = None) -> bytes:
    """An IPv4 packet 10.0.0.5 -> 1.2.3.4 around `body`, with header fields to break."""
    total = 20 + len(body) if total is None else total
    header = struct.pack(
        ">BBHHHBBH4s4s", 0x40 | ihl, 0, total, 0, 0, 64, protocol, 0, bytes([10, 0, 0, 5]), bytes([1, 2, 3, 4])
    )
    return header + bytes(max(ihl - 5, 0) * 4) + body


class InfoOnlyTests(unittest.TestCase):
    """Connections ALE cannot pend: user space hears of them with an info-only event (no packet id,
    nothing to answer) and the packet layer holds the real packets."""

    def test_reauthorized_new_connection(self):
        with attached() as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            outcome = sim.ale_connect(flow, pid=4242, reauth=True)
            self.assertEqual(outcome_name(outcome), "permit", "a reauthorization cannot be pended")
            self.assertEqual(sim.packet_cache_len, 0)
            self.assertEqual(sim.verdict_for(flow), Verdict.UNDECIDED)

            info = wait_event(sim, lambda e: e.kind == "connection")
            assert info is not None
            self.assertEqual(
                (info.id, info.pid, info.flow, info.direction, info.payload_layer),
                (PACKET_MISSING_ID, 4242, flow, "outbound", TRANSPORT),
            )

            # The real packet is held at the packet layer, under the process id ALE recorded.
            self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"data")), "absorb")
            asked = wait_event(sim, lambda e: e.kind == "connection")
            assert asked is not None
            self.assertNotEqual(asked.id, PACKET_MISSING_ID)
            self.assertEqual((asked.pid, asked.payload_layer), (4242, NETWORK))
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            [released] = wait_injected(sim)
            self.assertEqual((released.transport, released.inbound), (False, False))
            self.assertTrue(released.data.endswith(b"data"))
            self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"more")), "permit")

    def test_reauthorizing_a_pended_connection(self):
        with attached(holding) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=7).absorb)
            first = wait_event(sim, lambda e: e.kind == "connection")
            assert first is not None

            outcome = sim.ale_connect(flow, pid=7, reauth=True)
            self.assertEqual(outcome_name(outcome), "permit")
            info = wait_event(sim, lambda e: e.kind == "connection")
            assert info is not None
            self.assertEqual((info.id, info.pid), (PACKET_MISSING_ID, 7))
            self.assertEqual(sim.live_ids(), [first.id], "only the first connect is pended")

    def test_reauthorizing_a_decided_connection(self):
        for verdict, expected in [(Verdict.PERMANENT_ACCEPT, "permit"), (Verdict.PERMANENT_BLOCK, "block")]:
            policy = lambda e, v=verdict: v if e.kind == "connection" else None  # noqa: E731
            with self.subTest(verdict=verdict.name), attached(policy) as (sim, _agent):
                flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
                self.assertTrue(sim.ale_connect(flow, pid=7).absorb)
                self.assertEqual(wait_verdict(sim, flow), verdict)
                drain_events(sim)
                self.assertEqual(outcome_name(sim.ale_connect(flow, pid=7, reauth=True)), expected)
                self.assertEqual(connections(drain_events(sim)), [], "the agent is not asked again")

    def test_inbound_loopback_is_accepted_and_reported(self):
        with attached(holding) as (sim, _agent):
            flow = Flow("tcp", "127.0.0.1", 8080, "127.0.0.1", 50000)
            self.assertEqual(outcome_name(sim.ale_accept(flow, pid=31)), "permit", "loopback cannot pend")
            self.assertEqual(sim.verdict_for(flow), Verdict.ACCEPT)
            self.assertEqual(sim.packet_cache_len, 0)
            info = wait_event(sim, lambda e: e.kind == "connection")
            assert info is not None
            self.assertEqual((info.id, info.pid, info.direction), (PACKET_MISSING_ID, 31, "inbound"))


class InterfaceTests(unittest.TestCase):
    """Every connection event carries the interface that carries the packet: the one it goes out of,
    or came in on. That is not always the one that owns the local address (weak host model)."""

    # (flow, inbound): both address families, TCP and UDP, both directions
    FLOWS = [
        (Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443), False),
        (Flow("udp", "10.0.0.5", 50001, "1.1.1.1", 53), False),
        (Flow("tcp", "fd00::5", 50002, "2606:4700::1111", 443), False),
        (Flow("udp", "fd00::5", 50003, "2606:4700::1111", 53), False),
        (Flow("tcp", "10.0.0.5", 443, "93.184.215.14", 50004), True),
        (Flow("udp", "10.0.0.5", 4000, "93.184.215.14", 50005), True),
        (Flow("tcp", "fd00::5", 443, "2606:4700::1111", 50006), True),
        (Flow("udp", "fd00::5", 4000, "2606:4700::1111", 50007), True),
    ]

    def classify(self, sim, flow, inbound, **kwargs):
        return (sim.ale_accept if inbound else sim.ale_connect)(flow, pid=3, payload=b"x", **kwargs)

    def test_weak_host_reports_the_carrying_interface(self):
        for flow, inbound in self.FLOWS:
            with self.subTest(flow=flow, inbound=inbound), attached(holding) as (sim, _agent):
                self.assertTrue(self.classify(sim, flow, inbound, interface=7, local_interface=9).absorb)
                [asked] = connections(drain_events(sim))
                self.assertNotEqual(asked.id, PACKET_MISSING_ID)
                self.assertEqual((asked.flow, asked.interface_index), (flow, 7))

    def test_weak_host_info_only_events(self):
        loopback = [
            (Flow("tcp", "127.0.0.1", 8080, "127.0.0.1", 50000), True, False),
            (Flow("udp", "::1", 8080, "::1", 50001), True, False),
        ]
        reauthorized = [(flow, inbound, True) for flow, inbound in self.FLOWS if not inbound]
        for flow, inbound, reauth in reauthorized + loopback:
            with self.subTest(flow=flow, inbound=inbound), attached(holding) as (sim, _agent):
                outcome = self.classify(sim, flow, inbound, reauth=reauth, interface=7, local_interface=9)
                self.assertEqual(outcome_name(outcome), "permit")
                [info] = connections(drain_events(sim))
                self.assertEqual((info.id, info.flow, info.interface_index), (PACKET_MISSING_ID, flow, 7))

    def test_weak_host_later_packets(self):
        """The events of a connection that is already cached: an accept held again while undecided
        and an undecided connect classified again."""
        for flow, inbound in self.FLOWS:
            with self.subTest(flow=flow, inbound=inbound), attached(holding) as (sim, _agent):
                self.classify(sim, flow, inbound, interface=7, local_interface=9)
                self.classify(sim, flow, inbound, reauth=True, interface=8, local_interface=9)
                self.assertEqual([e.interface_index for e in connections(drain_events(sim))], [7, 8])

    def test_unknown_carrying_interface_falls_back_to_the_local_one(self):
        for flow, inbound in self.FLOWS:
            for unknown in (None, 0):  # the classify field is empty, or holds no index
                with self.subTest(flow=flow, inbound=inbound, unknown=unknown), attached(holding) as (sim, _agent):
                    self.classify(sim, flow, inbound, interface=unknown, local_interface=9)
                    [asked] = connections(drain_events(sim))
                    self.assertEqual(asked.interface_index, 9)

    def test_no_interface_known(self):
        for flow, inbound in self.FLOWS:
            with self.subTest(flow=flow, inbound=inbound), attached(holding) as (sim, _agent):
                self.classify(sim, flow, inbound, interface=None)
                [asked] = connections(drain_events(sim))
                self.assertEqual(asked.interface_index, 0)

    def test_large_interface_index(self):
        for flow, inbound in self.FLOWS:
            with self.subTest(flow=flow, inbound=inbound), attached(holding) as (sim, _agent):
                self.classify(sim, flow, inbound, interface=0xFFFFFFFE, local_interface=9)
                [asked] = connections(drain_events(sim))
                self.assertEqual(asked.interface_index, 0xFFFFFFFE)

    def test_accept_is_reinjected_on_the_local_interface(self):
        """Only the report changes: a held accept is still delivered to the interface that owns the
        address."""
        for flow, inbound in self.FLOWS:
            if not inbound:
                continue
            with self.subTest(flow=flow), attached() as (sim, _agent):
                self.assertTrue(self.classify(sim, flow, inbound, interface=7, local_interface=9).absorb)
                [released] = wait_injected(sim)
                self.assertEqual((released.inbound, released.transport, released.interface_index), (True, True, 9))

    def test_pended_ale_connections(self):
        for flow, accept in [
            (Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443), False),
            (Flow("udp", "fd00::5", 50001, "2606:4700::1111", 53), False),
            (Flow("tcp", "10.0.0.5", 443, "93.184.215.14", 50002), True),
            (Flow("udp", "fd00::5", 4000, "2606:4700::1111", 50003), True),
        ]:
            with self.subTest(flow=flow, accept=accept), attached(holding) as (sim, _agent):
                call = sim.ale_accept if accept else sim.ale_connect
                self.assertTrue(call(flow, pid=3, payload=b"x", interface=7).absorb)
                asked = wait_event(sim, lambda e: e.kind == "connection")
                assert asked is not None
                self.assertNotEqual(asked.id, PACKET_MISSING_ID)
                self.assertEqual((asked.flow, asked.interface_index), (flow, 7))

    def test_info_only_events(self):
        with attached(holding) as (sim, _agent):
            reauthorized = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertEqual(outcome_name(sim.ale_connect(reauthorized, pid=1, reauth=True, interface=11)), "permit")
            loopback = Flow("tcp", "127.0.0.1", 8080, "127.0.0.1", 50000)
            self.assertEqual(outcome_name(sim.ale_accept(loopback, pid=2, interface=1)), "permit")
            events = connections(drain_events(sim))
            self.assertEqual(
                [(e.id, e.flow, e.interface_index) for e in events],
                [(PACKET_MISSING_ID, reauthorized, 11), (PACKET_MISSING_ID, loopback, 1)],
            )

    def test_packet_layer_reports_its_own_interface(self):
        with attached(holding) as (sim, _agent):
            # ALE reported the connection on one interface; the packet layer reports the interface
            # each held packet actually goes out of.
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            sim.ale_connect(flow, pid=1, reauth=True, interface=11)
            self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"data", interface=12)), "absorb")
            icmp = Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0)
            self.assertEqual(outcome_name(sim.packet(icmp, "inbound", b"\x00\x00\x00\x00", interface=13)), "absorb")
            icmp6 = Flow("icmpv6", "fd00::5", 0, "fd00::1", 0)
            self.assertEqual(outcome_name(sim.packet(icmp6, "outbound", b"\x80\x00\x00\x00", interface=14)), "absorb")
            events = connections(drain_events(sim))
            self.assertEqual(
                [(e.flow, e.payload_layer, e.interface_index) for e in events],
                [(flow, TRANSPORT, 11), (flow, NETWORK, 12), (icmp, NETWORK, 13), (icmp6, NETWORK, 14)],
            )


class InboundTests(unittest.TestCase):
    def test_inbound_packet_ahead_of_ale_goes_on_to_ale(self):
        # Inbound, the packet layer runs before ALE: a packet of a connection it does not know is
        # left for ALE, which pends the new connection with its process id.
        with attached() as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 443, "93.184.215.14", 50000)
            self.assertEqual(outcome_name(sim.packet(flow, "inbound", b"syn")), "permit")
            self.assertIsNone(sim.verdict_for(flow), "the packet layer creates no entry")
            self.assertEqual(connections(drain_events(sim)), [])

            self.assertTrue(sim.ale_accept(flow, pid=99, payload=b"syn").absorb)
            asked = wait_event(sim, lambda e: e.kind == "connection")
            assert asked is not None
            self.assertEqual((asked.pid, asked.direction), (99, "inbound"))
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            self.assertEqual(outcome_name(sim.packet(flow, "inbound", b"data")), "permit")

    def test_inbound_packets_while_undecided_are_all_held(self):
        with attached(holding) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 4000, "93.184.215.14", 50000)
            self.assertTrue(sim.ale_accept(flow, pid=1, payload=b"one").absorb)
            self.assertTrue(sim.ale_accept(flow, pid=1, payload=b"two").absorb)
            self.assertEqual(sim.packet_cache_len, 2)
            ids = sim.live_ids()

            for packet_id in ids:
                sim.send(verdict_command(packet_id, Verdict.PERMANENT_ACCEPT))
            injected = wait_injected(sim, 2)
            self.assertEqual(len(injected), 2, "every held packet is released")
            self.assertEqual(sim.packet_cache_len, 0)


class CounterTests(unittest.TestCase):
    """The connection-end event carries what the packet layer counted: whole IP packets."""

    def test_connection_end_counts_the_traffic(self):
        for flow, header in [
            (Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443), 20 + 20),
            (Flow("udp", "10.0.0.5", 50001, "93.184.215.14", 4000), 20 + 8),
            (Flow("tcp", "fd00::5", 50002, "2606:4700::1111", 443), 40 + 20),
        ]:
            with self.subTest(flow=flow), attached() as (sim, _agent):
                self.assertTrue(sim.ale_connect(flow, pid=55).absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                sent = [100, 10, 1400]
                received = [50, 700]
                for size in sent:
                    sim.packet(flow, "outbound", bytes(size))
                for size in received:
                    sim.packet(flow, "inbound", bytes(size))
                drain_events(sim)

                sim.endpoint_close(flow, pid=55)
                end = wait_event(sim, lambda e: e.kind == "connection_end")
                assert end is not None
                self.assertEqual((end.flow, end.pid, end.direction), (flow, 55, "outbound"))
                self.assertEqual(end.tx_packets, len(sent))
                self.assertEqual(end.tx_bytes, sum(sent) + header * len(sent))
                self.assertEqual(end.rx_packets, len(received))
                self.assertEqual(end.rx_bytes, sum(received) + header * len(received))

    def test_blocked_packets_are_counted_too(self):
        def policy(event):
            return Verdict.PERMANENT_BLOCK if event.kind == "connection" else None

        with attached(policy) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_BLOCK)
            sim.packet(flow, "outbound", bytes(60))
            sim.endpoint_close(flow, pid=1)
            end = wait_event(sim, lambda e: e.kind == "connection_end")
            assert end is not None
            self.assertEqual((end.tx_packets, end.tx_bytes), (1, 100))


class ConnectionlessTests(unittest.TestCase):
    """Protocols without a connection are decided packet by packet."""

    def test_every_packet_goes_to_the_agent(self):
        for flow, v6 in [
            (Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0), False),
            (Flow("igmp", "10.0.0.5", 0, "224.0.0.1", 0), False),
            (Flow("icmpv6", "fd00::5", 0, "fd00::1", 0), True),
        ]:
            with self.subTest(flow=flow), attached() as (sim, _agent):
                for i in range(3):
                    self.assertEqual(outcome_name(sim.packet(flow, "outbound", bytes([0x80, 0, 0, i]))), "absorb")
                asked = connections(drain_events(sim))
                self.assertEqual([e.flow for e in asked], [flow] * 3)
                self.assertEqual(len({e.id for e in asked}), 3, "one id per packet")
                injected = wait_injected(sim, 3)
                self.assertEqual([(i.ipv6, i.transport) for i in injected], [(v6, False)] * 3)
                self.assertIsNone(sim.verdict_for(flow), "nothing is cached")

    def test_blocked_copies_are_not_reinjected(self):
        def policy(event):
            return Verdict.BLOCK if event.kind == "connection" else None

        with attached(policy) as (sim, _agent):
            flow = Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0)
            self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"\x08\x00\x00\x00")), "absorb")
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0))
            self.assertEqual(wait_injected(sim, 0, settle=0.3), [])


class MalformedPacketTests(unittest.TestCase):
    """Bytes tcpip.sys would never hand over: the driver must not hold them, nor tell the agent about
    them, nor stop working."""

    MALFORMED = {
        "empty": b"",
        "one byte": b"\x45",
        "IPv4 header only, no TCP header": ipv4(6, b""),
        "truncated TCP header": ipv4(6, b"\x00\x50\x01"),
        "truncated UDP header": ipv4(17, b"\x00\x35"),
        "IHL below 5": ipv4(6, bytes(20), ihl=3),
        "IHL past the buffer": ipv4(6, bytes(8), ihl=15)[:30],
        "version 0": bytes(40),
        "truncated IPv6 header": b"\x60" + bytes(30),
    }

    def test_malformed_packets_are_not_held(self):
        with attached() as (sim, _agent):
            for name, data in self.MALFORMED.items():
                for direction in ("outbound", "inbound"):
                    with self.subTest(name, direction=direction):
                        outcome = sim.packet_bytes(data, direction)
                        self.assertFalse(outcome.absorb, outcome)
                        self.assertEqual(sim.packet_cache_len, 0)
            self.assertEqual(connections(drain_events(sim)), [], "the agent is told nothing")
            self.assertEqual(sim.drain_injected(), [])

            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb, "the driver still works")
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)

    def test_self_injected_packets_pass_unclassified(self):
        # What the driver injected comes back through the packet layer: it must pass, not be pended
        # (or dropped) a second time.
        with attached() as (sim, _agent):
            for data in (
                ipv4(1, b"\x08\x00\x00\x00"),  # ICMP: otherwise pended
                ipv4(6, struct.pack(">HHIIBBHHH", 50000, 443, 0, 0, 0x50, 0x18, 0, 0, 0)),  # unknown TCP
            ):
                for direction in ("outbound", "inbound"):
                    outcome = sim.packet_bytes(data, direction, injected_by_self=True)
                    self.assertEqual(outcome_name(outcome), "permit", (data, direction))
            self.assertEqual(sim.packet_cache_len, 0)
            self.assertEqual(connections(drain_events(sim)), [])


class LoadTests(unittest.TestCase):
    def test_many_connections_at_once(self):
        count = 2000
        with attached() as (sim, agent):
            flows = [Flow("udp", f"10.1.{i // 250}.{i % 250 + 1}", 20000 + i, "93.184.215.14", 4000) for i in range(count)]
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=30), sim.packet_cache_len)
            asked = [e for e in agent.events if e.kind == "connection"]
            self.assertEqual(len(asked), count)
            self.assertEqual(len({e.id for e in asked}), count, "ids are unique")
            self.assertEqual({e.flow for e in asked}, set(flows))
            self.assertEqual(len(wait_injected(sim, count)), count)
            for flow in flows:
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT)
            self.assertEqual(sim.active_conn_count, count)


class BacklogTests(unittest.TestCase):
    """When user space stops answering, the driver holds at most MAX_PENDING_PACKETS. Past that it
    fails closed without pending or caching anything, so a retry later is decided afresh."""

    def test_full_packet_cache_fails_closed(self):
        with attached(holding) as (sim, _agent):

            def new_flow(i):
                return Flow("tcp", f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", 20000 + i % 40000, "93.184.215.14", 443)

            for i in range(MAX_PENDING_PACKETS):
                self.assertTrue(sim.ale_connect(new_flow(i), pid=1).absorb, i)
            self.assertEqual(sim.packet_cache_len, MAX_PENDING_PACKETS)
            ids = sim.live_ids()

            over = new_flow(MAX_PENDING_PACKETS)
            self.assertEqual(outcome_name(sim.ale_connect(over, pid=1)), "block")
            self.assertIsNone(sim.verdict_for(over), "nothing is cached for the refused connect")
            inbound = Flow("tcp", "10.0.0.5", 443, "93.184.215.99", 50002)
            self.assertEqual(outcome_name(sim.ale_accept(inbound, pid=1)), "block")
            self.assertIsNone(sim.verdict_for(inbound))
            icmp = Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0)
            self.assertEqual(outcome_name(sim.packet(icmp, "outbound", b"\x08\x00\x00\x00")), "absorb")
            self.assertEqual(sim.packet_cache_len, MAX_PENDING_PACKETS, "nothing more is held")

            # One answer frees a slot: the refused connect, retried, is pended this time.
            sim.send(verdict_command(ids[0], Verdict.PERMANENT_ACCEPT))
            self.assertTrue(wait_for(lambda: sim.packet_cache_len < MAX_PENDING_PACKETS))
            self.assertTrue(sim.ale_connect(over, pid=1).absorb)


if __name__ == "__main__":
    unittest.main()
