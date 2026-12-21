"""Everything the agent can write to the driver: each verdict and how the driver then enforces it, the
other commands (UpdateV4/V6, ClearCache, GetLogs, PrintMemoryStats, Shutdown), and the mistakes a
buggy agent can make (a verdict for no pended packet, an out-of-range verdict, a short or unknown
command). The driver must never leave a pended packet without a verdict, and a bad command must
only be logged."""
from __future__ import annotations

import struct
import unittest

from support import (
    CLEAR_CACHE,
    GET_LOGS,
    PACKET_MISSING_ID,
    PRINT_MEMORY_STATS,
    SHUTDOWN,
    accept_all,
    attached,
    drain_events,
    driver_logs,
    outcome_name,
    update_command,
    wait_injected,
)

from zfsim import Flow, Verdict, verdict_command, wait_event, wait_for, wait_verdict

DECIDING = [v for v in Verdict if v != Verdict.UNDECIDED]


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


def ipv4_destination(packet: bytes) -> tuple[str, int]:
    """Destination address and port of an IPv4 TCP/UDP packet."""
    header_len = (packet[0] & 0xF) * 4
    address = ".".join(str(b) for b in packet[16:20])
    return address, struct.unpack_from(">H", packet, header_len + 2)[0]


class VerdictTests(unittest.TestCase):
    """Each verdict on a pended outbound connect: it is stored, the connect is released, and the
    connection's later packets get what the verdict says."""

    # The outbound data packet that follows (packet_callouts.rs): temporary verdicts send every
    # packet to the agent, redirects absorb it and inject a redirected copy.
    DATA_PACKET = {
        Verdict.UNDETERMINABLE: "absorb",
        Verdict.ACCEPT: "absorb",
        Verdict.PERMANENT_ACCEPT: "permit",
        Verdict.BLOCK: "absorb",
        Verdict.PERMANENT_BLOCK: "block",
        Verdict.DROP: "absorb",
        Verdict.PERMANENT_DROP: "absorb",
        Verdict.REDIRECT_NAME_SERVER: "absorb",
        Verdict.REDIRECT_TUNNEL: "absorb",
        Verdict.FAILED: "absorb",
    }
    # The same flow authorized again at ALE (ale_callouts.rs, outbound): only permanent blocks
    # are enforced there; the rest is left to the packet layer.
    ALE_CONNECT_AGAIN = {
        Verdict.UNDETERMINABLE: "block",
        Verdict.ACCEPT: "permit",
        Verdict.PERMANENT_ACCEPT: "permit",
        Verdict.BLOCK: "permit",
        Verdict.PERMANENT_BLOCK: "block",
        Verdict.DROP: "permit",
        Verdict.PERMANENT_DROP: "absorb",
        Verdict.REDIRECT_NAME_SERVER: "permit",
        Verdict.REDIRECT_TUNNEL: "permit",
        Verdict.FAILED: "block",
    }
    # Inbound, ALE runs after the packet layer, so the temporary blocks are enforced there too.
    ALE_ACCEPT_AGAIN = {
        Verdict.UNDETERMINABLE: "block",
        Verdict.ACCEPT: "permit",
        Verdict.PERMANENT_ACCEPT: "permit",
        Verdict.BLOCK: "block",
        Verdict.PERMANENT_BLOCK: "block",
        Verdict.DROP: "absorb",
        Verdict.PERMANENT_DROP: "absorb",
        Verdict.REDIRECT_NAME_SERVER: "permit",
        Verdict.REDIRECT_TUNNEL: "permit",
        Verdict.FAILED: "block",
    }
    TEMPORARY = {Verdict.ACCEPT, Verdict.BLOCK, Verdict.DROP}
    REDIRECT_PORT = {Verdict.REDIRECT_NAME_SERVER: 53, Verdict.REDIRECT_TUNNEL: 717}

    def test_outbound_verdicts(self):
        for verdict in DECIDING:
            with self.subTest(verdict=verdict.name), attached(answer_with(verdict)) as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"first").absorb)

                self.assertEqual(wait_verdict(sim, flow), verdict)
                released = wait_injected(sim)
                self.assertEqual(
                    [(i.transport, i.inbound) for i in released],
                    [(True, False)],
                    "the pended connect is released whatever the verdict; ALE enforces it",
                )
                self.assertEqual(sim.packet_cache_len, 0)

                # Temporary verdicts send the packet to the agent, which answers it with the same
                # verdict: only an accepted copy goes out. A redirect injects a redirected copy.
                goes_out = verdict == Verdict.ACCEPT or verdict in self.REDIRECT_PORT
                outcome = sim.packet(flow, "outbound", b"data")
                self.assertEqual(outcome_name(outcome), self.DATA_PACKET[verdict], outcome)
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0), "nothing stays pended")
                injected = wait_injected(sim, count=int(goes_out), settle=0.3)
                if verdict in self.TEMPORARY:
                    self.assertEqual(len(injected), int(goes_out), "only an accepted copy goes out")
                elif verdict in self.REDIRECT_PORT:
                    self.assertEqual(len(injected), 1, "a redirected copy goes out")
                    address, port = ipv4_destination(injected[0].data)
                    self.assertEqual(port, self.REDIRECT_PORT[verdict])
                    if verdict == Verdict.REDIRECT_NAME_SERVER:
                        self.assertEqual(address, "127.0.0.1")
                else:
                    self.assertEqual(injected, [], "a permanent verdict is applied in place")

                again = sim.ale_connect(flow, pid=1)
                self.assertEqual(outcome_name(again), self.ALE_CONNECT_AGAIN[verdict], again)
                self.assertEqual(sim.packet_cache_len, 0, "a decided connection never pends at ALE")

    def test_inbound_verdicts(self):
        for verdict in DECIDING:
            with self.subTest(verdict=verdict.name), attached(answer_with(verdict)) as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 4000, "93.184.215.14", 50000)
                self.assertTrue(sim.ale_accept(flow, pid=1, payload=b"first").absorb)

                self.assertEqual(wait_verdict(sim, flow), verdict)
                self.assertEqual(len(wait_injected(sim)), 1, "the pended accept is released")
                self.assertEqual(sim.packet_cache_len, 0)

                again = sim.ale_accept(flow, pid=1, payload=b"again")
                self.assertEqual(outcome_name(again), self.ALE_ACCEPT_AGAIN[verdict], again)
                self.assertEqual(sim.packet_cache_len, 0, "a decided connection never pends at ALE")

    def test_ipv6_verdicts_are_enforced(self):
        for verdict, expected in [(Verdict.PERMANENT_ACCEPT, "permit"), (Verdict.PERMANENT_BLOCK, "block")]:
            with self.subTest(verdict=verdict.name), attached(answer_with(verdict)) as (sim, _agent):
                flow = Flow("tcp", "fd00::5", 50000, "2606:4700::1111", 443)
                self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
                self.assertEqual(wait_verdict(sim, flow), verdict)
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"data")), expected)
                self.assertEqual(outcome_name(sim.packet(flow, "inbound", b"data")), expected)


class BadVerdictTests(unittest.TestCase):
    def test_out_of_range_verdict_fails_the_connection(self):
        # A verdict byte no Verdict names is an agent bug: the connection is blocked as FAILED rather
        # than left pended.
        for raw in (11, 255):
            with self.subTest(raw=raw), attached(answer_with(raw)) as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 4000)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"first").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.FAILED)
                self.assertEqual(len(wait_injected(sim)), 1, "the pended connect is still released")
                self.assertEqual(sim.packet_cache_len, 0)
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"data")), "absorb")
                self.assertEqual(sim.packet_cache_len, 0, "a FAILED connection drops, never pends")
                logs = driver_logs(sim)
                self.assertTrue(any(f"invalid verdict value {raw}" in line for line in logs), logs)

    def test_verdict_for_an_unknown_id_is_only_logged(self):
        with attached(holding) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            [pended] = sim.live_ids()
            sim.send(verdict_command(pended + 1000, Verdict.PERMANENT_BLOCK))
            logs = driver_logs(sim)
            self.assertTrue(any(f"Verdict invalid id: {pended + 1000}" in line for line in logs), logs)
            self.assertEqual(sim.live_ids(), [pended], "the pended packet is untouched")
            self.assertEqual(sim.verdict_for(flow), Verdict.UNDECIDED)

    def test_second_verdict_for_a_packet_is_ignored(self):
        with attached(accept_all) as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            event = wait_event(sim, lambda e: e.kind == "connection")
            assert event is not None and event.id is not None
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)

            sim.send(verdict_command(event.id, Verdict.PERMANENT_BLOCK))
            logs = driver_logs(sim)
            self.assertTrue(any(f"Verdict invalid id: {event.id}" in line for line in logs), logs)
            self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT, "the first verdict stands")
            self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"data")), "permit")


class MalformedCommandTests(unittest.TestCase):
    # (command bytes, the error the driver logs for it)
    MALFORMED = [
        (b"", "invalid command: empty command"),
        (b"\x09", "invalid command: unknown command type 9"),
        (b"\xff" + bytes(20), "invalid command: unknown command type 255"),
        (b"\x01", "invalid command: Verdict command too short (0 bytes)"),
        (b"\x01" + bytes(8), "invalid command: Verdict command too short (8 bytes)"),
        (b"\x02" + bytes(13), "invalid command: UpdateV4 command too short (13 bytes)"),
        (b"\x03" + bytes(37), "invalid command: UpdateV6 command too short (37 bytes)"),
        (b"\x05" + bytes(7), "invalid command: GetConnectionsUpdate command too short (7 bytes)"),
    ]

    def test_malformed_commands_are_logged_and_ignored(self):
        with attached() as (sim, _agent):
            for command, error in self.MALFORMED:
                with self.subTest(command=command):
                    sim.send(command)
                    logs = driver_logs(sim)
                    self.assertTrue(any(error in line for line in logs), logs)
            self.assert_still_works(sim)

    def test_malformed_commands_from_the_agent(self):
        # The same, written by the agent over the pipe, so the transport carries them as it would
        # (a zero-length message is not one: the pipe drops it).
        sent = []

        def policy(event):
            if event.kind == "connection" and not sent:
                sent.append(True)
                return [command for command, _ in self.MALFORMED if command] + [
                    verdict_command(event.id, Verdict.PERMANENT_ACCEPT)
                ]
            return accept_all(event)

        with attached(policy) as (sim, agent):
            flow = Flow("tcp", "10.0.0.5", 49999, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            logs = driver_logs(sim)
            for command, error in self.MALFORMED[1:]:
                self.assertTrue(any(error in line for line in logs), (error, logs))
            self.assertTrue(sim.agent_connected, "the agent's session survives its bad commands")
            self.assert_still_works(sim)

    def assert_still_works(self, sim):
        flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
        self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
        self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)


class UpdateTests(unittest.TestCase):
    """UpdateV4 / UpdateV6: the agent changes its mind about a live connection (a rule changed)."""

    def test_update_changes_an_accepted_connection(self):
        for flow in (
            Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443),
            Flow("udp", "10.0.0.5", 50001, "93.184.215.14", 4000),
            Flow("tcp", "fd00::5", 50002, "2606:4700::1111", 443),
            Flow("udp", "fd00::5", 50003, "2606:4700::1111", 4000),
        ):
            with self.subTest(flow=flow), attached() as (sim, _agent):
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"first").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"before")), "permit")

                sim.send(update_command(flow, Verdict.PERMANENT_BLOCK))
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_BLOCK)
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"blocked")), "block")
                self.assertEqual(outcome_name(sim.packet(flow, "inbound", b"blocked")), "block")
                self.assertEqual(outcome_name(sim.ale_connect(flow, pid=1)), "block")

                sim.send(update_command(flow, Verdict.PERMANENT_ACCEPT))
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT)
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"again")), "permit")

    def test_update_to_a_temporary_verdict_asks_the_agent_again(self):
        with attached(answer_with(Verdict.ACCEPT)) as (sim, agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.ACCEPT)
            sim.send(update_command(flow, Verdict.PERMANENT_ACCEPT))
            self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"data")), "permit")

            sim.send(update_command(flow, Verdict.ACCEPT))
            self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"data")), "absorb")
            asked = wait_event(sim, lambda e: e.kind == "connection" and e.payload_layer == 3)
            self.assertIsNotNone(asked, "the packet went to the agent")
            self.assertEqual(len(wait_injected(sim)), 1, "and out once accepted")

    def test_update_for_an_unknown_connection_changes_nothing(self):
        with attached() as (sim, _agent):
            known = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(known, pid=1).absorb)
            self.assertEqual(wait_verdict(sim, known), Verdict.PERMANENT_ACCEPT)
            for other in (
                Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 444),  # same local port
                Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 443),  # other protocol
                Flow("tcp", "10.0.0.6", 50000, "93.184.215.14", 443),  # other local address
            ):
                sim.send(update_command(other, Verdict.PERMANENT_BLOCK))
                self.assertIsNone(sim.verdict_for(other))
            self.assertEqual(sim.verdict_for(known), Verdict.PERMANENT_ACCEPT)
            self.assertEqual(sim.active_conn_count, 1)

    def test_update_with_an_invalid_verdict_is_logged(self):
        with attached() as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            sim.send(update_command(flow, 200))
            logs = driver_logs(sim)
            self.assertTrue(any("invalid verdict value: 200" in line for line in logs), logs)
            self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT)


class ClearCacheTests(unittest.TestCase):
    def test_clear_cache_forgets_every_connection(self):
        flows = [
            Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443),
            Flow("udp", "10.0.0.5", 50001, "93.184.215.14", 4000),
            Flow("tcp", "fd00::5", 50002, "2606:4700::1111", 443),
        ]
        with attached() as (sim, _agent):
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            self.assertEqual(sim.active_conn_count, len(flows))
            drain_events(sim)

            sim.send(CLEAR_CACHE)
            self.assertEqual(sim.active_conn_count, 0)
            for flow in flows:
                self.assertIsNone(sim.verdict_for(flow))
            self.assertEqual(
                [e.kind for e in drain_events(sim) if e.kind != "log"], [], "nothing is reported ended"
            )

            # The next connect of the same flow is a new connection: the agent decides it again.
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1).absorb, flow)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)

    def test_a_packet_pended_across_a_clear_is_still_released(self):
        # The pended packet outlives its connection: its verdict, when it comes, must still
        # release it (a pended packet is never left without a verdict).
        decide = []

        def policy(event):
            if event.kind == "connection" and decide:
                return decide[0]
            return None

        for verdict in (Verdict.PERMANENT_ACCEPT, Verdict.PERMANENT_BLOCK, Verdict.REDIRECT_NAME_SERVER):
            decide[:] = []
            with self.subTest(verdict=verdict.name), attached(policy) as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 50000, "93.184.215.14", 53)
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"query").absorb)
                [pended] = sim.live_ids()
                sim.send(CLEAR_CACHE)
                self.assertEqual(sim.live_ids(), [pended], "the clear does not drop the packet")

                sim.send(verdict_command(pended, verdict))
                self.assertEqual(len(wait_injected(sim)), 1, "the packet is released")
                self.assertEqual(sim.packet_cache_len, 0)


class InfoCommandTests(unittest.TestCase):
    def test_memory_stats_report_the_caches(self):
        with attached(holding) as (sim, _agent):
            pended = Flow("tcp", "10.0.0.5", 50000, "93.184.215.14", 443)
            self.assertTrue(sim.ale_connect(pended, pid=1).absorb)
            sim.send(PRINT_MEMORY_STATS)
            logs = driver_logs(sim)
            stats = [line for line in logs if line.startswith("MemStats:")]
            self.assertEqual(len(stats), 1, logs)
            self.assertIn("connections active=1 ended=0", stats[0])
            self.assertIn("packet_cache=1", stats[0])

    def test_get_logs_empties_the_log(self):
        with attached() as (sim, _agent):
            sim.send(b"\x09")
            self.assertTrue(any("invalid command: unknown command type" in line for line in driver_logs(sim)))
            self.assertEqual(driver_logs(sim), [], "a line is handed out once")

    def test_get_logs_reaches_the_agent(self):
        with attached() as (sim, agent):
            sim.send(b"\x09")
            sim.send(GET_LOGS)
            self.assertTrue(
                wait_for(lambda: any(e.kind == "log" for e in agent.events)), "the agent got the log line"
            )


class ShutdownTests(unittest.TestCase):
    def test_shutdown_resolves_pended_packets_and_ends_the_session(self):
        with attached(holding) as (sim, agent):
            flows = [Flow("udp", "10.0.0.5", 50000 + i, "93.184.215.14", 4000) for i in range(3)]
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
            self.assertEqual(sim.packet_cache_len, 3)

            sim.send(SHUTDOWN)
            self.assertEqual(sim.packet_cache_len, 0, "every pended packet is resolved")
            self.assertEqual(len(wait_injected(sim, 3)), 3, "and released (blocked)")
            for flow in flows:
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_BLOCK)
            # The agent's read ends, as it does on the device once its queue is run down.
            agent.join()
            self.assertFalse(sim.agent_connected)

            # From now on nothing is held: the filters are going away.
            late = Flow("tcp", "10.0.0.5", 50100, "93.184.215.14", 443)
            self.assertEqual(outcome_name(sim.ale_connect(late, pid=1)), "permit")
            self.assertEqual(outcome_name(sim.packet(late, "outbound", b"x")), "permit")
            self.assertEqual(sim.packet_cache_len, 0)


if __name__ == "__main__":
    unittest.main()
