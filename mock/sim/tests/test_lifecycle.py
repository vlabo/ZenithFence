"""Connection lifecycle: how a connection the driver tracks is born, counted, reported, ended,
reused and finally forgotten.

The OS signals the end of a connection two ways (driver/src/ale_callouts.rs): ALE endpoint
closure names one connection (`endpoint_closure_v4/v6` -> `ConnectionCache::end_v4/v6`), ALE
resource release names a local port (`ale_resource_monitor` -> `end_all_on_port_v4/v6`). Both
only *mark* the connection ended and send `connection_end` with its final counters; the entry
stays in the cache so late packets (a FIN, a retransmit, a late DNS answer) still get its
verdict. The agent's CleanEndedConnections removes ended entries once they are a minute old and
evicts idle ones, as a fallback for a missed close, after a window per protocol: UDP 5 min
(RFC 4787), TCP 2 h 4 min (RFC 5382) (`ports_clean_ended` in connection_cache.rs);
GetConnectionsUpdate reports the counters of the active ones (device.rs).

An OUTBOUND TCP/UDP packet with no cache entry (its connection was evicted, cleared, or ended
and removed) is not dropped: the packet layer caches the flow undecided, with no pid, and sends
the packet to the agent, which decides the flow anew (packet_callouts.rs; test_stale.py covers
it).

Every test drives the real driver through zfsim with a PipeAgent attached over the pipe. Tests
that need time to pass run in a process of their own (`run_isolated`), because
`Sim.advance_clock` moves the clock for the rest of the process.

Tests marked `@unittest.expectedFailure` assert the behaviour the driver should have and
currently does not; each names the issue.
"""
from __future__ import annotations

import time
import unittest

from lifecycle_support import (
    DNS_PORT,
    SOAK,
    TCP,
    TUNNEL_PORT,
    UDP,
    answer,
    answer_by,
    asked,
    counters,
    ends,
    holding,
    parse_packet,
    request_update,
    run_isolated,
    wire_size,
)
from support import (
    CLEAR_CACHE,
    PACKET_MISSING_ID,
    attached,
    drain_events,
    outcome_name,
    update_command,
    wait_injected,
)

from zfsim import Flow, Verdict, verdict_command, wait_event, wait_for, wait_verdict

# The driver's stale windows (driver/src/connection_cache.rs UDP_STALE_MS / TCP_STALE_MS): an idle
# connection is evicted after its protocol's window. The scenarios that move the clock use them so
# that they land on the side of the window they mean to test.
UDP_STALE_MS = 5 * 60 * 1000
TCP_STALE_MS = (2 * 60 + 4) * 60 * 1000

# One flow per (protocol, family), the matrix most tests run over.
OUTBOUND_FLOWS = [
    Flow("tcp", "10.0.0.5", 50100, "93.184.215.14", 443),
    Flow("udp", "10.0.0.5", 50101, "93.184.215.14", 4000),
    Flow("tcp", "fd00::5", 50102, "2606:4700::1111", 443),
    Flow("udp", "fd00::5", 50103, "2606:4700::1111", 4000),
]
INBOUND_FLOWS = [
    Flow("tcp", "10.0.0.5", 8443, "198.51.100.7", 50200),
    Flow("udp", "10.0.0.5", 5353, "198.51.100.7", 50201),
    Flow("tcp", "fd00::5", 8443, "2001:db8:77::7", 50202),
    Flow("udp", "fd00::5", 5353, "2001:db8:77::7", 50203),
]


def first_payload(flow: Flow) -> bytes | None:
    """The data the ALE classify carries: a UDP connect keeps its datagram, a TCP connect none."""
    return b"first" if flow.protocol == UDP else None


def authorize(test, sim, flow: Flow, *, pid: int, inbound: bool = False, expect=Verdict.PERMANENT_ACCEPT):
    """The OS authorizes a new connection at ALE; it pends and the agent decides."""
    run = sim.ale_accept if inbound else sim.ale_connect
    outcome = run(flow, pid=pid, payload=first_payload(flow))
    test.assertTrue(
        outcome.absorb, f"a new connection {flow} must pend at ALE, got {outcome_name(outcome)}"
    )
    verdict = wait_verdict(sim, flow)
    test.assertEqual(verdict, expect, f"the agent's verdict for {flow} did not land in the cache")
    return verdict


# =============================================================================================
# Endpoint closure
# =============================================================================================


class EndpointCloseTests(unittest.TestCase):
    """ALE endpoint closure: the OS tells the driver one socket's connection is over."""

    def test_close_reports_the_end_once_with_counters(self):
        """An application downloads something and closes the socket (closesocket()). The driver
        must send exactly one `connection_end` carrying the connection's 5-tuple, the process
        that owned it, its direction and the whole IP packets it counted each way, and the
        connection stops counting as active. Exercises `endpoint_closure_v4/v6` ->
        `ConnectionCache::end_v4/v6` -> `Connection::end_info`, for TCP and UDP over IPv4 and
        IPv6."""
        for flow in OUTBOUND_FLOWS:
            with self.subTest(flow=flow), attached() as (sim, _agent):
                authorize(self, sim, flow, pid=4100)
                sent, received = [100, 0, 1200], [700, 30]
                for size in sent:
                    self.assertEqual(outcome_name(sim.packet(flow, "outbound", bytes(size))), "permit")
                for size in received:
                    self.assertEqual(outcome_name(sim.packet(flow, "inbound", bytes(size))), "permit")
                self.assertEqual(sim.active_conn_count, 1)
                drain_events(sim)

                sim.endpoint_close(flow, pid=4100)
                events = drain_events(sim)
                [end] = ends(events) or [None]
                self.assertIsNotNone(end, f"no connection_end after the close: {events}")
                self.assertEqual(len(ends(events)), 1, "exactly one connection_end per close")
                self.assertEqual((end.flow, end.pid, end.direction), (flow, 4100, "outbound"))
                self.assertEqual(
                    counters(end),
                    (
                        len(sent),
                        sum(wire_size(flow, s) for s in sent),
                        len(received),
                        sum(wire_size(flow, s) for s in received),
                    ),
                    "the end event must carry every IP packet the packet layer saw, headers included",
                )
                self.assertEqual(sim.active_conn_count, 0, "an ended connection is no longer active")

    def test_inbound_close_reports_an_inbound_end(self):
        """A server accepted a client (ALE recv-accept pended it, the agent allowed it), served it
        and the client hung up. The end event must say "inbound", carry the server process's pid
        and count what the server received as rx and what it sent as tx (the local view, not the
        packet's)."""
        for flow in INBOUND_FLOWS:
            with self.subTest(flow=flow), attached() as (sim, _agent):
                authorize(self, sim, flow, pid=4200, inbound=True)
                self.assertEqual(outcome_name(sim.packet(flow, "inbound", bytes(300))), "permit")
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", bytes(50))), "permit")
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", bytes(60))), "permit")
                drain_events(sim)

                sim.endpoint_close(flow, pid=4200)
                [end] = ends(drain_events(sim))
                self.assertEqual((end.flow, end.pid, end.direction), (flow, 4200, "inbound"))
                self.assertEqual(
                    counters(end),
                    (2, wire_size(flow, 50) + wire_size(flow, 60), 1, wire_size(flow, 300)),
                    "rx must be what arrived for the server, tx what it sent",
                )

    def test_late_packets_after_close_keep_the_verdict(self):
        """After closesocket() TCP still exchanges FIN/ACK and the peer may retransmit; a UDP
        answer can arrive after the socket is gone. Those packets belong to the ended connection,
        which the driver keeps for a minute exactly so they get its verdict instead of being
        treated as unknown (an outbound one would go to the agent as a new flow with no pid, an
        inbound one would pass unchecked): permitted for an allowed connection, blocked for a
        blocked one. They
        must not reopen the connection, be sent to the agent, or produce another end event.
        (`get_verdict` / `with_connection` return ENDED entries; this is the case where that is
        right.)"""
        for verdict, expected in [(Verdict.PERMANENT_ACCEPT, "permit"), (Verdict.PERMANENT_BLOCK, "block")]:
            for flow in OUTBOUND_FLOWS:
                case = self.subTest(verdict=verdict.name, flow=flow)
                with case, attached(answer(verdict)) as (sim, _agent):
                    authorize(self, sim, flow, pid=4300, expect=verdict)
                    sim.endpoint_close(flow, pid=4300)
                    self.assertEqual(len(ends(drain_events(sim))), 1)

                    for direction in ("inbound", "outbound", "inbound"):
                        outcome = sim.packet(flow, direction, b"FIN")
                        self.assertEqual(outcome_name(outcome), expected, f"late {direction} packet")
                    self.assertEqual(sim.verdict_for(flow), verdict, "the ended connection keeps its verdict")
                    self.assertEqual(sim.active_conn_count, 0, "late packets do not revive the connection")
                    late = drain_events(sim)
                    self.assertEqual(asked(late), [], "late packets are not sent to the agent")
                    self.assertEqual(ends(late), [], "late packets cause no further end event")

    # ZF-06 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_connection_end_is_sent_only_once(self):
        """ISSUE (driver bug, low): a second end signal for an already ended connection sends a
        second `connection_end` and moves its end time forward. Real cases: the OS indicates the
        closure again, or a port release ends the socket's connections before the endpoint
        closure of one of them arrives (`end_connection` in connection_cache.rs:150 calls
        `conn.end()` and the callback with no `has_ended()` check, while `end_all_on_port`,
        line 177, does check). The agent then sees the connection end twice, and if it adds up
        end counters, counts its traffic twice. Expected: one end event per connection, whatever
        signals arrive."""
        for order in ("close, close", "release, close"):
            with self.subTest(order=order), attached() as (sim, _agent):
                flow = Flow("udp", "10.0.0.5", 50300, "93.184.215.14", 4000)
                authorize(self, sim, flow, pid=4400)
                sim.packet(flow, "outbound", bytes(10))
                drain_events(sim)
                if order.startswith("release"):
                    sim.resource_release("udp", flow.local_port)
                else:
                    sim.endpoint_close(flow, pid=4400)
                sim.endpoint_close(flow, pid=4400)
                self.assertEqual(
                    len(ends(drain_events(sim))), 1, f"{order}: connection_end sent more than once"
                )

    def test_close_of_an_unknown_connection_is_silent(self):
        """Endpoint closures arrive for every socket on the machine, including ones the driver
        never saw (opened before it loaded, cleared by ClearCache, or a near miss of a tracked
        one). A closure must match the exact 5-tuple and protocol: anything else is ignored and
        the tracked connection stays active."""
        with attached() as (sim, _agent):
            known = Flow("tcp", "10.0.0.5", 50400, "93.184.215.14", 443)
            authorize(self, sim, known, pid=4500)
            drain_events(sim)
            for other in (
                Flow("tcp", "10.0.0.5", 50401, "93.184.215.14", 443),  # another local port
                Flow("tcp", "10.0.0.5", 50400, "93.184.215.14", 444),  # another remote port
                Flow("tcp", "10.0.0.5", 50400, "93.184.215.15", 443),  # another remote address
                Flow("tcp", "10.0.0.6", 50400, "93.184.215.14", 443),  # another local address
                Flow("udp", "10.0.0.5", 50400, "93.184.215.14", 443),  # another protocol
                Flow("tcp", "fd00::5", 50400, "2606:4700::1111", 443),  # another family
            ):
                sim.endpoint_close(other, pid=4500)
            self.assertEqual(
                ends(drain_events(sim)), [], "a closure of an unknown connection must not report anything"
            )
            self.assertEqual(sim.active_conn_count, 1)
            self.assertEqual(outcome_name(sim.packet(known, "outbound", b"still")), "permit")

    def test_close_while_the_agent_is_still_deciding(self):
        """The application gives up (connect timeout, Ctrl+C) while the first packet is still
        pended and the agent has not answered. The connection ends at once (end event, zero
        counters), but the pended packet is still owed a verdict: when the agent's answer comes
        it must still be released (`Verdict` command -> `inject_*_packet`), and no new connection
        may appear. A pended packet must never be left without a verdict."""
        for flow in (OUTBOUND_FLOWS[1], OUTBOUND_FLOWS[3]):
            with self.subTest(flow=flow), attached(holding) as (sim, _agent):
                self.assertTrue(sim.ale_connect(flow, pid=4600, payload=b"query").absorb)
                [packet_id] = sim.live_ids()
                drain_events(sim)

                sim.endpoint_close(flow, pid=4600)
                [end] = ends(drain_events(sim))
                self.assertEqual((end.flow, end.pid), (flow, 4600))
                self.assertEqual(counters(end), (0, 0, 0, 0))
                self.assertEqual(sim.live_ids(), [packet_id], "the close does not drop the pended packet")

                sim.send(verdict_command(packet_id, Verdict.PERMANENT_ACCEPT))
                self.assertEqual(len(wait_injected(sim)), 1, "the pended packet is released after the close")
                self.assertEqual(sim.packet_cache_len, 0)
                self.assertEqual(sim.active_conn_count, 0, "the verdict must not revive the ended connection")
                self.assertEqual(ends(drain_events(sim)), [], "and must not end it a second time")


# =============================================================================================
# Resource release
# =============================================================================================


class ResourceReleaseTests(unittest.TestCase):
    """ALE resource release: a socket gave its local port back. It carries the protocol and local
    port (no remote side), and ends every connection still active on that port."""

    def test_release_ends_every_connection_on_the_port(self):
        """A UDP socket on port 5300 talked to three peers (an mDNS / game / VoIP socket) and is
        closed without per-peer endpoint closures. The release must end all three, each with its
        own end event and counters, and leave a connection on another port alone."""
        for v6 in (False, True):
            local, remote = ("fd00::5", "2001:db8:1::{}") if v6 else ("10.0.0.5", "198.51.100.{}")
            with self.subTest(v6=v6), attached() as (sim, _agent):
                peers = [Flow("udp", local, 5300, remote.format(i), 6000 + i) for i in range(1, 4)]
                other = Flow("udp", local, 5301, remote.format(9), 6009)
                for i, flow in enumerate(peers + [other]):
                    authorize(self, sim, flow, pid=4700)
                    for _ in range(i + 1):
                        sim.packet(flow, "outbound", bytes(10))
                drain_events(sim)

                sim.resource_release("udp", 5300, v6=v6)
                got = {e.flow: e for e in ends(drain_events(sim))}
                self.assertEqual(set(got), set(peers), "one end event per connection on the released port")
                for i, flow in enumerate(peers):
                    self.assertEqual(
                        (got[flow].tx_packets, got[flow].direction),
                        (i + 1, "outbound"),
                        f"counters of {flow}",
                    )
                self.assertEqual(sim.active_conn_count, 1, "the connection on the other port is still active")
                self.assertEqual(outcome_name(sim.packet(other, "outbound", b"x")), "permit")

    def test_release_is_per_protocol_and_family(self):
        """TCP port 7000 and UDP port 7000 are different resources, and so are the IPv4 and the IPv6
        port 7000 (`end_all_on_port_v4/v6` pick the TCP or UDP array of one family). Releasing one
        must end only the connections of that protocol and family."""
        flows = {
            ("tcp", False): Flow("tcp", "10.0.0.5", 7000, "198.51.100.1", 443),
            ("udp", False): Flow("udp", "10.0.0.5", 7000, "198.51.100.1", 443),
            ("tcp", True): Flow("tcp", "fd00::5", 7000, "2001:db8::1", 443),
            ("udp", True): Flow("udp", "fd00::5", 7000, "2001:db8::1", 443),
        }
        with attached() as (sim, _agent):
            for flow in flows.values():
                authorize(self, sim, flow, pid=4800)
            drain_events(sim)
            remaining = dict(flows)
            for (protocol, v6), flow in flows.items():
                sim.resource_release(protocol, 7000, v6=v6)
                got = [e.flow for e in ends(drain_events(sim))]
                self.assertEqual(got, [flow], f"releasing {protocol} v6={v6} must end exactly {flow}")
                del remaining[(protocol, v6)]
                self.assertEqual(sim.active_conn_count, len(remaining))

    def test_release_after_close_reports_only_the_rest(self):
        """The normal order on Windows: each socket's endpoint closure, then the port's release. A
        connection already ended by its closure must not be reported again by the release
        (`end_all_on_port` skips ended ones); the ones that had no closure are."""
        with attached() as (sim, _agent):
            closed = Flow("udp", "10.0.0.5", 5400, "198.51.100.1", 53)
            open_ = Flow("udp", "10.0.0.5", 5400, "198.51.100.2", 53)
            for flow in (closed, open_):
                authorize(self, sim, flow, pid=4900)
            drain_events(sim)
            sim.endpoint_close(closed, pid=4900)
            self.assertEqual([e.flow for e in ends(drain_events(sim))], [closed])
            sim.resource_release("udp", 5400)
            self.assertEqual(
                [e.flow for e in ends(drain_events(sim))], [open_], "only the connection not yet ended"
            )
            sim.resource_release("udp", 5400)
            self.assertEqual(ends(drain_events(sim)), [], "a second release finds nothing left to end")

    def test_release_of_an_unknown_port_is_silent(self):
        """Ports are released all the time by sockets the driver never tracked (bound but never
        connected, or ICMP). A release of a port with no connections must change nothing."""
        with attached() as (sim, _agent):
            flow = Flow("tcp", "10.0.0.5", 5500, "198.51.100.1", 443)
            authorize(self, sim, flow, pid=5000)
            drain_events(sim)
            for protocol, port, v6 in (
                ("tcp", 5501, False),  # another port
                ("udp", 5500, False),  # another protocol
                ("tcp", 5500, True),  # another family
                ("icmp", 5500, False),  # no connections at all
                ("tcp", 0, False),
            ):
                sim.resource_release(protocol, port, v6=v6)
            self.assertEqual(ends(drain_events(sim)), [])
            self.assertEqual(sim.active_conn_count, 1)

    # ZF-20 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_release_reports_the_connections_process(self):
        """ISSUE (questionable, needs a decision; partly sim fidelity): the end events of a release
        carry the pid of the release classify (`data.get_process_id()`, ale_callouts.rs:660 / 679),
        not the pid the connection was authorized with. zfsim's `resource_release` cannot pass a
        pid and the harness sends 0 (mock/harness/src/api.rs `resource_release_v4`), so the agent
        gets pid 0 here. On Windows the release carries the socket owner's pid, which usually
        matches, but the connection's own pid is what the driver already reports when it evicts a
        stale connection (device.rs:521), and it is the one the agent knows the connection by.
        Expected: the connection's pid."""
        with attached() as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 5600, "198.51.100.1", 4000)
            authorize(self, sim, flow, pid=5100)
            drain_events(sim)
            sim.resource_release("udp", 5600)
            [end] = ends(drain_events(sim))
            self.assertEqual(end.pid, 5100, "the end event must name the process the connection belongs to")

    # ZF-19 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_closing_a_listener_does_not_end_accepted_connections(self):
        """ISSUE (questionable, needs a decision): a TCP server listens on 443 and accepted three
        clients; the accepted sockets share local port 443 but never bound it. When the server
        closes its listening socket (a graceful restart that drains open connections), Windows
        releases the listener's port. The driver ends every connection on port 443
        (`end_all_on_port`, connection_cache.rs:164), so the agent hears the three live clients
        ended; a minute later CleanEndedConnections forgets them, and the next reply the server
        sends each of them goes to the agent again as a new flow with no pid. The release has no
        remote side, so the driver cannot tell the listener from a connection. Expected: the
        accepted connections stay active until their own endpoint closure."""
        with attached() as (sim, _agent):
            clients = [Flow("tcp", "10.0.0.5", 443, f"198.51.100.{i}", 50000 + i) for i in range(1, 4)]
            for flow in clients:
                authorize(self, sim, flow, pid=5200, inbound=True)
            drain_events(sim)
            sim.resource_release("tcp", 443)
            self.assertEqual(ends(drain_events(sim)), [], "accepted connections must not be reported ended")
            self.assertEqual(sim.active_conn_count, len(clients))


# =============================================================================================
# Reusing a 5-tuple
# =============================================================================================


class ReuseTests(unittest.TestCase):
    """A new socket with the same 5-tuple as an ended connection: a UDP client that binds a fixed
    source port (NTP 123, a game client, a DNS forwarder), or a TCP client with SO_REUSEADDR."""

    @staticmethod
    def changing_mind():
        """A policy that blocks the first connection it is asked about and allows every later
        one: the user changed the rule between the two sockets."""
        seen = []

        def decide(event):
            seen.append(event.pid)
            return Verdict.PERMANENT_BLOCK if len(seen) == 1 else Verdict.PERMANENT_ACCEPT

        return answer_by(decide), seen

    # ZF-04 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_reuse_after_close_is_decided_again(self):
        """ISSUE (driver bug, high): `ConnectionCache::get_verdict` returns ENDED connections
        (connection_cache.rs:332, `find_exact` has no `has_ended()` check), and the ALE callouts
        take any hit as "connection already known" (ale_callouts.rs:191 / 315). So a new socket
        reusing the 5-tuple of a connection closed less than a minute ago is never pended: ALE
        applies the old connection's verdict, the agent is not told (no event, no pid of the new
        process), and the cache keeps the entry ended, so it is not active and is removed by the
        next CleanEndedConnections after its minute, after which the packet layer has the agent
        decide the still open flow again, but without the pid the ALE classify carried. Here the
        old verdict was a block and the agent would
        now allow it. Expected: a new, non-reauthorized ALE classify of an ended tuple is a new
        connection; it pends and the agent decides it. (Late packets at the packet layer should
        still see the ended verdict; see test_late_packets_after_close_keep_the_verdict.)"""
        flows = [
            ("outbound", Flow("udp", "10.0.0.5", 123, "192.0.2.123", 123)),
            ("outbound", Flow("udp", "fd00::5", 123, "2001:db8::123", 123)),
            ("outbound", Flow("tcp", "10.0.0.5", 50500, "93.184.215.14", 443)),
            ("inbound", Flow("udp", "10.0.0.5", 5060, "198.51.100.60", 5060)),
        ]
        for direction, flow in flows:
            policy, _seen = self.changing_mind()
            with self.subTest(direction=direction, flow=flow), attached(policy) as (sim, _agent):
                inbound = direction == "inbound"
                authorize(self, sim, flow, pid=5300, inbound=inbound, expect=Verdict.PERMANENT_BLOCK)
                sim.endpoint_close(flow, pid=5300)
                drain_events(sim)

                run = sim.ale_accept if inbound else sim.ale_connect
                outcome = run(flow, pid=5301, payload=first_payload(flow))
                self.assertTrue(outcome.absorb, f"the new socket must pend, got {outcome_name(outcome)}")
                event = wait_event(sim, lambda e: e.kind == "connection")
                self.assertIsNotNone(event, "the agent must be asked about the new connection")
                self.assertEqual(event.pid, 5301, "with the new process's pid")
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                self.assertEqual(sim.active_conn_count, 1, "the new connection is active")

    # ZF-04 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_reuse_after_release_is_decided_again(self):
        """ISSUE (driver bug, high; same root cause as test_reuse_after_close_is_decided_again):
        after the port is released and bound again by a new socket that talks to the same peer,
        the new connection silently inherits the released one's verdict. Expected: it pends and
        the agent decides."""
        policy, _seen = self.changing_mind()
        with attached(policy) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 27015, "198.51.100.27", 27015)
            authorize(self, sim, flow, pid=5400, expect=Verdict.PERMANENT_BLOCK)
            sim.resource_release("udp", flow.local_port)
            drain_events(sim)
            outcome = sim.ale_connect(flow, pid=5401, payload=b"hello again")
            self.assertTrue(outcome.absorb, f"the new socket must pend, got {outcome_name(outcome)}")
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)

    def test_reuse_after_clear_cache_is_decided_again(self):
        """After ClearCache (the agent reloaded its rules) the driver forgets every connection, so
        the same 5-tuple authorized again is a new connection: it pends, the agent is asked with
        the new pid and its new verdict applies. The cleared connection's later end signals are
        unknown and silent: the agent dropped it itself."""
        policy, seen = self.changing_mind()
        with attached(policy) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 5700, "198.51.100.1", 4000)
            authorize(self, sim, flow, pid=5500, expect=Verdict.PERMANENT_BLOCK)
            sim.send(CLEAR_CACHE)
            sim.endpoint_close(flow, pid=5500)
            self.assertEqual(ends(drain_events(sim)), [], "a cleared connection ends silently")
            authorize(self, sim, flow, pid=5501, expect=Verdict.PERMANENT_ACCEPT)
            self.assertEqual(seen, [5500, 5501], "the agent was asked about both sockets")
            self.assertEqual(sim.active_conn_count, 1)


# =============================================================================================
# Time: CleanEndedConnections and idle eviction (each scenario in its own process)
# =============================================================================================


class CleanEndedTests(unittest.TestCase):
    """CleanEndedConnections removes ended connections once their minute is over (silently: their
    end was reported when they ended) and evicts up to 100 per IP family of the ones idle past
    their protocol's window, UDP 5 min and TCP 2 h 4 min (reporting their end with the
    connection's own pid)."""

    def test_ended_connections_are_kept_for_one_minute(self):
        """A connection closed 30 s ago must still be in the cache (late packets get its verdict),
        one closed 61 s ago must be gone; neither removal reports anything (the close already
        did), and a live connection with traffic is untouched. TCP over IPv6 and UDP over IPv4."""
        state = run_isolated("""
            with attached() as (sim, agent):
                sim.advance_clock(5_000)  # keep end times off 0, which reads as "not ended"
                live = Flow("udp", "10.0.0.5", 40000, "93.184.215.14", 4000)
                gone = Flow("udp", "10.0.0.5", 40001, "93.184.215.14", 4000)
                gone6 = Flow("tcp", "fd00::5", 40002, "2606:4700::1111", 443)
                for f in (live, gone, gone6):
                    assert sim.ale_connect(f, pid=11, payload=b"x" if f.protocol == 17 else None).absorb
                    assert wait_verdict(sim, f) == Verdict.PERMANENT_ACCEPT
                sim.packet(gone, "outbound", b"data")
                drain_events(sim)
                sim.endpoint_close(gone, pid=11)
                sim.endpoint_close(gone6, pid=11)
                closed = end_rows(drain_events(sim))

                sim.advance_clock(30_000)
                sim.packet(live, "outbound", b"keepalive")
                at30 = clean(sim)
                present30 = [sim.verdict_for(f) is not None for f in (gone, gone6)]
                late30 = sim.packet(gone, "inbound", b"late").permit

                sim.advance_clock(31_000)
                sim.packet(live, "outbound", b"keepalive")
                at61 = clean(sim)
                present61 = [sim.verdict_for(f) is not None for f in (gone, gone6)]
                emit(closed=len(closed), at30=[e.kind for e in at30], present30=present30, late30=late30,
                     at61=[e.kind for e in at61], present61=present61,
                     live=int(sim.verdict_for(live) or 0), active=sim.active_conn_count)
        """)
        self.assertEqual(state["closed"], 2, "each close reports its end")
        self.assertEqual(state["at30"], [], "nothing is removed or reported within the minute")
        self.assertEqual(state["present30"], [True, True], "ended connections stay for late packets")
        self.assertTrue(state["late30"], "a late packet still gets the ended connection's verdict")
        self.assertEqual(state["at61"], [], "removing an ended connection reports nothing again")
        self.assertEqual(state["present61"], [False, False], "a minute after the end the entry is gone")
        self.assertEqual(state["live"], Verdict.PERMANENT_ACCEPT, "the live connection is untouched")
        self.assertEqual(state["active"], 1)

    def test_reuse_after_the_minute_is_decided_again(self):
        """Once CleanEndedConnections has removed the ended connection, the same 5-tuple is a new
        connection: it pends, the agent is asked with the new process's pid, and it is active.
        Outbound UDP over IPv4 and inbound TCP over IPv6."""
        state = run_isolated("""
            with attached() as (sim, agent):
                sim.advance_clock(5_000)
                out = Flow("udp", "10.0.0.5", 123, "192.0.2.123", 123)
                inc = Flow("tcp", "fd00::5", 8443, "2001:db8::9", 50000)
                assert sim.ale_connect(out, pid=21, payload=b"ntp").absorb
                assert sim.ale_accept(inc, pid=21).absorb
                for f in (out, inc):
                    assert wait_verdict(sim, f) == Verdict.PERMANENT_ACCEPT
                sim.endpoint_close(out, pid=21)
                sim.endpoint_close(inc, pid=21)
                drain_events(sim)
                sim.advance_clock(61_000)
                clean(sim)
                gone = [sim.verdict_for(f) is None for f in (out, inc)]
                again = [sim.ale_connect(out, pid=22, payload=b"ntp").absorb,
                         sim.ale_accept(inc, pid=22).absorb]
                verdicts = [int(wait_verdict(sim, f) or 0) for f in (out, inc)]
                asked = sorted([e.pid, e.direction] for e in drain_events(sim) if e.kind == "connection")
                emit(gone=gone, again=again, verdicts=verdicts, asked=asked, active=sim.active_conn_count)
        """)
        self.assertEqual(state["gone"], [True, True], "the ended entries were removed")
        self.assertEqual(state["again"], [True, True], "the same tuple pends again as a new connection")
        self.assertEqual(state["verdicts"], [Verdict.PERMANENT_ACCEPT] * 2)
        self.assertEqual(
            state["asked"], [[22, "inbound"], [22, "outbound"]], "the agent heard of the new pid"
        )
        self.assertEqual(state["active"], 2)

    def test_idle_udp_connection_is_evicted_once(self):
        """A UDP flow nobody used for over five minutes (UDP_STALE_MS, RFC 4787): WFP itself
        forgets a UDP flow after about 60 s idle and authorizes the next datagram again, so the
        driver may drop the entry. The eviction must report the end once, with the connection's own
        pid, direction and counters; a second clean must report nothing; and the next datagram's
        ALE authorization is a new connection the agent decides. IPv4 and IPv6."""
        state = run_isolated(f"""
            with attached() as (sim, agent):
                sim.advance_clock(5_000)
                flows = [Flow("udp", "10.0.0.5", 41000, "198.51.100.1", 4000),
                         Flow("udp", "fd00::5", 41001, "2001:db8::1", 4000)]
                for f in flows:
                    assert sim.ale_connect(f, pid=31, payload=b"x").absorb
                    assert wait_verdict(sim, f) == Verdict.PERMANENT_ACCEPT
                    sim.packet(f, "outbound", bytes(72))
                    sim.packet(f, "inbound", bytes(100))
                drain_events(sim)
                sim.advance_clock({UDP_STALE_MS + 5_000})
                first = end_rows(clean(sim))
                second = end_rows(clean(sim))
                gone = [sim.verdict_for(f) is None for f in flows]
                again = [sim.ale_connect(f, pid=32, payload=b"x").absorb for f in flows]
                asked = [e.pid for e in drain_events(sim) if e.kind == "connection"]
                emit(first=first, second=second, gone=gone, again=again, asked=asked)
        """)
        self.assertEqual(
            sorted(state["first"]),
            sorted([
                [UDP, "10.0.0.5", 41000, "198.51.100.1", 4000, 31, "outbound", 1, 100, 1, 128],
                [UDP, "fd00::5", 41001, "2001:db8::1", 4000, 31, "outbound", 1, 120, 1, 148],
            ]),
            "each evicted connection is reported once, with its own pid and counters",
        )
        self.assertEqual(state["second"], [], "an evicted connection is not reported again")
        self.assertEqual(state["gone"], [True, True])
        self.assertEqual(state["again"], [True, True], "the next datagram is a new connection")
        self.assertEqual(state["asked"], [32, 32])

    def test_eviction_is_bounded_per_call_and_reports_each_once(self):
        """Many idle connections at once (a scanner, a P2P client): one CleanEndedConnections
        evicts at most 100 per IP family (MAX_STALE_EVICTIONS), so one command never floods the
        event queue; the next calls take the rest. Every connection must be reported exactly
        once across the calls."""
        v4, v6 = (2000, 1000) if SOAK else (150, 120)
        state = run_isolated(f"""
            with attached() as (sim, agent):
                sim.advance_clock(5_000)
                flows = [Flow("udp", "10.0.0.5", 20000 + i, "198.51.100.1", 4000) for i in range({v4})]
                flows += [Flow("udp", "fd00::5", 30000 + i, "2001:db8::1", 4000) for i in range({v6})]
                for f in flows:
                    assert sim.ale_connect(f, pid=41, payload=b"x").absorb
                for f in flows:
                    assert wait_verdict(sim, f) == Verdict.PERMANENT_ACCEPT
                drain_events(sim)
                sim.advance_clock({UDP_STALE_MS + 5_000})
                calls = []
                for _ in range({(v4 + 99) // 100 + 1}):
                    rows = end_rows(clean(sim))
                    v6_rows = [r for r in rows if ":" in r[1]]
                    calls.append([len(rows) - len(v6_rows), len(v6_rows), [r[2] for r in rows]])
                emit(calls=calls, active=sim.active_conn_count)
        """)
        per_call = [(c[0], c[1]) for c in state["calls"]]
        reported = [port for c in state["calls"] for port in c[2]]
        expect_v4 = [min(100, max(v4 - 100 * i, 0)) for i in range(len(per_call))]
        expect_v6 = [min(100, max(v6 - 100 * i, 0)) for i in range(len(per_call))]
        self.assertEqual(
            per_call, list(zip(expect_v4, expect_v6)), "at most 100 evictions per family and call"
        )
        self.assertEqual(len(reported), v4 + v6, "every idle connection is reported")
        self.assertEqual(len(set(reported)), v4 + v6, "and none twice")
        self.assertEqual(state["active"], 0)

    # ZF-07 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_ended_idle_connection_is_not_reported_again(self):
        """ISSUE (driver bug, medium): a UDP socket that has been quiet for longer than its stale
        window (5 min) is closed (endpoint closure: `connection_end` #1). The next
        CleanEndedConnections, within the minute the ended entry is kept, finds it idle past the
        window and evicts it as stale, sending `connection_end` #2 (`ports_clean_ended`,
        connection_cache.rs: the stale check does not skip ended connections, and the close does
        not refresh the access time). The agent sees the connection end twice. The per-protocol
        windows did not fix this, only moved it: the connection now has to be idle past its own
        protocol's window before the close, instead of two minutes. Expected: an ended connection
        is only removed, never reported again. IPv4 and IPv6."""
        state = run_isolated(f"""
            with attached() as (sim, agent):
                sim.advance_clock(5_000)
                flows = [Flow("udp", "10.0.0.5", 42000, "198.51.100.1", 4000),
                         Flow("udp", "fd00::5", 42001, "2001:db8::1", 4000)]
                for f in flows:
                    assert sim.ale_connect(f, pid=51, payload=b"x").absorb
                    assert wait_verdict(sim, f) == Verdict.PERMANENT_ACCEPT
                    sim.packet(f, "outbound", bytes(10))
                drain_events(sim)
                sim.advance_clock({UDP_STALE_MS + 5_000})
                for f in flows:
                    sim.endpoint_close(f, pid=51)
                closed = end_rows(drain_events(sim))
                after = end_rows(clean(sim))
                emit(closed=len(closed), after=after)
        """)
        self.assertEqual(state["closed"], 2, "the close reports each end")
        self.assertEqual(state["after"], [], "an ended connection must not be reported a second time")

    # ZF-05 (docs/sim-findings.md), fixed: TCP has its own stale window.
    def test_idle_tcp_connection_is_not_evicted(self):
        """An open TCP connection idle for a long time (an SSH session, a database pool
        connection, a websocket with a 5-minute ping) stays cached until its own stale window,
        2 h 4 min (RFC 5382: Windows' default 2 h keepalive time plus 4 min), is over. WFP never
        authorizes an established TCP flow again by time, so evicting it early would report a
        live connection ended and cost its next segment a new decision by the agent (see
        test_stale.py for what happens past the window). Here it has been idle for just under
        its window, far past the old single two-minute window and past UDP's 5 min: it must not
        be reported ended, must stay in the cache and its next segment must go out on its
        verdict. A UDP flow idle as long is evicted by the same clean, which shows the clean ran
        and the windows are per protocol. IPv4 and IPv6."""
        state = run_isolated(f"""
            with attached() as (sim, agent):
                sim.advance_clock(5_000)
                flows = [Flow("tcp", "10.0.0.5", 43000, "198.51.100.22", 22),
                         Flow("tcp", "fd00::5", 43001, "2001:db8::22", 22)]
                for f in flows:
                    assert sim.ale_connect(f, pid=61).absorb
                    assert wait_verdict(sim, f) == Verdict.PERMANENT_ACCEPT
                    sim.packet(f, "outbound", b"ls")
                udp = Flow("udp", "10.0.0.5", 43002, "198.51.100.22", 4000)
                assert sim.ale_connect(udp, pid=62, payload=b"x").absorb
                assert wait_verdict(sim, udp) == Verdict.PERMANENT_ACCEPT
                drain_events(sim)
                sim.advance_clock({TCP_STALE_MS - 60_000})
                evicted = [row[2] for row in end_rows(clean(sim))]
                still = [sim.verdict_for(f) is not None for f in flows]
                next_packet = [sim.packet(f, "outbound", b"ls").permit for f in flows]
                emit(evicted=evicted, still=still, next_packet=next_packet)
        """)
        self.assertEqual(
            state["evicted"], [43002], "only the UDP flow is evicted; an open TCP connection must "
            "not be reported ended for being idle within its window"
        )
        self.assertEqual(state["still"], [True, True], "it must stay in the cache")
        self.assertEqual(state["next_packet"], [True, True], "its next segment must go out")


# =============================================================================================
# GetConnectionsUpdate
# =============================================================================================


class ConnectionsUpdateTests(unittest.TestCase):
    """GetConnectionsUpdate(since): one `connection_update` per active connection accessed at or
    after `since` (inclusive), with its cumulative counters, then `update_end` carrying the cursor
    for the next request (device.rs, CommandType::GetConnectionsUpdate)."""

    def test_first_update_reports_every_active_connection(self):
        """The agent's first request (cursor 0) after it attached: every active connection, TCP and
        UDP, IPv4 and IPv6, outbound and inbound, exactly once with the counters of the traffic it
        carried. A closed connection is left out: its end event already carried the final
        counters."""
        with attached() as (sim, _agent):
            traffic = {}
            for i, flow in enumerate(OUTBOUND_FLOWS):
                authorize(self, sim, flow, pid=6000)
                traffic[flow] = (i + 1, 10 * (i + 1), i, 7 * i)
            for i, flow in enumerate(INBOUND_FLOWS):
                authorize(self, sim, flow, pid=6001, inbound=True)
                traffic[flow] = (i, 5 * i, i + 1, 11 * (i + 1))
            for flow, (tx, tx_size, rx, rx_size) in traffic.items():
                for _ in range(tx):
                    sim.packet(flow, "outbound", bytes(tx_size))
                for _ in range(rx):
                    sim.packet(flow, "inbound", bytes(rx_size))
            closed = Flow("tcp", "10.0.0.5", 50199, "93.184.215.14", 443)
            authorize(self, sim, closed, pid=6002)
            sim.packet(closed, "outbound", b"bye")
            sim.endpoint_close(closed, pid=6002)
            drain_events(sim)

            batch = request_update(sim, 0)
            by_flow = batch.by_flow()
            self.assertNotIn(closed, by_flow, "an ended connection is not in the update")
            self.assertEqual(set(by_flow), set(traffic), "every active connection is reported")
            for flow, (tx, tx_size, rx, rx_size) in traffic.items():
                self.assertEqual(len(by_flow[flow]), 1, f"{flow} reported more than once")
                self.assertEqual(
                    counters(by_flow[flow][0]),
                    (tx, tx * wire_size(flow, tx_size), rx, rx * wire_size(flow, rx_size)),
                    f"counters of {flow}",
                )
            self.assertGreater(batch.timestamp, 0, "update_end carries the driver's clock as the next cursor")

    def test_cursor_reports_only_connections_used_since(self):
        """The agent polls with the cursor of the previous batch: only the connections that saw
        traffic since are reported, an idle one is not, and a cursor past the clock reports
        nothing. Cursors never go backwards. (The window is inclusive and the cursor is taken
        before the walk, so a connection touched in the cursor's own millisecond is reported in
        both batches rather than missed; that boundary cannot be hit deterministically with the
        sim's running clock, so this checks that nothing used after a cursor is ever missed.)"""
        with attached() as (sim, _agent):
            busy, idle = OUTBOUND_FLOWS[2], OUTBOUND_FLOWS[1]  # TCP v6, UDP v4
            for flow in (busy, idle):
                authorize(self, sim, flow, pid=6100)
            time.sleep(0.02)  # wait_verdict touched both; move past that millisecond
            drain_events(sim)
            first = request_update(sim, 0)
            self.assertEqual(set(first.by_flow()), {busy, idle})

            time.sleep(0.02)
            quiet = request_update(sim, first.timestamp)
            self.assertEqual(quiet.updates, [], "no traffic since the cursor: nothing to report")
            self.assertGreaterEqual(quiet.timestamp, first.timestamp, "cursors never go backwards")

            cursor = quiet.timestamp
            for round_ in range(5):
                sim.packet(busy, "outbound", bytes(10 + round_))
                batch = request_update(sim, cursor)
                self.assertEqual(
                    [e.flow for e in batch.updates], [busy], f"round {round_}: the used connection, only it"
                )
                self.assertEqual(batch.updates[0].tx_packets, round_ + 1, "counters are cumulative")
                self.assertGreaterEqual(batch.timestamp, cursor)
                cursor = batch.timestamp
                time.sleep(0.005)

            self.assertEqual(
                request_update(sim, 2**64 - 1).updates, [], "a cursor past the clock reports nothing"
            )

    def test_update_excludes_ended_connections_even_with_late_traffic(self):
        """A closed connection may still see late packets (FIN/ACK), which touch its access time.
        It must still be left out of the updates: the agent dropped it on its end event and would
        otherwise resurrect it."""
        with attached() as (sim, _agent):
            flow = OUTBOUND_FLOWS[0]
            authorize(self, sim, flow, pid=6200)
            sim.endpoint_close(flow, pid=6200)
            sim.packet(flow, "inbound", b"FIN")
            sim.packet(flow, "outbound", b"ACK")
            drain_events(sim)
            self.assertEqual(request_update(sim, 0).updates, [])

    def test_update_after_clear_cache(self):
        """ClearCache forgets every connection: the next update reports none of them, an old
        cursor still works, and connections authorized after the clear are reported normally."""
        with attached() as (sim, _agent):
            for flow in OUTBOUND_FLOWS:
                authorize(self, sim, flow, pid=6300)
                sim.packet(flow, "outbound", b"x")
            drain_events(sim)
            before = request_update(sim, 0)
            self.assertEqual(len(before.updates), len(OUTBOUND_FLOWS))

            sim.send(CLEAR_CACHE)
            drain_events(sim)
            self.assertEqual(request_update(sim, 0).updates, [], "nothing is left after the clear")

            fresh = INBOUND_FLOWS[3]
            authorize(self, sim, fresh, pid=6301, inbound=True)
            sim.packet(fresh, "inbound", bytes(20))
            drain_events(sim)
            after = request_update(sim, before.timestamp)
            self.assertEqual([e.flow for e in after.updates], [fresh])
            self.assertEqual(counters(after.updates[0]), (0, 0, 1, wire_size(fresh, 20)))

    def test_update_of_many_connections(self):
        """A busy machine: many connections across TCP/UDP and IPv4/IPv6. One request reports each
        exactly once with its own counters (the walk visits every port of all four arrays)."""
        count = 20000 if SOAK else 1000
        with attached() as (sim, _agent):
            flows = []
            for i in range(count):
                protocol = "tcp" if i % 2 else "udp"
                if i % 4 < 2:
                    flow = Flow(protocol, "10.0.0.5", 10000 + i, f"198.51.{i // 250}.{i % 250 + 1}", 443)
                else:
                    flow = Flow(protocol, "fd00::5", 10000 + i, f"2001:db8::{i:x}", 443)
                flows.append(flow)
                self.assertTrue(sim.ale_connect(flow, pid=6400, payload=first_payload(flow)).absorb)
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=60), "the agent answered all")
            for i, flow in enumerate(flows):
                sim.packet(flow, "outbound", bytes(i % 50))
            drain_events(sim)

            by_flow = request_update(sim, 0, timeout=60).by_flow()
            self.assertEqual(set(by_flow), set(flows))
            for i, flow in enumerate(flows):
                self.assertEqual(len(by_flow[flow]), 1, f"{flow} reported more than once")
                self.assertEqual(
                    counters(by_flow[flow][0]), (1, wire_size(flow, i % 50), 0, 0), f"counters of {flow}"
                )


# =============================================================================================
# Many connections on one local port, many local ports
# =============================================================================================


class SharedPortTests(unittest.TestCase):
    def test_server_with_many_clients_on_one_port(self):
        """A web server on TCP 443 (and a v6 one) accepts many clients; every accepted connection
        shares local port 443 and differs only in the remote side. Each must be its own
        connection: asked about once with the server's pid, counted separately, and ended alone
        when its client hangs up while the others keep working."""
        clients = 3000 if SOAK else 100
        for v6 in (False, True):
            with self.subTest(v6=v6), attached() as (sim, _agent):
                if v6:
                    local = "fd00::5"
                    remotes = [f"2001:db8:{i // 256:x}::{i % 256 + 1:x}" for i in range(clients)]
                else:
                    local, remotes = "10.0.0.5", [f"198.51.{i // 250}.{i % 250 + 1}" for i in range(clients)]
                flows = [Flow("tcp", local, 443, remote, 40000 + i) for i, remote in enumerate(remotes)]
                for flow in flows:
                    self.assertTrue(sim.ale_accept(flow, pid=443, payload=b"SYN").absorb)
                self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=30))
                events = drain_events(sim)
                self.assertEqual(
                    sorted((e.flow.remote, e.flow.remote_port) for e in asked(events)),
                    sorted((f.remote, f.remote_port) for f in flows),
                    "each client asked about once",
                )
                self.assertTrue(all((e.pid, e.direction) == (443, "inbound") for e in asked(events)))
                self.assertEqual(sim.active_conn_count, clients)

                for i, flow in enumerate(flows):
                    for _ in range(i % 3 + 1):
                        self.assertEqual(outcome_name(sim.packet(flow, "inbound", bytes(i))), "permit")
                    self.assertEqual(outcome_name(sim.packet(flow, "outbound", bytes(2 * i))), "permit")
                drain_events(sim)

                for flow in flows[::2]:
                    sim.endpoint_close(flow, pid=443)
                got = {e.flow: e for e in ends(drain_events(sim))}
                self.assertEqual(set(got), set(flows[::2]), "only the clients that hung up ended")
                for i, flow in enumerate(flows):
                    if i % 2 == 0:
                        self.assertEqual(
                            counters(got[flow]),
                            (1, wire_size(flow, 2 * i), i % 3 + 1, (i % 3 + 1) * wire_size(flow, i)),
                            f"client {i}'s counters were mixed up with another client's",
                        )
                self.assertEqual(sim.active_conn_count, clients - len(got))
                for flow in flows[1::2]:
                    self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"more")), "permit")

    def test_tcp_and_udp_on_the_same_port_are_separate(self):
        """A DNS server answers on UDP 53 and TCP 53; a client uses the same source port number for
        both. They are different connections: the agent blocks TCP and allows UDP, each verdict
        is enforced on its own, an update of one leaves the other alone, and releasing UDP 53
        ends only the UDP one."""
        tcp = Flow("tcp", "10.0.0.5", 53, "198.51.100.53", 40053)
        udp = Flow("udp", "10.0.0.5", 53, "198.51.100.53", 40053)
        def decide(event):
            return Verdict.PERMANENT_BLOCK if event.flow.protocol == TCP else Verdict.PERMANENT_ACCEPT

        with attached(answer_by(decide)) as (sim, _agent):
            authorize(self, sim, tcp, pid=53, inbound=True, expect=Verdict.PERMANENT_BLOCK)
            authorize(self, sim, udp, pid=53, inbound=True, expect=Verdict.PERMANENT_ACCEPT)
            self.assertEqual(outcome_name(sim.packet(tcp, "inbound", b"q")), "block")
            self.assertEqual(outcome_name(sim.packet(udp, "inbound", b"q")), "permit")

            sim.send(update_command(udp, Verdict.PERMANENT_DROP))
            self.assertEqual(
                sim.verdict_for(tcp), Verdict.PERMANENT_BLOCK, "the TCP connection is not updated"
            )
            sim.send(update_command(udp, Verdict.PERMANENT_ACCEPT))
            drain_events(sim)

            sim.resource_release("udp", 53)
            self.assertEqual([e.flow for e in ends(drain_events(sim))], [udp])
            self.assertEqual(sim.active_conn_count, 1, "the TCP connection is still active")

    def test_same_ports_on_different_local_addresses_are_separate(self):
        """A multi-homed host (Wi-Fi and VPN) reaches the same server from the same source port on
        two local addresses. Two connections: closing one leaves the other active and permitted."""
        with attached() as (sim, _agent):
            wifi = Flow("udp", "192.168.1.5", 51820, "198.51.100.8", 51820)
            vpn = Flow("udp", "10.8.0.2", 51820, "198.51.100.8", 51820)
            for flow in (wifi, vpn):
                authorize(self, sim, flow, pid=7000)
            drain_events(sim)
            sim.endpoint_close(wifi, pid=7000)
            self.assertEqual([e.flow for e in ends(drain_events(sim))], [wifi])
            self.assertEqual(sim.active_conn_count, 1)
            self.assertEqual(outcome_name(sim.packet(vpn, "outbound", b"x")), "permit")

    def test_many_local_ports(self):
        """A crawler opens many short connections, each on its own ephemeral port, and each port is
        released when its socket closes. Every connection must end exactly once and the cache
        must be left with nothing active."""
        count = 30000 if SOAK else 1000
        with attached() as (sim, _agent):
            flows = []
            for i in range(count):
                if i % 3 == 0:
                    local, remote = "fd00::5", f"2001:db8::{i % 500 + 1:x}"
                else:
                    local, remote = "10.0.0.5", f"198.51.100.{i % 250 + 1}"
                flows.append(Flow("udp" if i % 2 else "tcp", local, 1024 + i, remote, 443))
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=7100, payload=first_payload(flow)).absorb)
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=60))
            self.assertEqual(sim.active_conn_count, count)
            drain_events(sim)

            for flow in flows:
                sim.resource_release(flow.protocol, flow.local_port, v6=flow.is_v6)
            got = [e.flow for e in ends(drain_events(sim, quiet=0.5))]
            self.assertEqual(len(got), count, "one end event per connection")
            self.assertEqual(set(got), set(flows), "each connection ended exactly once")
            self.assertEqual(sim.active_conn_count, 0)


# =============================================================================================
# Redirects
# =============================================================================================


class RedirectTests(unittest.TestCase):
    """REDIRECT_NAME_SERVER sends a connection's packets to the local resolver (127.0.0.1:53 or
    [::1]:53); REDIRECT_TUNNEL sends them to port 717 on the machine's own address ("unify":
    destination = source). Replies come back from the redirect target and must be rewritten to
    look like they came from the original server (packet_util.rs `redirect_outbound_packet` /
    `redirect_inbound_packet`; the reply is matched to its connection by
    `Connection::redirect_equals`). The tests parse the injected bytes and check addresses, ports
    and every checksum independently of the driver."""

    NAME_SERVER, TUNNEL = Verdict.REDIRECT_NAME_SERVER, Verdict.REDIRECT_TUNNEL
    # (verdict, flow, the redirected packet's (src, dst, dport)); the reply comes back from dst:dport
    # to src:<the flow's local port>.
    CASES = [
        (NAME_SERVER, Flow("udp", "10.0.0.5", 51000, "8.8.8.8", 53), ("127.0.0.1", "127.0.0.1", DNS_PORT)),
        (NAME_SERVER, Flow("tcp", "10.0.0.5", 51001, "8.8.8.8", 53), ("127.0.0.1", "127.0.0.1", DNS_PORT)),
        (NAME_SERVER, Flow("udp", "fd00::5", 51002, "2001:4860:4860::8888", 53), ("::1", "::1", DNS_PORT)),
        (NAME_SERVER, Flow("tcp", "fd00::5", 51003, "2001:4860:4860::8888", 53), ("::1", "::1", DNS_PORT)),
        (TUNNEL, Flow("tcp", "10.0.0.5", 51004, "93.184.215.14", 443), ("10.0.0.5", "10.0.0.5", TUNNEL_PORT)),
        (TUNNEL, Flow("udp", "10.0.0.5", 51005, "93.184.215.14", 443), ("10.0.0.5", "10.0.0.5", TUNNEL_PORT)),
        (TUNNEL, Flow("tcp", "fd00::5", 51006, "2606:4700::1111", 443), ("fd00::5", "fd00::5", TUNNEL_PORT)),
        (TUNNEL, Flow("udp", "fd00::5", 51007, "2606:4700::1111", 443), ("fd00::5", "fd00::5", TUNNEL_PORT)),
    ]

    def assert_packet(self, injected, *, src, dst, sport, dport, payload, protocol, what):
        parsed = parse_packet(injected.data)
        self.assertEqual(
            (parsed.protocol, parsed.src, parsed.sport, parsed.dst, parsed.dport),
            (protocol, src, sport, dst, dport),
            f"{what}: wrong addresses or ports",
        )
        self.assertEqual(parsed.payload, payload, f"{what}: the payload changed")
        self.assertTrue(parsed.ip_checksum_ok, f"{what}: bad IPv4 header checksum")
        self.assertTrue(parsed.transport_checksum_ok, f"{what}: bad TCP/UDP checksum")
        self.assertTrue(parsed.lengths_ok, f"{what}: length fields do not match the packet")
        return parsed

    def test_redirect_round_trip(self):
        """A DNS lookup the agent sends to its own resolver, and a connection it sends into its
        tunnel: the outbound packet is absorbed and a rewritten copy injected towards the target;
        the target's reply is matched back to the connection, absorbed, and injected rewritten
        so that it comes from the original server to the original local address and port. Both
        directions are counted on the connection, and its end event reports them. TCP and UDP,
        IPv4 and IPv6, both redirects."""
        for verdict, flow, (r_src, r_dst, r_port) in self.CASES:
            with self.subTest(verdict=verdict.name, flow=flow), attached(answer(verdict)) as (sim, _agent):
                authorize(self, sim, flow, pid=8000, expect=verdict)
                sim.drain_injected()  # the released ALE connect

                query = b"\x12\x34query" + bytes(20)
                outcome = sim.packet(flow, "outbound", query)
                self.assertEqual(outcome_name(outcome), "absorb", "the original is held")
                [out] = wait_injected(sim)
                self.assertFalse(out.inbound, "the redirected copy goes out")
                self.assert_packet(
                    out, src=r_src, dst=r_dst, sport=flow.local_port, dport=r_port, payload=query,
                    protocol=flow.protocol, what="outbound redirect",
                )

                # The redirect target answers to the address and port the copy came from.
                reply_flow = Flow(flow.protocol, r_src, flow.local_port, r_dst, r_port)
                answer_bytes = b"\x12\x34answer" + bytes(40)
                self.assertEqual(outcome_name(sim.packet(reply_flow, "inbound", answer_bytes)), "absorb")
                [back] = wait_injected(sim)
                self.assertTrue(back.inbound, "the rewritten reply goes up the stack")
                self.assert_packet(
                    back, src=flow.remote, dst=flow.local, sport=flow.remote_port, dport=flow.local_port,
                    payload=answer_bytes, protocol=flow.protocol, what="rewritten reply",
                )
                self.assertEqual(sim.packet_cache_len, 0, "nothing is left pended")

                drain_events(sim)
                sim.endpoint_close(flow, pid=8000)
                [end] = ends(drain_events(sim))
                self.assertEqual(
                    counters(end),
                    (1, wire_size(flow, len(query)), 1, wire_size(flow, len(answer_bytes))),
                    "the redirected query and its reply are counted on the connection",
                )

    def test_dns_redirect_from_the_pended_first_datagram(self):
        """The usual DNS case: the query is the datagram pended at ALE. The verdict releases it
        unchanged (a transport-layer inject can carry no rewrite); the OS then passes it down
        through the IP packet layer, where the redirect applies. Checks the released datagram
        and that its trip through the packet layer comes out redirected, IPv4 and IPv6."""
        for flow, target in (
            (Flow("udp", "10.0.0.5", 51100, "1.0.0.1", 53), "127.0.0.1"),
            (Flow("udp", "fd00::5", 51101, "2606:4700:4700::1001", 53), "::1"),
        ):
            with self.subTest(flow=flow), attached(answer(Verdict.REDIRECT_NAME_SERVER)) as (sim, _agent):
                query = b"\xab\xcd\x01\x00\x00\x01" + bytes(20)
                self.assertTrue(sim.ale_connect(flow, pid=8100, payload=query).absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.REDIRECT_NAME_SERVER)
                [released] = wait_injected(sim)
                self.assertTrue(released.transport, "the pended connect is released at the transport layer")
                self.assertTrue(released.data.endswith(query), "with the datagram unchanged")

                # The IP packet layer then sees that datagram.
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", query)), "absorb")
                [out] = wait_injected(sim)
                self.assert_packet(
                    out, src=target, dst=target, sport=flow.local_port, dport=53, payload=query,
                    protocol=UDP, what="redirected first datagram",
                )

    def test_late_reply_after_close_is_still_rewritten(self):
        """The application closed its DNS socket right after the first answer, and a second
        (duplicate or slower) answer arrives from the resolver within the minute. It belongs to
        the ended connection and must still be rewritten (dropping it would also be safe, but
        passing it on with the resolver's address would leak the redirect), and must not create a
        connection or another end event."""
        with attached(answer(Verdict.REDIRECT_NAME_SERVER)) as (sim, _agent):
            flow = Flow("udp", "10.0.0.5", 51200, "9.9.9.9", 53)
            authorize(self, sim, flow, pid=8200, expect=Verdict.REDIRECT_NAME_SERVER)
            sim.drain_injected()
            sim.endpoint_close(flow, pid=8200)
            drain_events(sim)

            reply_flow = Flow("udp", "127.0.0.1", 51200, "127.0.0.1", 53)
            self.assertEqual(outcome_name(sim.packet(reply_flow, "inbound", b"late answer")), "absorb")
            [back] = wait_injected(sim)
            self.assert_packet(
                back, src="9.9.9.9", dst="10.0.0.5", sport=53, dport=51200, payload=b"late answer",
                protocol=UDP, what="late rewritten reply",
            )
            events = drain_events(sim)
            self.assertEqual((ends(events), asked(events)), ([], []))
            self.assertEqual(sim.active_conn_count, 0)

    def test_reply_without_a_redirected_connection_is_left_alone(self):
        """Traffic that merely looks like a redirect reply: the local resolver answering a program
        that really queried 127.0.0.1:53, or something on port 717 the driver did not redirect.
        With no redirected connection on that local port it must pass on unchanged (inbound, to
        ALE), and nothing is injected. A connection on the same port that is NOT redirected does
        not match either (`redirect_equals` requires a redirect verdict)."""
        with attached() as (sim, _agent):
            plain = Flow("udp", "10.0.0.5", 51300, "8.8.8.8", 53)
            authorize(self, sim, plain, pid=8300)
            sim.drain_injected()
            for reply in (
                Flow("udp", "127.0.0.1", 51300, "127.0.0.1", 53),  # same port, connection not redirected
                Flow("udp", "127.0.0.1", 51301, "127.0.0.1", 53),  # no connection at all
                Flow("tcp", "10.0.0.5", 51302, "10.0.0.5", 717),
            ):
                self.assertEqual(outcome_name(sim.packet(reply, "inbound", b"answer")), "permit", reply)
            self.assertEqual(wait_injected(sim, 0, settle=0.2), [])
            self.assertEqual(sim.packet_cache_len, 0)

    def test_updating_a_redirect_to_accept_stops_rewriting(self):
        """The agent's resolver goes away and it switches the connection to PERMANENT_ACCEPT
        (UpdateV4/V6). From then on packets go out unchanged (permitted in place), and a reply
        from the redirect target no longer matches the connection. Then back to a redirect: the
        rewriting resumes."""
        for flow, target in (
            (Flow("udp", "10.0.0.5", 51400, "8.8.4.4", 53), "127.0.0.1"),
            (Flow("udp", "fd00::5", 51401, "2001:4860:4860::8844", 53), "::1"),
        ):
            with self.subTest(flow=flow), attached(answer(Verdict.REDIRECT_NAME_SERVER)) as (sim, _agent):
                authorize(self, sim, flow, pid=8400, expect=Verdict.REDIRECT_NAME_SERVER)
                sim.drain_injected()
                sim.send(update_command(flow, Verdict.PERMANENT_ACCEPT))
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"q")), "permit")
                reply_flow = Flow("udp", target, flow.local_port, target, 53)
                self.assertEqual(outcome_name(sim.packet(reply_flow, "inbound", b"a")), "permit")
                self.assertEqual(wait_injected(sim, 0, settle=0.2), [], "nothing is rewritten any more")

                sim.send(update_command(flow, Verdict.REDIRECT_NAME_SERVER))
                self.assertEqual(outcome_name(sim.packet(flow, "outbound", b"q")), "absorb")
                [out] = wait_injected(sim)
                self.assertEqual(parse_packet(out.data).dst, target)


# =============================================================================================
# Loopback
# =============================================================================================


class LoopbackTests(unittest.TestCase):
    def test_loopback_connection_life(self):
        """A local client connects to a local server (a dev web server, a database on 127.0.0.1).
        The client side is an ordinary outbound connection: it pends and the agent decides. The
        server side cannot be pended (ale_callouts.rs, loopback inbound): it is accepted at once
        with an info-only event carrying the server's pid and a temporary ACCEPT, so its first
        packet at the packet layer goes to the agent, whose answer becomes the connection's
        verdict. After that both sides flow freely, are counted separately, and each end is
        reported once with its own direction and pid. IPv4 and IPv6."""
        for host in ("127.0.0.1", "::1"):
            with self.subTest(host=host), attached(answer(Verdict.PERMANENT_ACCEPT)) as (sim, _agent):
                client = Flow("tcp", host, 50900, host, 8080)
                server = Flow("tcp", host, 8080, host, 50900)
                authorize(self, sim, client, pid=9001)

                accept = sim.ale_accept(server, pid=9002)
                self.assertEqual(outcome_name(accept), "permit", "loopback accept is not pended")
                self.assertEqual(sim.verdict_for(server), Verdict.ACCEPT)
                info = wait_event(sim, lambda e: e.kind == "connection" and e.flow == server)
                self.assertIsNotNone(info, "the agent hears of the server side")
                self.assertEqual((info.id, info.pid, info.direction), (PACKET_MISSING_ID, 9002, "inbound"))

                # The request leaves the client and arrives at the server.
                self.assertEqual(outcome_name(sim.packet(client, "outbound", b"GET /")), "permit")
                first = sim.packet(server, "inbound", b"GET /")
                self.assertEqual(outcome_name(first), "absorb", "the server's first packet goes to the agent")
                [released] = wait_injected(sim)
                self.assertEqual((released.inbound, released.loopback), (True, True))
                self.assertEqual(wait_verdict(sim, server), Verdict.PERMANENT_ACCEPT)
                # The response.
                self.assertEqual(outcome_name(sim.packet(server, "outbound", b"200 OK")), "permit")
                self.assertEqual(outcome_name(sim.packet(client, "inbound", b"200 OK")), "permit")
                self.assertEqual(outcome_name(sim.packet(server, "inbound", b"more")), "permit")
                self.assertEqual(sim.active_conn_count, 2)
                drain_events(sim)

                sim.endpoint_close(client, pid=9001)
                sim.endpoint_close(server, pid=9002)
                got = {e.flow: e for e in ends(drain_events(sim))}
                self.assertEqual(set(got), {client, server})
                self.assertEqual((got[client].direction, got[client].pid), ("outbound", 9001))
                self.assertEqual((got[server].direction, got[server].pid), ("inbound", 9002))
                self.assertEqual(counters(got[client]), (1, wire_size(client, 5), 1, wire_size(client, 6)))
                self.assertEqual(
                    counters(got[server]),
                    (1, wire_size(server, 6), 2, wire_size(server, 5) + wire_size(server, 4)),
                    "the server counts what it received (including the packet sent to the agent)",
                )
                self.assertEqual(sim.active_conn_count, 0)


# =============================================================================================
# Bandwidth counters across the whole life
# =============================================================================================


class CounterLifeTests(unittest.TestCase):
    def test_counters_survive_verdict_changes(self):
        """The agent allows a connection, then blocks it (a rule changed), then allows it again.
        Every packet the packet layer saw is counted, blocked ones too, and the counters keep
        growing through the changes: the update in between and the end event agree with the
        traffic."""
        for flow in OUTBOUND_FLOWS:
            with self.subTest(flow=flow), attached() as (sim, _agent):
                authorize(self, sim, flow, pid=9100)
                tx = self.send(sim, flow, "outbound", 100, "permit")
                rx = self.send(sim, flow, "inbound", 200, "permit")
                sim.send(update_command(flow, Verdict.PERMANENT_BLOCK))
                tx += self.send(sim, flow, "outbound", 30, "block")
                rx += self.send(sim, flow, "inbound", 40, "block")
                drain_events(sim)
                [mid] = request_update(sim, 0).updates
                self.assertEqual(counters(mid), (2, tx, 2, rx), "blocked packets are counted too")

                sim.send(update_command(flow, Verdict.PERMANENT_ACCEPT))
                tx += self.send(sim, flow, "outbound", 5, "permit")
                sim.endpoint_close(flow, pid=9100)
                [end] = ends(drain_events(sim))
                self.assertEqual(counters(end), (3, tx, 2, rx), "the end event carries the whole life")

    def send(self, sim, flow, direction, size, expected) -> int:
        """Sends one packet of `size` payload bytes, checks the outcome, returns its wire size."""
        self.assertEqual(outcome_name(sim.packet(flow, direction, bytes(size))), expected, direction)
        return wire_size(flow, size)

    def test_packets_decided_one_by_one_are_counted_once(self):
        """Under a temporary verdict (ACCEPT) every packet is sent to the agent and, once allowed,
        injected; the OS then presents the injected copy to the packet layer again, marked as the
        driver's own. That copy must be permitted without being counted a second time."""
        for flow in (OUTBOUND_FLOWS[0], OUTBOUND_FLOWS[3]):
            with self.subTest(flow=flow), attached(answer(Verdict.ACCEPT)) as (sim, _agent):
                authorize(self, sim, flow, pid=9200, expect=Verdict.ACCEPT)
                sim.drain_injected()
                for direction, size in (("outbound", 10), ("inbound", 20), ("outbound", 30)):
                    self.assertEqual(outcome_name(sim.packet(flow, direction, bytes(size))), "absorb")
                    [copy] = wait_injected(sim, settle=0.05)
                    direction = "inbound" if copy.inbound else "outbound"
                    again = sim.packet_bytes(copy.data, direction, injected_by_self=True)
                    self.assertEqual(outcome_name(again), "permit", "the driver's own copy passes")
                drain_events(sim)
                sim.endpoint_close(flow, pid=9200)
                [end] = ends(drain_events(sim))
                self.assertEqual(
                    counters(end),
                    (2, wire_size(flow, 10) + wire_size(flow, 30), 1, wire_size(flow, 20)),
                    "each packet counted once",
                )

    # ZF-21 (docs/sim-findings.md)
    @unittest.expectedFailure
    def test_first_inbound_packet_is_counted(self):
        """ISSUE (questionable, low): inbound, the IP packet layer runs before ALE recv-accept. The
        first packet of a new inbound connection (TCP SYN, or the first UDP datagram, which for
        QUIC is 1200+ bytes) reaches the packet layer while there is no entry yet, so it is passed
        on uncounted (packet_callouts.rs:268); ALE then pends it and the verdict reinjects it at
        the transport layer, which the packet layer never sees. The connection's rx counters miss
        one packet, while outbound the released first datagram does cross the packet layer and is
        counted. Expected: rx counts every packet the connection received."""
        flow = Flow("udp", "10.0.0.5", 4433, "198.51.100.44", 50443)
        with attached() as (sim, _agent):
            initial = bytes(1200)
            # OS order: the packet layer sees it first, with no connection yet, and passes it on.
            self.assertEqual(outcome_name(sim.packet(flow, "inbound", initial)), "permit")
            self.assertTrue(sim.ale_accept(flow, pid=9300, payload=initial).absorb)
            self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            sim.packet(flow, "inbound", bytes(100))
            drain_events(sim)
            sim.endpoint_close(flow, pid=9300)
            [end] = ends(drain_events(sim))
            self.assertEqual(
                (end.rx_packets, end.rx_bytes),
                (2, wire_size(flow, 1200) + wire_size(flow, 100)),
                "rx must include the connection's first packet",
            )


if __name__ == "__main__":
    unittest.main()
