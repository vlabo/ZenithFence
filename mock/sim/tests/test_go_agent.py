"""The Go agent side, cross-checked against the real driver: kext_interface's event parsing and
command encoding, exercised end to end through kext_tester attached over the pipe.

The real agent (nexufend, agent/service/interception/module_kext.go) reads the driver with
`kext_interface.RecvInfo` in a loop and maps every field of every Info onto its own structures:
`ConnectionV4/V6` become a `packet.Packet` (Direction == 1 is inbound, Id is the packet id it
answers, Payload / PayloadLayer feed its packet parser), `ConnectionEnd*` / `ConnectionUpdate*`
carry the byte and packet counters keyed by the 5-tuple, `ConnectionUpdateEnd.Timestamp` is stored
and sent back with the next `SendGetConnectionsUpdateCommand`, and `LogLine.Severity` picks the
log level. It writes `SendVerdictCommand` (never for the info-only id), `SendUpdateV4/V6Command`,
`SendGetConnectionsUpdateCommand`, `SendGetLogsCommand`, `SendCleanEndedConnectionsCommand` and
`SendShutdownCommand`. kext_tester runs the same library calls (kext_tester/scripted.go) and logs
what it parsed and wrote; here every event is compared field by field with what the driver sent
(the `Sim` tee) and with an independent decode written from protocol/src/info.rs, and every
command with what the driver received and with the layout of protocol/src/command.rs.

Known issues are `expectedFailure`s naming the issue; see the docstrings.
"""
from __future__ import annotations

import json
import random
import re
import struct
import subprocess
import sys
import textwrap
import time
import unittest
from pathlib import Path

from go_agent_support import (
    INFO_ONLY_ID,
    NETWORK,
    TRANSPORT,
    GoAgent,
    GoAgentAssertions,
    flow_fields,
    requires_kext_tester,
    tee_view,
)
from support import endpoint_name

from zfsim import Flow, Sim, Verdict, wait_for, wait_verdict
from zfsim.agents import start_kext_tester

TESTS = Path(__file__).resolve().parent
# The checkout these tests are in (mock/sim/tests), not zfsim.agents.REPO: that one is relative to
# the zfsim package, which in CI is an installed wheel outside the checkout.
REPO = TESTS.parents[2]

# Header bytes the packet layer counts on top of a payload (IP + transport), see test_callouts.
HEADERS = {(False, 6): 40, (False, 17): 28, (True, 6): 60, (True, 17): 48}


def accept_policy(**extra):
    """Every pended packet PERMANENT_ACCEPT, commands from stdin."""
    return {"default_verdict": int(Verdict.PERMANENT_ACCEPT), "stdin": True, **extra}


def hold_policy(**extra):
    """No verdicts (pended packets stay pended), commands from stdin."""
    return {"default_verdict": None, "stdin": True, **extra}


class GoAgentTestCase(GoAgentAssertions):
    def expect_tuple(self, go, flow: Flow, at: str) -> None:
        """The event's 5-tuple is `flow`'s (the ground truth the test injected)."""
        for key, want in flow_fields(flow).items():
            self.assertEqual(go["fields"][key], want, f"{at}: field {key}: Go parsed {go['fields'][key]!r}, the OS had {want!r}")

    def expect_connection(self, go, flow: Flow, *, pid: int, direction: int, layer: int, info_only: bool = False) -> None:
        at = f"{go['kind']} seq={go['seq']} for {flow!r}"
        self.assertEqual(go["kind"], "ConnectionV6" if flow.is_v6 else "ConnectionV4", f"{at}: kind")
        self.expect_tuple(go, flow, at)
        fields = go["fields"]
        for key, want in (("process_id", pid), ("direction", direction), ("payload_layer", layer), ("info_only", info_only)):
            self.assertEqual(fields[key], want, f"{at}: field {key}: Go parsed {fields[key]!r}, expected {want!r}")

    def verdict_commands(self, agent: GoAgent) -> dict[int, int]:
        """packet id -> verdict byte of every verdict command Go wrote."""
        out = {}
        for command in agent.commands():
            raw = bytes.fromhex(command["bytes"])
            if raw and raw[0] == 1 and len(raw) == 10:
                packet_id, verdict = struct.unpack_from("<QB", raw, 1)
                self.assertNotIn(packet_id, out, f"Go answered packet {packet_id} twice")
                out[packet_id] = verdict
        return out


def ip_payload(packet: bytes) -> tuple[int, bytes]:
    """(IP version, transport segment) of a whole IP packet."""
    version = packet[0] >> 4
    if version == 4:
        return 4, packet[(packet[0] & 0xF) * 4 :]
    return 6, packet[40:]


@requires_kext_tester
class EventParsingTests(GoAgentTestCase):
    """Every event kind the driver sends, parsed by kext_interface.RecvInfo, equals what the driver
    sent: all three views (Go, the tee, the info.rs layout) and the traffic the test injected."""

    def test_outbound_ale_connections(self):
        """Outbound connects pended at ALE auth-connect, IPv4 and IPv6, TCP and UDP.

        nexufend builds its packet from every field: the tuple and pid attribute the connection to a
        process, Direction 0 is outbound, Id is what the verdict refers to, and PayloadLayer 4
        (transport) tells its parser the payload starts at the TCP/UDP header. A UDP connect carries
        its first datagram (here a DNS query, which nexufend's DNS handling reads); a TCP connect
        carries no data. Go must answer each with one verdict for that Id, and the driver must hold
        that verdict for the flow afterwards."""
        query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        cases = [
            (Flow("tcp", "10.0.0.5", 50000, "93.184.216.34", 443), 101, b""),
            (Flow("udp", "10.0.0.5", 50001, "1.1.1.1", 53), 102, query),
            (Flow("tcp", "2001:db8::5", 50002, "2606:4700::1111", 443), 103, b""),
            (Flow("udp", "2001:db8::5", 50003, "2606:4700::1111", 53), 2**32 + 7, query),
        ]
        with GoAgent(accept_policy()) as agent:
            for flow, pid, data in cases:
                self.assertTrue(agent.sim.ale_connect(flow, pid=pid, payload=data).absorb, flow)
                self.assertEqual(wait_verdict(agent.sim, flow), Verdict.PERMANENT_ACCEPT, f"verdict_for({flow!r})")
            agent.settle()
        self.assert_agent_consistent(agent)
        events = agent.events()
        self.assertEqual(len(events), len(cases), [e["kind"] for e in events])
        verdicts = self.verdict_commands(agent)
        for go, (flow, pid, data) in zip(events, cases):
            self.expect_connection(go, flow, pid=pid, direction=0, layer=TRANSPORT)
            payload = bytes.fromhex(go["fields"]["payload"])
            if flow.protocol == 17:
                sport, dport, length = struct.unpack_from(">HHH", payload)
                self.assertEqual((sport, dport, length), (flow.local_port, flow.remote_port, 8 + len(data)), "UDP header")
                self.assertEqual(payload[8:], data, "the datagram after the UDP header")
            else:
                self.assertEqual(payload, b"", "a TCP connect carries no data")
            self.assertEqual(verdicts.get(go["fields"]["id"]), Verdict.PERMANENT_ACCEPT, f"Go's verdict for id {go['fields']['id']}")

    def test_inbound_ale_connections(self):
        """Inbound connections pended at ALE auth-recv-accept, IPv4 and IPv6, TCP and UDP.

        Direction must be 1 (nexufend: `Inbound: info.Direction == 1`), the local side is the
        listening port, and PayloadLayer is 3 (network): the payload is the whole IP packet, which
        nexufend parses from the IP header on."""
        cases = [
            (Flow("tcp", "10.0.0.5", 443, "93.184.216.34", 50100), 201, b"syn"),
            (Flow("udp", "10.0.0.5", 5353, "192.168.1.20", 5353), 202, b"mdns"),
            (Flow("tcp", "fd00::5", 22, "fd00::77", 50101), 203, b"ssh"),
            (Flow("udp", "fd00::5", 4000, "2606:4700::1", 50102), 204, b"quic"),
        ]
        with GoAgent(accept_policy()) as agent:
            for flow, pid, data in cases:
                self.assertTrue(agent.sim.ale_accept(flow, pid=pid, payload=data).absorb, flow)
                self.assertEqual(wait_verdict(agent.sim, flow), Verdict.PERMANENT_ACCEPT)
            agent.settle()
        self.assert_agent_consistent(agent)
        events = agent.events()
        self.assertEqual(len(events), len(cases))
        for go, (flow, pid, data) in zip(events, cases):
            self.expect_connection(go, flow, pid=pid, direction=1, layer=NETWORK)
            version, segment = ip_payload(bytes.fromhex(go["fields"]["payload"]))
            self.assertEqual(version, 6 if flow.is_v6 else 4, "IP version of the payload")
            self.assertTrue(segment.endswith(data), f"payload ends with the packet data {data!r}")

    def test_packet_layer_connections(self):
        """Packets pended at the IP packet layer: a connection with a temporary verdict (ACCEPT)
        sends every later packet, both directions, to the agent.

        These events carry PayloadLayer 3 and the whole IP packet, the pid recorded at ALE, and a
        fresh Id per packet; nexufend answers each one. The direction is the packet's."""
        flows = [
            (Flow("udp", "10.0.0.5", 50010, "93.184.216.34", 4000), 301),
            (Flow("tcp", "2001:db8::5", 50011, "2606:4700::1111", 443), 302),
        ]
        policy = {"default_verdict": int(Verdict.ACCEPT), "stdin": True}
        with GoAgent(policy) as agent:
            for flow, pid in flows:
                self.assertTrue(agent.sim.ale_connect(flow, pid=pid, payload=b"first").absorb)
                self.assertEqual(wait_verdict(agent.sim, flow), Verdict.ACCEPT)
                for direction, data in (("outbound", b"out-1"), ("inbound", b"in-1"), ("outbound", b"out-2")):
                    self.assertTrue(agent.sim.packet(flow, direction, data).absorb, (flow, direction))
            agent.settle()
            self.assertTrue(wait_for(lambda: agent.sim.packet_cache_len == 0), "every packet answered")
        self.assert_agent_consistent(agent)
        events = agent.events()
        self.assertEqual(len(events), 8, [e["kind"] for e in events])
        ids = [e["fields"]["id"] for e in events]
        self.assertEqual(len(set(ids)), len(ids), f"ids are unique: {ids}")
        verdicts = self.verdict_commands(agent)
        for index, (flow, pid) in enumerate(flows):
            ale, *packets = events[index * 4 : index * 4 + 4]
            self.expect_connection(ale, flow, pid=pid, direction=0, layer=TRANSPORT)
            for go, (direction, data) in zip(packets, ((0, b"out-1"), (1, b"in-1"), (0, b"out-2"))):
                self.expect_connection(go, flow, pid=pid, direction=direction, layer=NETWORK)
                version, segment = ip_payload(bytes.fromhex(go["fields"]["payload"]))
                self.assertEqual(version, 6 if flow.is_v6 else 4)
                self.assertTrue(segment.endswith(data), f"packet payload ends with {data!r}")
        for packet_id in ids:
            self.assertEqual(verdicts.get(packet_id), Verdict.ACCEPT, f"Go's verdict for packet {packet_id}")

    def test_info_only_events(self):
        """Connections ALE cannot pend (a reauthorization, inbound loopback) are reported with the
        info-only id (math.MaxUint64, kext_interface.INFO_ONLY_PACKET_ID), PayloadLayer 4 and no
        payload whatever the direction (id_cache.rs build_info_only); `IsInfoOnly()` must be true
        for exactly those, and an agent must not answer them (nexufend's ApplyVerdict skips
        them). The real packet of a reauthorized connection is then pended at the packet layer with
        the pid ALE recorded, and that one is answered."""
        reauth_v4 = Flow("tcp", "10.0.0.5", 50020, "93.184.216.34", 443)
        reauth_v6 = Flow("udp", "2001:db8::5", 50021, "2606:4700::1111", 4000)
        loopback = Flow("tcp", "127.0.0.1", 8080, "127.0.0.1", 50022)
        with GoAgent(accept_policy()) as agent:
            sim = agent.sim
            self.assertTrue(sim.ale_connect(reauth_v4, pid=401, reauth=True).permit)
            self.assertTrue(sim.ale_connect(reauth_v6, pid=402, reauth=True, payload=b"dgram").permit)
            self.assertTrue(sim.ale_accept(loopback, pid=403).permit)
            agent.settle()
            self.assertEqual(self.verdict_commands(agent), {}, "nothing to answer yet")
            for flow in (reauth_v4, reauth_v6):
                self.assertTrue(sim.packet(flow, "outbound", b"real packet").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            agent.settle()
        self.assert_agent_consistent(agent)
        events = agent.events()
        self.assertEqual(len(events), 5, [e["kind"] for e in events])
        self.expect_connection(events[0], reauth_v4, pid=401, direction=0, layer=TRANSPORT, info_only=True)
        self.expect_connection(events[1], reauth_v6, pid=402, direction=0, layer=TRANSPORT, info_only=True)
        self.expect_connection(events[2], loopback, pid=403, direction=1, layer=TRANSPORT, info_only=True)
        for go in events[:3]:
            self.assertEqual(go["fields"]["id"], INFO_ONLY_ID, "info-only id")
            # id_cache.rs build_info_only: no packet is captured, so nothing rides along, and the
            # layer is always 4 whatever the direction.
            self.assertEqual(go["fields"]["payload_len"], 0, f"info-only seq={go['seq']} carries no payload")
        self.expect_connection(events[3], reauth_v4, pid=401, direction=0, layer=NETWORK)
        self.expect_connection(events[4], reauth_v6, pid=402, direction=0, layer=NETWORK)
        verdicts = self.verdict_commands(agent)
        self.assertNotIn(INFO_ONLY_ID, verdicts, "Go never answers an info-only event")
        self.assertEqual(sorted(verdicts), sorted(e["fields"]["id"] for e in events[3:]))

    def test_connectionless_protocols(self):
        """ICMP, IGMP and ICMPv6 have no connection: every packet is pended at the packet layer and
        sent on its own. Protocol must come through as 1 / 2 / 58 (nexufend maps it with
        util.Protocol), with the packet as the payload."""
        flows = [
            Flow("icmp", "10.0.0.5", 0, "10.0.0.1", 0),
            Flow("igmp", "10.0.0.5", 0, "224.0.0.1", 0),
            Flow("icmpv6", "fd00::5", 0, "fd00::1", 0),
        ]
        with GoAgent(accept_policy()) as agent:
            for flow in flows:
                for direction in ("outbound", "inbound"):
                    self.assertTrue(agent.sim.packet(flow, direction, b"\x08\x00\x00\x00ping").absorb)
            agent.settle()
            self.assertTrue(wait_for(lambda: agent.sim.packet_cache_len == 0))
        self.assert_agent_consistent(agent)
        events = agent.events()
        self.assertEqual(len(events), 6)
        for go, flow in zip(events, [f for f in flows for _ in range(2)]):
            self.assertEqual(go["fields"]["protocol"], flow.protocol, f"protocol of {flow!r}")
            self.assertEqual(go["fields"]["payload_layer"], NETWORK)
            self.assertTrue(bytes.fromhex(go["fields"]["payload"]).endswith(b"ping"))
        self.assertEqual(len(self.verdict_commands(agent)), 6, "one verdict per packet")

    def test_connection_end_events(self):
        """ConnectionEndV4/V6 (endpoint closure and a released port) carry the final counters
        nexufend stores as BytesReceived / PacketsReceived / BytesSent / PacketsSent for the
        connection keyed by its tuple. The counters must equal the whole IP packets the packet
        layer saw (rx: inbound, tx: outbound), and Direction is the connection's (1 for one that
        was accepted inbound)."""
        cases = [
            (Flow("tcp", "10.0.0.5", 50030, "93.184.216.34", 443), 501, "close"),
            (Flow("udp", "10.0.0.5", 50031, "93.184.216.34", 4000), 502, "close"),
            (Flow("tcp", "2001:db8::5", 50032, "2606:4700::1111", 443), 503, "close"),
            (Flow("udp", "2001:db8::5", 50033, "2606:4700::1111", 4000), 504, "release"),
            (Flow("tcp", "10.0.0.5", 8443, "93.184.216.40", 50034), 505, "inbound"),
        ]
        sent, received = [100, 1, 1400], [50, 700]
        with GoAgent(accept_policy()) as agent:
            sim = agent.sim
            for flow, pid, how in cases:
                authorize = sim.ale_accept if how == "inbound" else sim.ale_connect
                self.assertTrue(authorize(flow, pid=pid).absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                for size in sent:
                    sim.packet(flow, "outbound", bytes(size))
                for size in received:
                    sim.packet(flow, "inbound", bytes(size))
                if how in ("close", "inbound"):
                    sim.endpoint_close(flow, pid=pid)
                else:
                    sim.resource_release(flow.protocol, flow.local_port, v6=flow.is_v6)
            agent.settle()
        self.assert_agent_consistent(agent)
        ends = [e for e in agent.events() if e["kind"].startswith("ConnectionEnd")]
        self.assertEqual(len(ends), len(cases), [e["kind"] for e in agent.events()])
        for go, (flow, pid, how) in zip(ends, cases):
            at = f"{go['kind']} for {flow!r}"
            self.assertEqual(go["kind"], "ConnectionEndV6" if flow.is_v6 else "ConnectionEndV4", at)
            self.expect_tuple(go, flow, at)
            header = HEADERS[(flow.is_v6, flow.protocol)]
            fields = go["fields"]
            # ALE counts an accepted connection's first packet (here a SYN with no data): the
            # packet layer ran before the connection existed.
            first_rx = 1 if how == "inbound" else 0
            expected = {
                "direction": 1 if how == "inbound" else 0,
                "tx_packets": len(sent),
                "tx_bytes": sum(sent) + header * len(sent),
                "rx_packets": len(received) + first_rx,
                "rx_bytes": sum(received) + header * (len(received) + first_rx),
            }
            expected["process_id"] = pid  # a release reports the start event's pid too
            for key, want in expected.items():
                self.assertEqual(fields[key], want, f"{at}: field {key}: Go parsed {fields[key]}, expected {want}")

    def test_connection_updates_and_cursor(self):
        """GetConnectionsUpdate, encoded by Go with the cursor it parsed from the previous
        ConnectionUpdateEnd (as nexufend does with lastConnectionUpdateTime): the first request (0)
        reports every live connection, IPv4 and IPv6, with its counters; the next one, sent with
        the Timestamp Go parsed, reports only what saw traffic since. The cursor Go sends must be
        exactly the driver's timestamp (it is opaque), and the update events must carry the same
        counters the driver holds."""
        v4 = Flow("tcp", "10.0.0.5", 50040, "93.184.216.34", 443)
        v6 = Flow("udp", "2001:db8::5", 50041, "2606:4700::1111", 4000)
        idle = Flow("udp", "10.0.0.5", 50042, "93.184.216.35", 4000)
        with GoAgent(accept_policy()) as agent:
            sim = agent.sim
            for flow in (v4, v6, idle):
                self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            sim.packet(v4, "outbound", bytes(10))
            sim.packet(v6, "inbound", bytes(20))
            agent.settle()
            first_seq = len(agent.events())

            agent.send({"cmd": "get_connections_update", "cursor": "last"})
            agent.settle()
            end1 = agent.events()[-1]
            self.assertEqual(end1["kind"], "ConnectionUpdateEnd")
            first = agent.events()[first_seq:-1]

            time.sleep(0.05)  # the cursor is inclusive: step past its millisecond
            sim.packet(v4, "inbound", bytes(30))
            sim.packet(v6, "outbound", bytes(40))
            agent.settle()
            second_seq = len(agent.events())
            agent.send({"cmd": "get_connections_update", "cursor": "last"})
            agent.settle()
            end2 = agent.events()[-1]
            second = agent.events()[second_seq:-1]
        self.assert_agent_consistent(agent)
        requests = [c for c in agent.commands() if c.get("spec", {}).get("cmd") == "get_connections_update"]
        self.assertEqual(
            [c["spec"]["cursor_sent"] for c in requests],
            [0, end1["fields"]["timestamp"]],
            "Go sends 0 first, then the Timestamp it parsed from the last ConnectionUpdateEnd",
        )
        self.assertEqual(
            sorted(e["kind"] for e in first), ["ConnectionUpdateV4", "ConnectionUpdateV4", "ConnectionUpdateV6"]
        )
        by_port = {e["fields"]["local_port"]: e for e in first}
        self.expect_tuple(by_port[50040], v4, "first update v4")
        self.expect_tuple(by_port[50041], v6, "first update v6")
        self.expect_tuple(by_port[50042], idle, "first update idle")
        self.assertEqual((by_port[50040]["fields"]["tx_packets"], by_port[50040]["fields"]["tx_bytes"]), (1, 50))
        self.assertEqual((by_port[50041]["fields"]["rx_packets"], by_port[50041]["fields"]["rx_bytes"]), (1, 68))
        self.assertEqual(
            sorted(e["fields"]["local_port"] for e in second), [50040, 50041], "only the connections touched since"
        )
        by_port = {e["fields"]["local_port"]: e for e in second}
        self.assertEqual(
            {k: by_port[50040]["fields"][k] for k in ("rx_packets", "rx_bytes", "tx_packets", "tx_bytes")},
            {"rx_packets": 1, "rx_bytes": 70, "tx_packets": 1, "tx_bytes": 50},
            "v4 counters are cumulative",
        )
        self.assertGreaterEqual(end2["fields"]["timestamp"], end1["fields"]["timestamp"], "the cursor does not go back")

    def test_log_lines_info_and_error(self):
        """LogLine events of every severity the driver can emit, through GetLogs encoded by Go.

        The driver's LOG_LEVEL is Error (driver/src/logger.rs), so only Error (5) lines from err!
        (here a verdict for an unknown packet id and an update with an invalid verdict, both written
        by Go) and Info (3) lines from PrintMemoryStats reach the agent; Trace, Debug and Warning are
        filtered in the driver and nothing logs Critical. nexufend picks its log level from
        Severity with kext_interface.SeverityInfo / SeverityError, so the numbers must be the
        driver's, and Line must be the text byte for byte."""
        flow = Flow("tcp", "10.0.0.5", 50050, "93.184.216.34", 443)
        with GoAgent(accept_policy()) as agent:
            self.assertTrue(agent.sim.ale_connect(flow, pid=77).absorb)
            self.assertEqual(wait_verdict(agent.sim, flow), Verdict.PERMANENT_ACCEPT)
            agent.send({"cmd": "verdict", "id": 987654321, "verdict": int(Verdict.PERMANENT_BLOCK)})
            agent.send({"cmd": "update_v4", "protocol": 6, "local_ip": "10.0.0.5", "local_port": 50050,
                        "remote_ip": "93.184.216.34", "remote_port": 443, "verdict": 200})
            agent.send({"cmd": "print_memory_stats"})
            agent.send({"cmd": "get_logs"})
            agent.settle()
            self.assertEqual(agent.sim.verdict_for(flow), Verdict.PERMANENT_ACCEPT, "the invalid update changed nothing")
        self.assert_agent_consistent(agent)
        logs = [e["fields"] for e in agent.events() if e["kind"] == "LogLine"]
        by_severity = {}
        for line in logs:
            by_severity.setdefault(line["severity"], []).append(line["line"])
        self.assertTrue(any("Verdict invalid id: 987654321" in l for l in by_severity.get(5, [])), by_severity)
        self.assertTrue(any("invalid verdict value: 200" in l for l in by_severity.get(5, [])), by_severity)
        stats = [l for l in by_severity.get(3, []) if l.startswith("MemStats:")]
        self.assertEqual(len(stats), 1, by_severity)
        self.assertIn("connections active=1 ended=0", stats[0])
        self.assertTrue(
            any(l.startswith("[TCP][Outbound] 10.0.0.5:50050-93.184.216.34:443 pid=77") for l in by_severity.get(3, [])),
            by_severity,
        )
        self.assertEqual(set(by_severity), {3, 5}, "only Info and Error lines are emitted")

    def test_large_payloads(self):
        """Pended packets up to ~60 KB: the frame spans dozens of the agent's 1 KiB reads (and
        several of the driver's 4 KiB pipe writes), and Go must still hand nexufend the exact
        payload. Sizes cross the read-buffer boundaries (1023 / 1024 / 1025 bytes of frame data)
        on purpose, and the events in between must not lose their framing."""
        sizes = [0, 1, 975, 976, 977, 1000, 4096, 16_000, 32_768, 60_000]
        rng = random.Random(1234)
        with GoAgent(accept_policy()) as agent:
            flows = []
            for index, size in enumerate(sizes):
                v6 = index % 2 == 1
                flow = (
                    Flow("udp", "2001:db8::5", 51000 + index, "2606:4700::1111", 4000)
                    if v6
                    else Flow("udp", "10.0.0.5", 51000 + index, "93.184.216.34", 4000)
                )
                data = rng.randbytes(size)
                flows.append((flow, data))
                self.assertTrue(agent.sim.ale_connect(flow, pid=index, payload=data).absorb, size)
            for flow, _ in flows:
                self.assertEqual(wait_verdict(agent.sim, flow), Verdict.PERMANENT_ACCEPT, flow)
            agent.settle()
        self.assert_agent_consistent(agent)
        events = agent.events()
        self.assertEqual(len(events), len(sizes))
        for go, (flow, data) in zip(events, flows):
            payload = bytes.fromhex(go["fields"]["payload"])
            self.assertEqual(go["fields"]["payload_len"], 8 + len(data), f"payload_len for a {len(data)} byte datagram")
            self.assertEqual(payload[8:], data, f"the {len(data)} byte datagram, byte for byte")

    def test_empty_payloads(self):
        """Events whose payload is empty (a TCP connect, IPv4 and IPv6) or only a header (a UDP
        connect with no data): the payload length field is 0 / 8 and the next event must start
        right after it."""
        flows = [
            (Flow("tcp", "10.0.0.5", 50060, "93.184.216.34", 443), b""),
            (Flow("tcp", "2001:db8::5", 50061, "2606:4700::1111", 443), b""),
            (Flow("udp", "10.0.0.5", 50062, "93.184.216.34", 4000), b""),
            (Flow("udp", "2001:db8::5", 50063, "2606:4700::1111", 4000), b""),
        ]
        with GoAgent(accept_policy()) as agent:
            for flow, data in flows:
                self.assertTrue(agent.sim.ale_connect(flow, pid=9, payload=data).absorb)
            for flow, _ in flows:
                self.assertEqual(wait_verdict(agent.sim, flow), Verdict.PERMANENT_ACCEPT)
            agent.settle()
        self.assert_agent_consistent(agent)
        lengths = [e["fields"]["payload_len"] for e in agent.events()]
        self.assertEqual(lengths, [0, 0, 8, 8], "payload_len per event")

    def test_read_buffer_sizes(self):
        """The same traffic read through different buffer sizes (ZF_READ_BUFFER): 1 byte (every
        field split across reads), 7, 5 (the frame header size), and 100 KiB (nexufend's
        readBufferSize, many frames per read). KextFile.Read must reassemble identically in every
        case."""
        for size in (1, 5, 7, 100 * 1024):
            with self.subTest(read_buffer=size), GoAgent(accept_policy(), read_buffer=size) as agent:
                sim = agent.sim
                flows = [
                    Flow("udp", "10.0.0.5", 52000, "93.184.216.34", 4000),
                    Flow("tcp", "2001:db8::5", 52001, "2606:4700::1111", 443),
                ]
                for index, flow in enumerate(flows):
                    self.assertTrue(sim.ale_connect(flow, pid=index, payload=bytes(range(200))).absorb)
                    self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                    sim.packet(flow, "outbound", bytes(100))
                sim.endpoint_close(flows[0], pid=0)
                agent.send({"cmd": "get_connections_update", "cursor": 0})
                agent.send({"cmd": "print_memory_stats"})
                agent.send({"cmd": "get_logs"})
                agent.settle()
                self.assertEqual(
                    agent.records()[0].get("read_buffer"), size, "kext_tester used the requested buffer"
                )
            self.assert_agent_consistent(agent)
            self.assertGreaterEqual(len(agent.events()), 8)

    def test_long_mixed_run(self):
        """A long run with many flows of every kind interleaved (outbound / inbound, IPv4 / IPv6,
        TCP / UDP / ICMP, info-only reauthorizations, temporary verdicts whose packets pend again,
        ends, port releases, connection updates, log requests, payloads from 0 to 20 KB), while Go
        writes commands from two goroutines (the read loop's verdicts and stdin's requests, as
        nexufend's listener and command worker do). Catches stream desynchronisation across reads:
        every one of the events must parse to what the driver sent, every command must arrive
        whole, and every connection must end up with the verdict Go's rules gave it. Run with
        kext_tester's 1 KiB read buffer and with an 11-byte one (no frame fits in one read)."""
        for read_buffer in (None, 11):
            with self.subTest(read_buffer=read_buffer or 1024):
                self.long_mixed_run(read_buffer)

    def long_mixed_run(self, read_buffer):
        rng = random.Random(20261210)
        rules = [
            {"match": {"remote_port": 4000}, "verdict": int(Verdict.PERMANENT_BLOCK)},
            {"match": {"remote_port": 53}, "verdict": int(Verdict.ACCEPT)},
            {"match": {"remote_port": 8443}, "verdict": int(Verdict.PERMANENT_DROP), "delay_ms": 1},
        ]
        expected_verdict = {
            4000: Verdict.PERMANENT_BLOCK,
            53: Verdict.ACCEPT,
            8443: Verdict.PERMANENT_DROP,
        }
        sizes = [0, 1, 64, 512, 1200, 1500, 4000, 20_000]
        flows = []
        with GoAgent(accept_policy(rules=rules), read_buffer=read_buffer) as agent:
            sim = agent.sim
            for i in range(400):
                v6 = rng.random() < 0.4
                local = f"2001:db8::{i % 200 + 1:x}" if v6 else f"10.0.{i // 200}.{i % 200 + 1}"
                remote = "2606:4700::1111" if v6 else f"93.184.{i % 7}.{i % 250 + 1}"
                kind = rng.choice(["out", "out", "in", "reauth", "icmp"])
                if kind == "icmp":
                    flow = Flow("icmpv6" if v6 else "icmp", local, 0, remote, 0)
                    self.assertTrue(sim.packet(flow, rng.choice(["outbound", "inbound"]), b"\x08\x00\x00\x00").absorb)
                    continue
                protocol = rng.choice(["tcp", "udp"])
                remote_port = rng.choice([443, 4000, 53, 8443, 80])
                payload = rng.randbytes(rng.choice(sizes)) if protocol == "udp" else b""
                if kind == "in":
                    flow = Flow(protocol, local, 20000 + i, remote, 40000 + i)
                    self.assertTrue(sim.ale_accept(flow, pid=i, payload=payload).absorb, flow)
                    want = Verdict.PERMANENT_ACCEPT
                elif kind == "reauth":
                    flow = Flow(protocol, local, 20000 + i, remote, remote_port)
                    self.assertTrue(sim.ale_connect(flow, pid=i, reauth=True).permit, flow)
                    self.assertTrue(sim.packet(flow, "outbound", payload).absorb, flow)
                    want = expected_verdict.get(remote_port, Verdict.PERMANENT_ACCEPT)
                else:
                    flow = Flow(protocol, local, 20000 + i, remote, remote_port)
                    self.assertTrue(sim.ale_connect(flow, pid=i, payload=payload).absorb, flow)
                    want = expected_verdict.get(remote_port, Verdict.PERMANENT_ACCEPT)
                flows.append((flow, want))
                if want == Verdict.ACCEPT and wait_verdict(sim, flow) is not None:
                    # Temporary: the next packets pend again and reach the agent.
                    sim.packet(flow, "outbound", rng.randbytes(rng.choice(sizes[:6])))
                    sim.packet(flow, "inbound", rng.randbytes(rng.choice(sizes[:6])))
                if i % 9 == 0 and flows:
                    old, _ = rng.choice(flows)
                    sim.endpoint_close(old, pid=7)
                if i % 37 == 0:
                    sim.resource_release(flow.protocol, flow.local_port, v6=flow.is_v6)
                if i % 50 == 25:
                    agent.send({"cmd": "get_connections_update", "cursor": "last"})
                if i % 80 == 40:
                    agent.send({"cmd": "print_memory_stats"})
                    agent.send({"cmd": "get_logs"})
            agent.send({"cmd": "get_connections_update", "cursor": "last"})
            agent.settle(quiet=0.5, timeout=60)
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0, timeout=10), f"{sim.packet_cache_len} left pended")
            for flow, want in flows:
                self.assertEqual(sim.verdict_for(flow), want, f"verdict_for({flow!r})")
        self.assert_agent_consistent(agent)
        events = agent.events()
        kinds = {e["kind"] for e in events}
        self.assertTrue(
            {"ConnectionV4", "ConnectionV6", "ConnectionEndV4", "ConnectionEndV6", "ConnectionUpdateV4",
             "ConnectionUpdateV6", "ConnectionUpdateEnd", "LogLine"} <= kinds,
            f"every kind seen: {sorted(kinds)}",
        )
        self.assertGreater(len(events), 600)
        pended = [e["fields"]["id"] for e in events if e["kind"].startswith("Connection") and "id" in e["fields"]
                  and not e["fields"]["info_only"]]
        self.assertEqual(sorted(self.verdict_commands(agent)), sorted(pended), "exactly one verdict per pended packet")


@requires_kext_tester
class CommandEncodingTests(GoAgentTestCase):
    """Each command kext_interface encodes reaches the driver byte-exact and does what it says."""

    def test_interface_constants_match_the_driver(self):
        """kext_interface's constants against the Rust sources they mirror: the verdict values
        (driver/src/connection.rs `Verdict`; Go's comment says "Make sure this is in sync with the
        Rust version"), the command types (protocol/src/command.rs), the log severities
        (protocol/src/info.rs) and the info-only id (the driver's missing-packet id, u64::MAX). A
        drift here would make nexufend send a different verdict than it meant, or log at the wrong
        level, with every byte still well-formed."""
        with GoAgent(accept_policy()) as agent:
            pass
        constants = agent.records()[0]["constants"]

        def rust_enum(path: str, name: str) -> dict[str, int]:
            source = (REPO / path).read_text()
            body = re.search(rf"enum {name}\s*\{{(.*?)\}}", source, re.S).group(1)
            return {m[0]: int(m[1]) for m in re.findall(r"(\w+)\s*=\s*(\d+)", body)}

        verdicts = rust_enum("driver/src/connection.rs", "Verdict")
        go_names = {
            "Undecided": "VerdictUndecided", "Undeterminable": "VerdictUndeterminable", "Accept": "VerdictAccept",
            "PermanentAccept": "VerdictPermanentAccept", "Block": "VerdictBlock", "PermanentBlock": "VerdictPermanentBlock",
            "Drop": "VerdictDrop", "PermanentDrop": "VerdictPermanentDrop",
            "RedirectNameServer": "VerdictRerouteToNameserver", "RedirectTunnel": "VerdictRerouteToTunnel",
            "Failed": "VerdictFailed",
        }
        self.assertEqual(set(verdicts), set(go_names), "every Rust verdict has a Go constant")
        for rust, go in go_names.items():
            self.assertEqual(constants["verdicts"][go], verdicts[rust], f"{go} = {constants['verdicts'][go]}, Rust {rust} = {verdicts[rust]}")

        commands = rust_enum("protocol/src/command.rs", "CommandType")
        self.assertEqual(len(commands), len(constants["commands"]))
        for rust, value in commands.items():
            go = f"Command{rust}"
            self.assertEqual(constants["commands"].get(go), value, f"{go} = {constants['commands'].get(go)}, Rust {rust} = {value}")

        severities = rust_enum("protocol/src/info.rs", "Severity")
        severity_names = {"Trace": "SeverityTrace", "Debug": "SeverityDebug", "Info": "SeverityInfo",
                          "Warning": "SeverityWarn", "Error": "SeverityError", "Critical": "SeverityFatal"}
        for rust, go in severity_names.items():
            self.assertEqual(constants["severities"][go], severities[rust], f"{go} vs Rust {rust}")
        self.assertEqual(constants["info_only_packet_id"], INFO_ONLY_ID)

        info_types = rust_enum("protocol/src/info.rs", "InfoType")
        self.assertEqual(sorted(info_types.values()), list(range(8)), "info types the Go parser maps (0..7)")

    def test_every_verdict_value(self):
        """SendVerdictCommand with every verdict nexufend can send (1..10): the 10-byte command
        `[1][id u64][verdict u8]` reaches the driver unchanged and the connection holds exactly
        that verdict. Each flow gets its verdict from a rule matching its remote port."""
        values = [v for v in Verdict if v != Verdict.UNDECIDED]
        rules = [{"match": {"remote_port": 7000 + int(v)}, "verdict": int(v)} for v in values]
        with GoAgent(hold_policy(rules=rules)) as agent:
            for v in values:
                flow = Flow("udp", "10.0.0.5", 53000 + int(v), "93.184.216.34", 7000 + int(v))
                self.assertTrue(agent.sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(agent.sim, flow), v, f"verdict_for after Go sent {v.name}")
            agent.settle()
        self.assert_agent_consistent(agent)
        sent = self.verdict_commands(agent)
        self.assertEqual(sorted(sent.values()), [int(v) for v in values])

    def test_verdict_ids_across_the_u64_range(self):
        """Packet ids are u64 on both sides: Go must encode 0, 2^63 and 2^64-1 (the info-only id)
        exactly, little-endian, and the driver must read back the same number (it names the id it
        cannot find in its log line). An id that is not pended changes nothing."""
        ids = [0, 2**32, 2**63, INFO_ONLY_ID]
        with GoAgent(hold_policy()) as agent:
            flow = Flow("udp", "10.0.0.5", 50200, "93.184.216.34", 4000)
            self.assertTrue(agent.sim.ale_connect(flow, pid=1, payload=b"x").absorb)
            pended = agent.sim.live_ids()
            for packet_id in ids:
                agent.send({"cmd": "verdict", "id": packet_id, "verdict": int(Verdict.PERMANENT_BLOCK)})
            agent.send({"cmd": "get_logs"})
            agent.settle()
            self.assertEqual(agent.sim.live_ids(), pended, "the pended packet is untouched")
            self.assertEqual(agent.sim.verdict_for(flow), Verdict.UNDECIDED)
        self.assert_agent_consistent(agent)
        sent = [c for c in agent.commands() if c["type"] == 1]
        self.assertEqual([struct.unpack_from("<Q", bytes.fromhex(c["bytes"]), 1)[0] for c in sent], ids)
        lines = [e["fields"]["line"] for e in agent.events() if e["kind"] == "LogLine"]
        for packet_id in ids:
            self.assertTrue(any(f"Verdict invalid id: {packet_id}" in line for line in lines), (packet_id, lines))

    def test_out_of_range_verdict_values(self):
        """A verdict byte no Verdict names (an agent bug) still reaches the driver as written; the
        driver fails the connection rather than leaving the packet pended."""
        rules = [{"match": {"remote_port": 7100}, "verdict": 11}, {"match": {"remote_port": 7101}, "verdict": 255}]
        with GoAgent(hold_policy(rules=rules)) as agent:
            for port in (7100, 7101):
                flow = Flow("udp", "10.0.0.5", port, "93.184.216.34", port)
                self.assertTrue(agent.sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(agent.sim, flow), Verdict.FAILED)
            self.assertTrue(wait_for(lambda: agent.sim.packet_cache_len == 0))
            agent.settle()
        self.assert_agent_consistent(agent)
        self.assertEqual(sorted(self.verdict_commands(agent).values()), [11, 255])

    def test_update_commands(self):
        """SendUpdateV4Command / SendUpdateV6Command, as nexufend's UpdateConnection builds them
        (addresses copied in network order, ports as numbers): the 15 / 39 byte commands arrive
        unchanged, and the driver applies the new verdict to that exact connection (ports
        little-endian on the wire, as the driver reads them). One update per family comes from a
        rule using the tuple Go parsed from the event itself."""
        v4 = Flow("tcp", "10.0.0.5", 50070, "93.184.216.34", 443)
        v6 = Flow("udp", "2001:db8::5", 50071, "2606:4700::1111", 4000)
        v4_rule = Flow("udp", "10.0.0.5", 50072, "93.184.216.34", 9001)
        v6_rule = Flow("tcp", "2001:db8::5", 50073, "2606:4700::1111", 9001)
        rules = [
            {"match": {"remote_port": 9001, "kind": "ConnectionV4"},
             "commands": [{"cmd": "update_v4", "from_event": True, "verdict": int(Verdict.PERMANENT_BLOCK)}]},
            {"match": {"remote_port": 9001, "kind": "ConnectionV6"},
             "commands": [{"cmd": "update_v6", "from_event": True, "verdict": int(Verdict.PERMANENT_DROP)}]},
        ]
        with GoAgent(accept_policy(rules=rules)) as agent:
            sim = agent.sim
            for flow in (v4, v6):
                self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            for flow, cmd, verdict in ((v4, "update_v4", Verdict.PERMANENT_BLOCK), (v6, "update_v6", Verdict.BLOCK)):
                agent.send({"cmd": cmd, "protocol": flow.protocol, "local_ip": flow.local, "local_port": flow.local_port,
                            "remote_ip": flow.remote, "remote_port": flow.remote_port, "verdict": int(verdict)})
                self.assertEqual(sim.verdict_for(flow), verdict, f"verdict_for({flow!r}) after Go's {cmd}")
            for flow, verdict in ((v4_rule, Verdict.PERMANENT_BLOCK), (v6_rule, Verdict.PERMANENT_DROP)):
                self.assertTrue(sim.ale_connect(flow, pid=1).absorb)
                self.assertTrue(wait_for(lambda f=flow, v=verdict: sim.verdict_for(f) == v), f"{flow!r} -> {verdict.name}")
            self.assertEqual(sim.packet(v4, "outbound", b"x").block, True, "the update is enforced")
            agent.settle()
        self.assert_agent_consistent(agent)
        updates = [c for c in agent.commands() if c["type"] in (2, 3)]
        self.assertEqual([len(bytes.fromhex(c["bytes"])) for c in updates], [15, 39, 15, 39])

    def test_clear_cache_command(self):
        """SendClearCacheCommand (one byte, 4): the driver forgets every connection, and the same
        flows are asked about again afterwards."""
        flows = [Flow("tcp", "10.0.0.5", 50080, "93.184.216.34", 443), Flow("udp", "fd00::5", 50081, "fd00::1", 4000)]
        with GoAgent(accept_policy()) as agent:
            sim = agent.sim
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            agent.send({"cmd": "clear_cache"})
            self.assertTrue(wait_for(lambda: sim.active_conn_count == 0), "ClearCache emptied the cache")
            for flow in flows:
                self.assertIsNone(sim.verdict_for(flow))
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"y").absorb, "decided afresh")
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
            agent.settle()
        self.assert_agent_consistent(agent)
        self.assertEqual(len(agent.events()), 4)

    def test_shutdown_command(self):
        """SendShutdownCommand, as nexufend's Stop sends it: the driver resolves every pended packet
        (blocked) and runs its event queue down, so Go's pending read ends with end-of-file
        (KextFile maps the pipe's hang-up to ERROR_HANDLE_EOF, as the device reports its rundown)
        and kext_tester exits 0 without parsing any garbage."""
        with GoAgent(hold_policy()) as agent:
            sim = agent.sim
            flows = [Flow("udp", "10.0.0.5", 50090 + i, "93.184.216.34", 4000) for i in range(3)]
            for flow in flows:
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x").absorb)
            agent.settle()
            agent.send({"cmd": "shutdown"})
            self.assertTrue(wait_for(lambda: sim.packet_cache_len == 0), "every pended packet resolved")
            exit_record = agent.wait_record(lambda r: r["rec"] == "exit", what="the exit record")
            self.assertTrue(wait_for(lambda: not sim.agent_connected), "the agent is gone")
            self.assertEqual(agent.process.wait(timeout=10), 0, "exit code after Shutdown")
            for flow in flows:
                self.assertEqual(sim.verdict_for(flow), Verdict.PERMANENT_BLOCK)
        self.assert_agent_consistent(agent)
        errors = [r for r in agent.records() if r["rec"] == "recv_error"]
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0]["eof"], f"the read ends with end-of-file, not {errors[0]['error']!r}")
        self.assertEqual(errors[0]["frame"], "", "nothing of a frame was read before the end")
        self.assertEqual(exit_record["events"], 3)


@requires_kext_tester
class CleanEndedConnectionsTests(GoAgentTestCase):
    """CleanEndedConnections needs the driver's clock moved past its windows (`advance_clock`), which
    stays moved for the rest of the process: the scenario runs once, in a process of its own."""

    SCENARIO = textwrap.dedent("""
        import json, sys, time
        sys.path.insert(0, sys.argv[1])
        from go_agent_support import GoAgent, tee_view
        from zfsim import Flow, Verdict, wait_verdict

        TCP_STALE_MS = (2 * 60 + 4) * 60 * 1000  # driver/src/connection_cache.rs; UDP's is 5 min
        stale_v4 = Flow("udp", "10.0.0.5", 50100, "93.184.216.34", 4000)
        stale_v6 = Flow("tcp", "2001:db8::5", 50101, "2606:4700::1111", 443)
        closed_idle = Flow("tcp", "10.0.0.5", 50102, "93.184.216.34", 443)
        with GoAgent({"default_verdict": 3, "stdin": True}) as agent:
            sim = agent.sim
            for pid, flow in enumerate((stale_v4, stale_v6, closed_idle), 1):
                assert sim.ale_connect(flow, pid=pid, payload=b"x").absorb
                assert wait_verdict(sim, flow) == Verdict.PERMANENT_ACCEPT
            sim.packet(stale_v4, "outbound", bytes(10))
            sim.packet(stale_v6, "inbound", bytes(20))
            agent.settle()
            # Every connection is now idle past its stale window, TCP's (2 h 4 min) included.
            sim.advance_clock(TCP_STALE_MS + 60_000)
            sim.endpoint_close(closed_idle, pid=3)   # one of them closes now: its end is reported
            agent.settle()
            before = len(agent.events())
            agent.send({"cmd": "clean_ended_connections"})
            agent.settle()
            active = sim.active_conn_count
        print(json.dumps({
            "events": agent.events(), "commands": agent.commands(), "before_clean": before,
            "sent": [tee_view(e) for e in agent.tee_events], "received": [bytes(c.raw).hex() for c in agent.tee_commands],
            "active": active, "exit_code": agent.exit_code,
        }))
    """)

    result: dict | None = None

    @classmethod
    def setUpClass(cls):
        run = subprocess.run(
            [sys.executable, "-c", cls.SCENARIO, str(TESTS)], capture_output=True, text=True, timeout=120
        )
        if run.returncode != 0:
            raise AssertionError(f"scenario failed:\n{run.stderr[-4000:]}")
        cls.result = json.loads(run.stdout.strip().splitlines()[-1])

    def test_stale_connections_are_reported_ended(self):
        """SendCleanEndedConnectionsCommand (one byte, 8; nexufend sends it every 2 s): connections
        idle past their protocol's stale window (UDP 5 min, TCP 2 h 4 min) are evicted and each
        reported with a ConnectionEndV4/V6 carrying its counters, which Go must parse like any end
        event. The UDP flow is v4 and the TCP one v6, so both windows and both end layouts are
        covered."""
        result = self.result
        self.assert_events(result["events"], result["sent"])
        self.assert_commands(result["commands"], [bytes.fromhex(r) for r in result["received"]])
        self.assertEqual(result["exit_code"], 0)
        cleaned = result["events"][result["before_clean"]:]
        by_port = {e["fields"]["local_port"]: e for e in cleaned if e["kind"].startswith("ConnectionEnd")}
        self.assertIn(50100, by_port, [e["kind"] for e in cleaned])
        self.assertIn(50101, by_port, [e["kind"] for e in cleaned])
        self.assertEqual(by_port[50100]["kind"], "ConnectionEndV4")
        self.assertEqual(by_port[50101]["kind"], "ConnectionEndV6")
        self.assertEqual((by_port[50100]["fields"]["tx_packets"], by_port[50100]["fields"]["tx_bytes"]), (1, 38))
        self.assertEqual((by_port[50101]["fields"]["rx_packets"], by_port[50101]["fields"]["rx_bytes"]), (1, 80))
        self.assertEqual(by_port[50100]["fields"]["process_id"], 1, "the evicted connection's own pid")
        self.assertEqual(result["active"], 0)

    # ZF-07 (docs/sim-findings.md), fixed
    def test_a_connection_is_reported_ended_once(self):
        """A connection that was idle past its stale window (TCP here: 2 h 4 min) and then closed
        is reported ended once, by the endpoint closure. The next CleanEndedConnections must not
        evict it as stale and report it again: an ended connection is only removed silently once
        it ended over a minute ago."""
        result = self.result
        ends = [e for e in result["events"] if e["kind"].startswith("ConnectionEnd") and e["fields"]["local_port"] == 50102]
        self.assertEqual(len(ends), 1, f"end events for the closed connection: {[e['seq'] for e in ends]}")


@requires_kext_tester
class LifecycleTests(GoAgentTestCase):
    """How the Go agent's session ends, and concurrent writers."""

    def test_exits_cleanly_when_the_sim_closes(self):
        """The sim unloading the driver (as the device going away) ends Go's pending read with
        end-of-file; kext_tester logs that and exits 0, having parsed nothing extra. Run with an
        event still pended so the unload has packets to resolve."""
        with GoAgent(hold_policy()) as agent:
            flow = Flow("udp", "10.0.0.5", 50110, "93.184.216.34", 4000)
            self.assertTrue(agent.sim.ale_connect(flow, pid=1, payload=b"x").absorb)
            agent.settle()
            started = time.monotonic()
        self.assertEqual(agent.exit_code, 0, agent.output())
        self.assertLess(time.monotonic() - started, 5, "kext_tester exits promptly")
        self.assert_agent_consistent(agent)
        errors = [r for r in agent.records() if r["rec"] == "recv_error"]
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0]["eof"], errors[0])
        self.assertEqual(agent.records()[-1]["rec"], "exit")

    # ZF-28 (docs/sim-findings.md), fixed in kext_interface
    def test_agent_closing_its_handle_while_a_read_is_pending(self):
        """An agent closing its KextFile while its read loop waits for the next event (nexufend's
        Stop when the Shutdown write failed, or its mock reopen path): Close must cancel the pending
        read ("Cancel anything still pending", kext_file.go) and return, the sim must see the
        hang-up, and the read loop must end with an error, not a parse of garbage.

        The pending Read used to hold the file's read lock while it waited, so Close (which takes
        the write lock before cancelling) waited for the read it was meant to abort. runOverlapped
        now holds the lock only to register the operation. The real device still cannot cancel a
        read: it waits in the dispatch routine (entry::driver_read TODO). See
        TestCloseCancelsPendingRead in kext_interface/kext_file_close_test.go."""
        with GoAgent(hold_policy()) as agent:
            self.assertTrue(agent.sim.agent_connected)
            agent.send({"cmd": "close"}, wait=False)
            hung_up = wait_for(lambda: not agent.sim.agent_connected, timeout=3)
            closed = wait_for(lambda: any(r["rec"] == "stdin_done" for r in agent.records()), timeout=3)
        self.assertEqual(agent.exit_code, 0, agent.output())
        errors = [r for r in agent.records() if r["rec"] == "recv_error"]
        self.assertEqual(len(errors), 1, errors)
        self.assertFalse(errors[0]["unknown_info_type"], errors[0])
        self.assertTrue(errors[0]["closed_by_agent"], errors[0])
        self.assertEqual(errors[0]["frame"], "", "no partial frame")
        self.assertTrue(closed, "KextFile.Close did not return while a read was pending")
        self.assertTrue(hung_up, "the sim saw the agent hang up within 3 s")

    def test_concurrent_writers_keep_commands_whole(self):
        """nexufend writes from two goroutines at once (verdicts from the event path, periodic
        requests from its command worker) on one KextFile while a read is pending. Every command
        must still arrive as one whole message: here the read loop answers a burst of connections
        while stdin sends requests in between."""
        with GoAgent(accept_policy()) as agent:
            sim = agent.sim
            flows = [Flow("udp", "10.0.1.5", 54000 + i, "93.184.216.34", 4000) for i in range(150)]
            for index, flow in enumerate(flows):
                self.assertTrue(sim.ale_connect(flow, pid=1, payload=b"x" * (index % 50)).absorb)
                if index % 10 == 0:
                    agent.send({"cmd": "get_connections_update", "cursor": "last"})
                    agent.send({"cmd": "get_logs"})
            agent.settle()
            for flow in flows:
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
        self.assert_agent_consistent(agent)
        self.assertEqual(len(self.verdict_commands(agent)), len(flows))


@requires_kext_tester
class DefaultPolicyTests(GoAgentTestCase):
    """kext_tester without a scripted policy: the production read / verdict loop (handleInfo), with
    and without the event log."""

    def test_event_log_does_not_change_the_production_policy(self):
        """With only ZF_EVENT_LOG set, the production policy decides (outbound to 1.1.1.1 blocked,
        the rest accepted), and its verdicts are logged and arrive byte-exact."""
        with GoAgent(policy=None) as agent:
            blocked = Flow("tcp", "10.0.0.5", 50120, "1.1.1.1", 443)
            allowed = Flow("udp", "2001:db8::5", 50121, "2606:4700::1111", 53)
            inbound = Flow("tcp", "10.0.0.5", 8080, "93.184.216.34", 50122)
            agent.sim.ale_connect(blocked, pid=1)
            agent.sim.ale_connect(allowed, pid=1, payload=b"q")
            agent.sim.ale_accept(inbound, pid=1)
            self.assertEqual(wait_verdict(agent.sim, blocked), Verdict.PERMANENT_BLOCK)
            self.assertEqual(wait_verdict(agent.sim, allowed), Verdict.PERMANENT_ACCEPT)
            self.assertEqual(wait_verdict(agent.sim, inbound), Verdict.PERMANENT_ACCEPT)
            agent.settle()
        self.assert_agent_consistent(agent)
        self.assertTrue(all(c["source"] == "policy" for c in agent.commands()))

    # ZF-32 (docs/sim-findings.md), fixed
    def test_default_policy_does_not_answer_info_only_events(self):
        """The production policy (kext_tester, sim.go handleInfo) does not answer an info-only
        ConnectionV4/V6 (id 2^64-1): like nexufend (ApplyVerdict checks infoOnlyPacketID), it only
        logs it. It used to send a Verdict the driver rejects ("Verdict invalid id")."""
        name = endpoint_name()
        with Sim() as sim:
            sim.serve(name)
            agent = start_kext_tester(name, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
            try:
                self.assertTrue(sim.wait_agent(timeout=10))
                flow = Flow("tcp", "10.0.0.5", 50130, "9.9.9.9", 443)
                self.assertTrue(sim.ale_connect(flow, pid=1, reauth=True).permit)
                command = sim.next_command(timeout=1)
                self.assertIsNone(
                    command, f"kext_tester answered the info-only event: {command and bytes(command.raw).hex()}"
                )
            finally:
                sim.close()
                try:
                    agent.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    agent.kill()
                    raise

    # ZF-33 (docs/sim-findings.md), fixed
    def test_default_policy_survives_connection_updates(self):
        """The production policy (kext_tester, sim.go handleInfo) logs ConnectionUpdateV4/V6 and
        ConnectionUpdateEnd, so a GetConnectionsUpdate (a script's `sim.send`, or a second agent
        tool) does not kill it. It used to panic in its default branch ("unexpected
        kext_interface.Info")."""
        name = endpoint_name()
        with Sim() as sim:
            sim.serve(name)
            agent = start_kext_tester(name, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
            try:
                self.assertTrue(sim.wait_agent(timeout=10))
                flow = Flow("tcp", "10.0.0.5", 50131, "9.9.9.9", 443)
                sim.ale_connect(flow, pid=1)
                self.assertEqual(wait_verdict(sim, flow), Verdict.PERMANENT_ACCEPT)
                sim.send(struct.pack("<BQ", 5, 0))
                time.sleep(0.5)
                self.assertIsNone(agent.poll(), f"kext_tester exited with {agent.returncode}")
                self.assertTrue(sim.agent_connected, "kext_tester is still attached")
            finally:
                sim.close()
                try:
                    agent.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    agent.kill()
                    raise


if __name__ == "__main__":
    unittest.main()
