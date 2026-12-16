"""Packet shapes real tcpip.sys traffic contains that the other tests never build: IPv4 options and
IPv6 extension-header chains, fragments, net buffer lists carrying several packets, the size
extremes, TCP options and flags, odd UDP / IPv4 length fields, ICMP errors that embed another
packet, protocols other than TCP and UDP, and loopback / link-local / multicast / broadcast
addresses.

For every shape the questions are the same: is the packet keyed to the right flow, does the agent
receive exactly the packet (from its IP header on), do the connection counters count it, is the
verdict applied, and is an injected copy byte-identical to what came in (bar intended checksum
rewrites)?

Packets go in through `Sim.packet_list` (the "Packet shapes" sim option): a chain of net buffer
lists, each with one or more net buffers at their own data offset, positioned the way WFP indicates
them to the IP packet layer: outbound at the IP header; inbound at the transport header with the IP
header size (options and extension headers included) in the classify metadata, which
packet_callouts.rs `ip_packet_layer` retreats by. `Sim.packet_bytes` instead always starts an
inbound packet 20 / 40 bytes in and reports no header size, so it never exercises that metadata.

A test marked `expectedFailure` asserts the correct behaviour and shows a driver problem; its
comment names the issue. Policies here answer the temporary ACCEPT by default, so every packet of a
connection reaches the agent and is injected back.
"""
from __future__ import annotations

import itertools
import json
import subprocess
import sys
import textwrap
import unittest
from contextlib import contextmanager
from pathlib import Path

from packet_builder import (
    ACK,
    DEST_OPTS,
    AH,
    ESP,
    FIN,
    GRE,
    ICMP,
    ICMPV6,
    IGMP,
    NO_NEXT_HEADER,
    RST,
    SCTP,
    SYN,
    TCP,
    UDP,
    ROUTER_ALERT_V4,
    ah_header,
    dest_opts,
    fragment_header,
    hop_by_hop,
    icmp,
    icmpv6,
    igmp_query,
    igmpv3_report,
    ip_header_len,
    ipv4,
    ipv4_options,
    ipv6,
    net_buffer,
    srh,
    tcp,
    tcp_options,
    transport_checksum,
    udp,
)
from support import PACKET_MISSING_ID, attached, drain_events, outcome_name, wait_injected

from zfsim import Flow, Verdict, wait_event, wait_for, wait_verdict

NETWORK = 3  # payload_layer of a packet-layer event: the payload starts at the IP header
PID = 4321

LOCAL4, REMOTE4 = "10.0.0.5", "93.184.215.14"
LOCAL6, REMOTE6 = "2001:db8::5", "2606:4700::1111"

_ports = itertools.count(20000)

# The receive checksum-offload flags of a net buffer list (NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO,
# km/ndis/nblchecksum.h): what the NIC checked of a received packet. `Sim.packet_list(rx_checksum=)`.
RX_TCP_FAILED = 1 << 0
RX_TCP_SUCCEEDED = 1 << 3
RX_UDP_SUCCEEDED = 1 << 4
RX_IP_SUCCEEDED = 1 << 5


def is_packet_event(event) -> bool:
    """An event asking the agent about a held packet (not an info-only one)."""
    return event.kind == "connection" and event.id != PACKET_MISSING_ID


def first_difference(got: bytes, want: bytes) -> str:
    """Where two packets part: the first differing offset and both lengths."""
    for i, (a, b) in enumerate(zip(got, want)):
        if a != b:
            where = f"first difference at byte {i} (got {a:#04x}, want {b:#04x})"
            return f"{where}; lengths {len(got)} / {len(want)}"
    return f"one is a prefix of the other; lengths {len(got)} / {len(want)}"


def ends(flow: Flow, direction: str) -> tuple[str, str, int, int]:
    """(source, destination, source port, destination port) of `flow`'s packets in `direction`."""
    if direction == "outbound":
        return flow.local, flow.remote, flow.local_port, flow.remote_port
    return flow.remote, flow.local, flow.remote_port, flow.local_port


def build(flow: Flow, direction: str, payload: bytes = b"", *, ip: dict | None = None,
          transport: dict | None = None) -> bytes:
    """A packet of `flow` in `direction`: a TCP / UDP header for those protocols (`payload` is the
    whole body for others), in an IPv4 or IPv6 packet. `ip` / `transport` are passed on to the
    builders (options, extension headers, flags, ...)."""
    src, dst, sport, dport = ends(flow, direction)
    if flow.protocol == TCP:
        body = tcp(src, dst, sport, dport, payload, **(transport or {}))
    elif flow.protocol == UDP:
        body = udp(src, dst, sport, dport, payload, **(transport or {}))
    else:
        body = payload
    if flow.is_v6:
        return ipv6(src, dst, flow.protocol, body, **(ip or {}))
    return ipv4(src, dst, flow.protocol, body, **(ip or {}))


class Shapes:
    """One loaded driver with a `PipeAgent` that answers each held packet with `verdicts[flow]`
    (temporary ACCEPT for a flow not listed), plus the steps the tests repeat."""

    def __init__(self, test: unittest.TestCase, sim, agent, verdicts: dict):
        self.t, self.sim, self.agent, self.verdicts = test, sim, agent, verdicts

    # ---- flows ------------------------------------------------------------------

    def flow(self, protocol, *, v6: bool = False, local: str | None = None, remote: str | None = None,
             local_port: int | None = None, remote_port: int | None = None) -> Flow:
        """A flow no other step of the test uses (fresh local port)."""
        local = local or (LOCAL6 if v6 else LOCAL4)
        remote = remote or (REMOTE6 if v6 else REMOTE4)
        if protocol in ("tcp", "udp", TCP, UDP):
            return Flow(protocol, local, local_port or next(_ports), remote, remote_port or 443)
        return Flow(protocol, local, 0, remote, 0)

    def establish(self, flow: Flow, verdict: Verdict = Verdict.ACCEPT, direction: str = "outbound") -> None:
        """The connection as ALE creates it (connect outbound, accept inbound) with the agent's
        `verdict`; the ALE event and the released connect / accept are consumed."""
        self.verdicts[flow] = verdict
        if direction == "outbound":
            outcome = self.sim.ale_connect(flow, pid=PID)
        else:
            outcome = self.sim.ale_accept(flow, pid=PID)
        self.t.assertTrue(outcome.absorb, f"the ALE {direction} classify of {flow} did not pend")
        self.t.assertEqual(
            wait_verdict(self.sim, flow), verdict, f"the agent's verdict for {flow} did not land"
        )
        self.settle()

    def settle(self) -> None:
        """Consumes every event and inject so far."""
        wait_injected(self.sim, 0, settle=0.05)
        drain_events(self.sim, quiet=0.05)

    # ---- classify ---------------------------------------------------------------------

    def classify(self, packets, direction: str, *, ip_header_size: int | None = None, headroom: bytes = b"",
                 v6: bool | None = None, rx_checksum: int = 0):
        """Runs the packet layer over `packets`: one packet, a list of packets (one net buffer list
        carrying them all), or a list of such lists (a chain of net buffer lists). Inbound, every
        net buffer starts at its transport header and the metadata carries the IP header size of
        the first packet unless `ip_header_size` is given. Asserts the callout restored every data
        offset. Returns the outcome."""
        if isinstance(packets, (bytes, bytearray)):
            nbls = [[bytes(packets)]]
        elif all(isinstance(p, (bytes, bytearray)) for p in packets):
            nbls = [list(packets)]
        else:
            nbls = [list(nbl) for nbl in packets]
        first = nbls[0][0]
        if ip_header_size is None:
            ip_header_size = ip_header_len(first) if direction == "inbound" else 0
        chain = [[net_buffer(p, direction, headroom=headroom) for p in nbl] for nbl in nbls]
        if v6 is None:
            v6 = first[0] >> 4 == 6
        outcome, offsets = self.sim.packet_list(
            chain, direction, ip_header_size=ip_header_size, v6=v6, rx_checksum=rx_checksum
        )
        before = [[offset for _, offset in nbl] for nbl in chain]
        self.t.assertEqual(
            offsets, before, "the callout must leave every net buffer's data offset where WFP put it"
        )
        return outcome

    def expect_held(self, packet: bytes, direction: str, flow: Flow, *, note: str = "", **classify_args):
        """`packet` is held, the agent is asked about `flow` with exactly `packet`, and (the agent
        accepting) exactly `packet` is injected back the same way. Returns (event, injected)."""
        what = f"{note or 'packet'} ({direction}, {len(packet)} bytes)"
        outcome = self.classify(packet, direction, **classify_args)
        self.t.assertTrue(
            outcome.absorb, f"{what}: should be held for the agent, got {outcome_name(outcome)}"
        )
        event = wait_event(self.sim, is_packet_event)
        self.t.assertIsNotNone(event, f"{what}: the agent was not asked")
        self.t.assertEqual(event.flow, flow, f"{what}: keyed to the wrong flow")
        self.t.assertEqual(
            (event.direction, event.payload_layer), (direction, NETWORK), f"{what}: wrong direction / layer"
        )
        self.t.assertEqual(len(event.payload), len(packet), f"{what}: payload length differs")
        self.t.assertEqual(
            event.payload, packet, f"{what}: payload differs, {first_difference(event.payload, packet)}"
        )
        injected = wait_injected(self.sim, 1, settle=0.05)
        self.t.assertEqual(
            len(injected), 1, f"{what}: one copy must be injected once accepted, got {len(injected)}"
        )
        [copy] = injected
        self.t.assertEqual(
            (copy.inbound, copy.ipv6, copy.transport),
            (direction == "inbound", flow.is_v6, False),
            f"{what}: injected through the wrong path",
        )
        self.t.assertEqual(
            copy.data, packet, f"{what}: injected copy differs, {first_difference(copy.data, packet)}"
        )
        self.t.assertEqual(self.sim.packet_cache_len, 0, f"{what}: still pended after the verdict")
        return event, copy

    def expect_passed(self, packet: bytes, direction: str, *, note: str = "", **classify_args) -> None:
        """`packet` is permitted in place: no question to the agent, nothing held or injected."""
        outcome = self.classify(packet, direction, **classify_args)
        self.t.assertEqual(outcome_name(outcome), "permit", f"{note or 'packet'} ({direction}): should pass")
        self.t.assertEqual(self.sim.packet_cache_len, 0, f"{note}: nothing should be held")
        self.t.assertEqual([e for e in drain_events(self.sim, quiet=0.05) if is_packet_event(e)], [],
                           f"{note}: the agent should not be asked")
        self.t.assertEqual(self.sim.drain_injected(), [], f"{note}: nothing should be injected")

    def end(self, flow: Flow):
        """Closes `flow` (ALE endpoint closure) and returns its connection_end event."""
        self.settle()
        self.sim.endpoint_close(flow, pid=PID)
        event = wait_event(self.sim, lambda e: e.kind == "connection_end" and e.flow == flow)
        self.t.assertIsNotNone(event, f"no connection_end for {flow}")
        return event


@contextmanager
def loaded(test: unittest.TestCase, verdicts: dict | None = None, default: Verdict = Verdict.ACCEPT):
    """A `Shapes` over a fresh driver; the agent answers held packets by `verdicts` (else
    `default`) and leaves info-only events alone."""
    verdicts = {} if verdicts is None else verdicts

    def policy(event):
        if not is_packet_event(event):
            return None
        return verdicts.get(event.flow, default)

    with attached(policy) as (sim, agent):
        yield Shapes(test, sim, agent, verdicts)


# ==== IPv4 options ======================================================================


class Ipv4OptionsTests(unittest.TestCase):
    """IPv4 headers with options (IHL 6..15). Rare on the Internet, routine on the LAN: every IGMP
    report carries a Router Alert (RFC 2113 / 3376), and Record Route / Timestamp show up in
    diagnostics (`ping -r`, `ping -s`). WFP indicates them at the IP packet layer whole; inbound,
    the data offset is at the transport header, IHL * 4 bytes in, and the IP header size metadata
    says so. packet_util.rs `get_key_from_nb_v4` reads the ports at IHL * 4; packet_callouts.rs
    retreats by the metadata."""

    PROTOCOLS = ("tcp", "udp")

    def test_outbound_every_option_length(self):
        """Outbound TCP and UDP with 4..40 bytes of options (IHL 6..15) of a connection the agent
        decides packet by packet: keyed by the ports after the options, held, and the agent and the
        injected copy get the packet unchanged (header checksum, option bytes and all)."""
        with loaded(self) as s:
            for protocol in self.PROTOCOLS:
                flow = s.flow(protocol)
                s.establish(flow)
                for ihl in range(6, 16):
                    with self.subTest(protocol=protocol, ihl=ihl):
                        packet = build(
                            flow, "outbound", b"opt%d" % ihl, ip={"options": ipv4_options((ihl - 5) * 4)}
                        )
                        self.assertEqual(packet[0] & 0xF, ihl)
                        s.expect_held(packet, "outbound", flow, note=f"IHL {ihl}")

    def test_inbound_every_option_length(self):
        """Inbound TCP and UDP with IHL 6..15, indicated at the transport header with the IP header
        size (20 + options) in the metadata: the callout retreats over the options to the IP header,
        keys the flow, and hands the agent and the receive injection the whole packet."""
        with loaded(self) as s:
            for protocol in self.PROTOCOLS:
                flow = s.flow(protocol)
                s.establish(flow, direction="inbound")
                for ihl in range(6, 16):
                    with self.subTest(protocol=protocol, ihl=ihl):
                        packet = build(
                            flow, "inbound", b"opt%d" % ihl, ip={"options": ipv4_options((ihl - 5) * 4)}
                        )
                        s.expect_held(packet, "inbound", flow, note=f"IHL {ihl}")

    def test_inbound_options_with_headroom(self):
        """A received net buffer usually has room in front of the IP header (the MAC header the
        miniport indicated, unused buffer space). The data offset sits past it and past the options;
        the callout must retreat by exactly the IP header size and leave the headroom alone."""
        with loaded(self) as s:
            flow = s.flow("udp")
            s.establish(flow, direction="inbound")
            mac = bytes.fromhex("00155d000001 00155d000002 0800")
            packet = build(flow, "inbound", b"behind a MAC header", ip={"options": ipv4_options(12)})
            s.expect_held(packet, "inbound", flow, headroom=mac)

    def test_permanent_verdicts_apply_through_options(self):
        """Once the agent decided for good, packets with options are permitted / blocked in place
        like any other: the key must still come out right for the cache lookup."""
        with loaded(self) as s:
            for verdict, expected in (
                (Verdict.PERMANENT_ACCEPT, "permit"), (Verdict.PERMANENT_BLOCK, "block")
            ):
                for direction in ("outbound", "inbound"):
                    flow = s.flow("tcp")
                    s.establish(flow, verdict, direction)
                    for ihl in (6, 10, 15):
                        with self.subTest(verdict=verdict.name, direction=direction, ihl=ihl):
                            packet = build(flow, direction, b"x", ip={"options": ipv4_options((ihl - 5) * 4)})
                            outcome = s.classify(packet, direction)
                            self.assertEqual(
                                outcome_name(outcome), expected, "the cached verdict was not applied"
                            )
                    self.assertEqual(s.sim.drain_injected(), [])

    def test_options_are_counted(self):
        """The connection counters count whole IP packets, options included (nb.get_data_length
        after the inbound retreat)."""
        with loaded(self) as s:
            flow = s.flow("tcp")
            s.establish(flow, Verdict.PERMANENT_ACCEPT)
            sent = [build(flow, "outbound", b"a" * 100, ip={"options": ipv4_options(40)}),
                    build(flow, "outbound", b"b" * 10, ip={"options": ipv4_options(8)})]
            received = [build(flow, "inbound", b"c" * 50, ip={"options": ipv4_options(4)})]
            for packet in sent:
                s.classify(packet, "outbound")
            for packet in received:
                s.classify(packet, "inbound")
            end = s.end(flow)
            self.assertEqual(
                (end.tx_packets, end.tx_bytes), (2, sum(map(len, sent))), "outbound bytes miscounted"
            )
            self.assertEqual(
                (end.rx_packets, end.rx_bytes), (1, sum(map(len, received))), "inbound bytes miscounted"
            )

    def test_igmp_report_with_router_alert(self):
        """IGMPv3 membership reports (what Windows sends joining a multicast group: mDNS, SSDP) go
        to 224.0.0.22 with TTL 1 and a Router Alert option, so IHL 6. IGMP has no connection: every
        packet goes to the agent, keyed by addresses only. Inbound, a router's IGMP query to
        224.0.0.1 has the same shape."""
        with loaded(self) as s:
            report = ipv4(LOCAL4, "224.0.0.22", IGMP, igmpv3_report(["224.0.0.251", "239.255.255.250"]),
                          options=ROUTER_ALERT_V4, ttl=1)
            s.expect_held(report, "outbound", Flow("igmp", LOCAL4, 0, "224.0.0.22", 0))
            query = ipv4("10.0.0.1", "224.0.0.1", IGMP, igmp_query(), options=ROUTER_ALERT_V4, ttl=1)
            s.expect_held(query, "inbound", Flow("igmp", "224.0.0.1", 0, "10.0.0.1", 0))


# ==== IPv6 extension headers ==============================================================


class Ipv6ExtensionHeaderTests(unittest.TestCase):
    """IPv6 packets with extension headers between the fixed header and the transport header:
    Hop-by-Hop (MLD's Router Alert, jumbograms), Routing (SRv6 segment routing headers), Fragment,
    Destination Options. packet_util.rs `get_key_from_nb_v6` walks any chain that fits in
    MAX_IPV6_EXT_CHAIN_LEN (1024) bytes; a packet it cannot key is blocked. Inbound WFP reports the
    fixed header and the chain as the IP header size."""

    CHAINS = {
        "hop-by-hop": [hop_by_hop()],
        "destination options": [dest_opts(b"\x1e\x02\x00\x00")],
        "routing (SRH, 2 segments)": [srh(["2001:db8:1::1", "2001:db8:2::1"])],
        "hop-by-hop + destination options": [hop_by_hop(), dest_opts()],
        "four": [hop_by_hop(), dest_opts(), srh(["2001:db8:1::1"]), dest_opts()],
        "256-byte destination options": [dest_opts(total=256)],
    }

    def test_outbound_chains(self):
        """Outbound TCP and UDP behind each chain the driver supports: keyed by the transport ports
        past the chain, held, and the agent and the injected copy get the packet unchanged (the
        driver's checksum pass looks at the fixed header's Next Header only, so it leaves these
        alone)."""
        with loaded(self) as s:
            for protocol in ("tcp", "udp"):
                flow = s.flow(protocol, v6=True)
                s.establish(flow)
                for name, chain in self.CHAINS.items():
                    with self.subTest(protocol=protocol, chain=name):
                        packet = build(flow, "outbound", b"behind " + name.encode(), ip={"ext": chain})
                        s.expect_held(packet, "outbound", flow, note=name)

    def test_inbound_chains(self):
        """Inbound TCP and UDP behind each chain, indicated at the transport header with the IP
        header size covering the chain: retreated to the fixed header, keyed, held, delivered
        whole."""
        with loaded(self) as s:
            for protocol in ("tcp", "udp"):
                flow = s.flow(protocol, v6=True)
                s.establish(flow, direction="inbound")
                for name, chain in self.CHAINS.items():
                    with self.subTest(protocol=protocol, chain=name):
                        packet = build(flow, "inbound", b"behind " + name.encode(), ip={"ext": chain})
                        self.assertEqual(ip_header_len(packet), 40 + sum(map(len, chain)))
                        s.expect_held(packet, "inbound", flow, note=name)

    def test_mld_report_behind_hop_by_hop(self):
        """MLDv2 reports (Windows joining ff02::fb for mDNS, ff02::c for SSDP) are ICMPv6 type 143
        to ff02::16 behind a Hop-by-Hop header with a Router Alert, hop limit 1, from the link-local
        address. The walk must find ICMPv6 behind the Hop-by-Hop header; the packet goes to the
        agent as connectionless ICMPv6, both ways."""
        with loaded(self) as s:
            src, dst = "fe80::5", "ff02::16"
            record = bytes([4, 0, 0, 0]) + bytes.fromhex("ff0200000000000000000000000000fb")
            mld = icmpv6(src, dst, 143, 0, b"\x00\x00\x00\x01" + record)
            packet = ipv6(src, dst, ICMPV6, mld, ext=[hop_by_hop()], hop_limit=1)
            s.expect_held(packet, "outbound", Flow("icmpv6", src, 0, dst, 0), note="MLDv2 report")
            query = ipv6("fe80::1", "ff02::1", ICMPV6, icmpv6("fe80::1", "ff02::1", 130, 0, bytes(24)),
                         ext=[hop_by_hop()], hop_limit=1)
            s.expect_held(query, "inbound", Flow("icmpv6", "ff02::1", 0, "fe80::1", 0), note="MLD query")

    def test_ext_headers_are_counted(self):
        """The counters count the whole packet, extension headers included."""
        with loaded(self) as s:
            flow = s.flow("udp", v6=True)
            s.establish(flow, Verdict.PERMANENT_ACCEPT)
            sent = build(flow, "outbound", b"x" * 64, ip={"ext": [hop_by_hop(), dest_opts(total=64)]})
            received = build(flow, "inbound", b"y" * 32, ip={"ext": [srh(["2001:db8::9"] * 3)]})
            self.assertEqual(outcome_name(s.classify(sent, "outbound")), "permit")
            self.assertEqual(outcome_name(s.classify(received, "inbound")), "permit")
            end = s.end(flow)
            self.assertEqual((end.tx_packets, end.tx_bytes, end.rx_packets, end.rx_bytes),
                             (1, len(sent), 1, len(received)))

    # ZF-03 (docs/sim-findings.md), fixed
    def test_more_ext_headers_than_the_limit_are_blocked_with_their_flow(self):
        """A TCP packet behind five extension headers. RFC 8200 bounds neither the count nor (below
        2048 bytes) the size, and tcpip.sys accepts such packets. The walk used to stop after four
        and key the packet by the fifth header's number (60) with ports 0, so a PERMANENT_BLOCK was
        not applied and the agent was asked about a "protocol 60" flow. The packet is matched to
        its flow (the walk is bounded by bytes, not headers) and blocked; never decided as another
        flow."""
        with loaded(self) as s:
            five = [hop_by_hop(), dest_opts(), srh(["2001:db8:1::1"]), dest_opts(), dest_opts()]
            for direction in ("outbound", "inbound"):
                with self.subTest(direction=direction):
                    flow = s.flow("tcp", v6=True)
                    s.establish(flow, Verdict.PERMANENT_BLOCK, direction)
                    packet = build(flow, direction, b"five headers", ip={"ext": five})
                    outcome = s.classify(packet, direction)
                    asked = [e for e in drain_events(s.sim, quiet=0.1) if is_packet_event(e)]
                    self.assertEqual([e.flow for e in asked], [], "the agent was asked about another flow")
                    self.assertEqual(
                        outcome_name(outcome), "block", "a blocked flow's packet was not blocked"
                    )

    # ZF-02 (docs/sim-findings.md), fixed
    def test_long_ext_header_is_keyed_to_its_flow(self):
        """A valid extension header longer than 256 bytes: an SRv6 segment routing header with 16
        segments is 264 bytes, a Destination Options header may be up to 2048. The walk used to cap
        each header at 256 bytes, error, and `ip_packet_layer` returned with no action set (WFP
        then falls through to the next filter, normally a permit). The packet is keyed to its flow
        (the chain fits in MAX_IPV6_EXT_CHAIN_LEN) and blocked."""
        with loaded(self) as s:
            sixteen = [srh([f"2001:db8::{i:x}" for i in range(1, 17)])]
            for chain_name, chain in (("SRH with 16 segments", sixteen),
                                      ("264-byte destination options", [dest_opts(total=264)])):
                for direction in ("outbound", "inbound"):
                    with self.subTest(chain=chain_name, direction=direction):
                        flow = s.flow("tcp", v6=True)
                        s.establish(flow, Verdict.PERMANENT_BLOCK, direction)
                        packet = build(flow, direction, b"long header", ip={"ext": chain})
                        outcome = s.classify(packet, direction)
                        self.assertEqual(outcome_name(outcome), "block",
                                         f"{chain_name}: a blocked flow's packet got {outcome_name(outcome)}")

    # ZF-25 (docs/sim-findings.md)
    def test_ah_wrapped_tcp_is_decided_per_packet(self):
        """IPsec transport mode with AH (51): TCP behind an Authentication Header. The walk does not
        treat AH as an extension header, so the packet is keyed as protocol 51 with ports 0 and,
        like any protocol other than TCP / UDP, sent to the agent packet by packet. This documents
        the current behaviour; whether AH should be walked (its length is in 4-byte units) is a
        decision to make. Inbound the IP packet layer sees AH before IPsec processing."""
        with loaded(self) as s:
            src, dst = LOCAL6, REMOTE6
            segment = tcp(src, dst, 50000, 443, b"inside AH")
            packet = ipv6(src, dst, TCP, segment, ext=[ah_header()])
            s.expect_held(packet, "outbound", Flow(AH, src, 0, dst, 0), note="AH + TCP")

    # ZF-10 (docs/sim-findings.md), fixed
    def test_fragment_header_reserved_byte_is_ignored(self):
        """The Fragment header is always 8 bytes; its second byte is reserved, "ignored on
        reception" (RFC 8200 4.5). The walk used to take every extension header's length from its
        second byte, so a non-zero reserved byte made the Fragment header look longer and the ports
        were read from the payload (and a reserved byte of 32 or more made the walk error and the
        packet pass with no action). The packet is keyed to its flow and held like any other."""
        with loaded(self) as s:
            flow = s.flow("udp", v6=True)
            s.establish(flow)
            packet = build(
                flow, "outbound", b"atomic fragment", ip={"ext": [fragment_header(0, False, reserved=1)]}
            )
            s.expect_held(packet, "outbound", flow, note="Fragment header with reserved byte 1")


    # ZF-02 (docs/sim-findings.md), fixed
    def test_first_fragment_without_the_transport_header(self):
        """An IPv6 first fragment that ends inside the extension-header chain, its transport header
        in the second fragment. RFC 7112 forbids sending it, but it is the classic way to slip past
        a filter, and tcpip.sys reassembles it. `get_key_from_nb_v6` cannot read the ports and
        errors; `ip_packet_layer` used to return with no action set, so a PERMANENT_BLOCK flow's
        packet went through in two pieces. A first fragment that cannot be keyed is blocked."""
        with loaded(self) as s:
            for direction in ("outbound", "inbound"):
                with self.subTest(direction=direction):
                    flow = s.flow("tcp", v6=True)
                    s.establish(flow, Verdict.PERMANENT_BLOCK, direction)
                    src, dst, sport, dport = ends(flow, direction)
                    options = dest_opts(total=16)
                    # The unfragmentable part, the Fragment header, then the fragmentable part: a
                    # Destination Options header and the TCP segment. Cut after the options header.
                    fragmentable = bytes([TCP]) + options.rest + tcp(src, dst, sport, dport, b"split")
                    first = ipv6(
                        src, dst, DEST_OPTS, fragmentable[:16], ext=[fragment_header(0, True, 0x99)]
                    )
                    later = ipv6(
                        src, dst, DEST_OPTS, fragmentable[16:], ext=[fragment_header(16, False, 0x99)]
                    )
                    outcome = s.classify(first, direction)
                    self.assertIn(outcome_name(outcome), ("block", "absorb"),
                                  "a first fragment that cannot be keyed must not be let through")
                    s.classify(later, direction)


# ==== Fragments ==========================================================================


def split_v4(flow: Flow, direction: str, payload: bytes, at: int):
    """The IPv4 fragments of one `flow` packet carrying `payload`, cut `at` bytes into the transport
    segment: (first, later). The first keeps the transport header; the later has none."""
    src, dst, sport, dport = ends(flow, direction)
    segment = (tcp if flow.protocol == TCP else udp)(src, dst, sport, dport, payload)
    first = ipv4(src, dst, flow.protocol, segment[:at], mf=True, ident=0x4242)
    later = ipv4(src, dst, flow.protocol, segment[at:], frag_offset=at, ident=0x4242)
    return first, later


def split_v6(flow: Flow, direction: str, payload: bytes, at: int):
    """IPv6 counterpart of `split_v4`: the fragments carry a Fragment header."""
    src, dst, sport, dport = ends(flow, direction)
    segment = (tcp if flow.protocol == TCP else udp)(src, dst, sport, dport, payload)
    first = ipv6(src, dst, flow.protocol, segment[:at], ext=[fragment_header(0, True, 0x77)])
    later = ipv6(src, dst, flow.protocol, segment[at:], ext=[fragment_header(at, False, 0x77)])
    return first, later


class FragmentTests(unittest.TestCase):
    """Fragmented datagrams. Inbound, the IP packet layer sits before reassembly, so each fragment
    is classified on its own: large DNS / EDNS0 responses, QUIC or games over IPv4 without DF,
    IPsec / GRE tunnels, IPv6 senders fragmenting at the source. Only the first fragment carries
    the transport header; packet_util.rs keys it normally and returns `Ok(None)` for a later one,
    which packet_callouts.rs permits (the first fragment decides: without it there is no
    reassembly)."""

    def test_first_fragment_is_keyed_and_held(self):
        """A first UDP fragment (MF set, offset 0) is keyed by its UDP ports, held, and handed back
        unchanged. Its UDP length / checksum describe the whole datagram, so the checksum pass must
        leave them alone (smoltcp's length check skips it)."""
        with loaded(self) as s:
            for v6, split in ((False, split_v4), (True, split_v6)):
                for direction in ("outbound", "inbound"):
                    with self.subTest(v6=v6, direction=direction):
                        flow = s.flow("udp", v6=v6)
                        s.establish(flow, direction=direction)
                        first, _ = split(flow, direction, bytes(range(256)) * 8, 1480 - (48 if v6 else 0))
                        s.expect_held(first, direction, flow, note="first fragment")

    def test_later_fragments_pass(self):
        """A later fragment (offset > 0) has no ports: it is permitted in place, whatever the flow's
        state -- held, blocked, or unknown -- with nothing sent to the agent. Its first fragment is
        what gets decided."""
        with loaded(self) as s:
            for v6, split in ((False, split_v4), (True, split_v6)):
                for verdict in (Verdict.ACCEPT, Verdict.PERMANENT_BLOCK, None):
                    for direction in ("outbound", "inbound"):
                        with self.subTest(v6=v6, verdict=verdict, direction=direction):
                            flow = s.flow("udp", v6=v6)
                            if verdict is not None:
                                s.establish(flow, verdict, direction)
                            _, later = split(flow, direction, b"z" * 3000, 1480 - (48 if v6 else 0))
                            s.expect_passed(later, direction, note="later fragment")

    def test_blocked_flow_first_fragment_is_blocked(self):
        """The first fragment of a PERMANENT_BLOCK flow is blocked (and the later ones then pass to
        die in reassembly)."""
        with loaded(self) as s:
            for v6, split in ((False, split_v4), (True, split_v6)):
                for direction in ("outbound", "inbound"):
                    with self.subTest(v6=v6, direction=direction):
                        flow = s.flow("udp", v6=v6)
                        s.establish(flow, Verdict.PERMANENT_BLOCK, direction)
                        first, _ = split(flow, direction, b"q" * 2000, 1232)
                        self.assertEqual(outcome_name(s.classify(first, direction)), "block")

    def test_atomic_fragment(self):
        """An IPv6 atomic fragment (Fragment header, offset 0, M clear; RFC 6946) is a whole packet
        behind a Fragment header: keyed and handled like one."""
        with loaded(self) as s:
            flow = s.flow("udp", v6=True)
            s.establish(flow)
            packet = build(flow, "outbound", b"atomic", ip={"ext": [fragment_header(0, False)]})
            s.expect_held(packet, "outbound", flow, note="atomic fragment")

    # ZF-24 (docs/sim-findings.md)
    def test_only_first_fragment_is_counted(self):
        """Documents a counter gap: later fragments are not keyed, so they are not counted either;
        a fragmented datagram counts as one packet of the first fragment's size. Fixing it needs
        reassembly state the driver does not keep; this test pins the current numbers."""
        with loaded(self) as s:
            flow = s.flow("udp")
            s.establish(flow, Verdict.PERMANENT_ACCEPT)
            first, later = split_v4(flow, "outbound", b"w" * 3000, 1480)
            s.classify(first, "outbound")
            s.classify(later, "outbound")
            end = s.end(flow)
            self.assertEqual((end.tx_packets, end.tx_bytes), (1, len(first)))

    # ZF-09 (docs/sim-findings.md), fixed
    def test_tcp_first_fragment_keeps_its_checksum(self):
        """An IPv4 first fragment of a TCP segment (TCP over a path without DF -- a VPN or GRE
        tunnel, or an attacker). Its TCP checksum covers the whole segment, which only exists after
        reassembly. `recalc_header_checksums` used to recompute it over the fragment alone, so the
        reassembled segment failed its checksum and the connection stalled after the agent accepted
        it. A fragment's transport bytes are left alone: it is injected unchanged."""
        with loaded(self) as s:
            for direction in ("outbound", "inbound"):
                with self.subTest(direction=direction):
                    flow = s.flow("tcp")
                    s.establish(flow, direction=direction)
                    first, _ = split_v4(flow, direction, b"t" * 3000, 1480)
                    s.expect_held(first, direction, flow, note="TCP first fragment")


# ==== Net buffer chains =====================================================================


class NetBufferChainTests(unittest.TestCase):
    """A classify can carry a chain of net buffer lists, and a list a chain of net buffers, each an
    independent packet with its own data offset and length: TCP segments of one send batched by the
    stack (outbound), receive indications batched by the miniport (inbound). packet_callouts.rs
    walks both chains; everything below is per net buffer. The mock models a list's net buffers as
    a `next_nb` chain (the "Packet shapes" option in mock/wdk)."""

    def test_outbound_list_of_several_packets(self):
        """One outbound list of three UDP datagrams of a connection decided packet by packet: three
        questions in order, three byte-identical injects in order, three packets counted."""
        with loaded(self) as s:
            flow = s.flow("udp")
            s.establish(flow)
            packets = [build(flow, "outbound", bytes([i]) * (100 * i + 1)) for i in range(1, 4)]
            outcome = s.classify(packets, "outbound")
            self.assertTrue(outcome.absorb, "the list must be absorbed: its packets are held")
            asked = [e for e in drain_events(s.sim, quiet=0.2) if is_packet_event(e)]
            self.assertEqual([e.payload for e in asked], packets, "every packet, in order, goes to the agent")
            injected = wait_injected(s.sim, 3, settle=0.1)
            self.assertEqual(
                [i.data for i in injected], packets, "every packet, in order, is injected unchanged"
            )
            end = s.end(flow)
            self.assertEqual((end.tx_packets, end.tx_bytes), (3, sum(map(len, packets))))

    def test_inbound_list_of_several_packets(self):
        """One inbound list of three TCP segments, each at its transport header behind its own
        headroom: each is retreated (and advanced back) on its own, keyed, held and injected
        whole."""
        with loaded(self) as s:
            flow = s.flow("tcp")
            s.establish(flow, direction="inbound")
            packets = [
                build(flow, "inbound", b"seg%d" % i * 50, transport={"seq": 1000 + 150 * i}) for i in range(3)
            ]
            outcome = s.classify(packets, "inbound", headroom=bytes(14))
            self.assertTrue(outcome.absorb)
            asked = [e for e in drain_events(s.sim, quiet=0.2) if is_packet_event(e)]
            self.assertEqual([(e.flow, e.payload) for e in asked], [(flow, p) for p in packets])
            injected = wait_injected(s.sim, 3, settle=0.1)
            self.assertEqual([(i.inbound, i.data) for i in injected], [(True, p) for p in packets])
            end = s.end(flow)
            # Plus the accepted SYN, counted at ALE.
            syn = build(flow, "inbound", b"")
            self.assertEqual((end.rx_packets, end.rx_bytes), (4, len(syn) + sum(map(len, packets))))

    def test_chain_of_lists_of_several_packets(self):
        """Two lists of two packets each, IPv4 and IPv6, both directions: all four packets are
        classified and injected, not only each list's head or the first list."""
        with loaded(self) as s:
            for v6 in (False, True):
                for direction in ("outbound", "inbound"):
                    with self.subTest(v6=v6, direction=direction):
                        flow = s.flow("tcp", v6=v6)
                        s.establish(flow, direction=direction)
                        packets = [build(flow, direction, b"p%d" % i * (i + 1)) for i in range(4)]
                        s.classify([packets[:2], packets[2:]], direction)
                        asked = [e for e in drain_events(s.sim, quiet=0.2) if is_packet_event(e)]
                        self.assertEqual([e.payload for e in asked], packets)
                        self.assertEqual([i.data for i in wait_injected(s.sim, 4, settle=0.1)], packets)

    def test_permanent_verdicts_cover_the_whole_list(self):
        """A list of a decided connection: permitted or blocked as a whole, every packet counted."""
        with loaded(self) as s:
            for verdict, expected in (
                (Verdict.PERMANENT_ACCEPT, "permit"), (Verdict.PERMANENT_BLOCK, "block")
            ):
                with self.subTest(verdict=verdict.name):
                    flow = s.flow("udp")
                    s.establish(flow, verdict)
                    packets = [build(flow, "outbound", b"x" * n) for n in (1, 500, 1472)]
                    self.assertEqual(
                        outcome_name(s.classify([packets[:1], packets[1:]], "outbound")), expected
                    )
                    end = s.end(flow)
                    self.assertEqual((end.tx_packets, end.tx_bytes), (3, sum(map(len, packets))))

    def test_list_of_connectionless_packets(self):
        """Three ICMP echo requests in one list (ping -l with a burst): each is a question of its
        own, each injected."""
        with loaded(self) as s:
            packets = [
                ipv4(LOCAL4, "10.0.0.1", ICMP, icmp(8, 0, struct_echo(1, i, b"abcdefgh"))) for i in range(3)
            ]
            self.assertTrue(s.classify(packets, "outbound").absorb)
            asked = [e for e in drain_events(s.sim, quiet=0.2) if is_packet_event(e)]
            self.assertEqual([e.payload for e in asked], packets)
            self.assertEqual(len({e.id for e in asked}), 3)
            self.assertEqual([i.data for i in wait_injected(s.sim, 3, settle=0.1)], packets)

    # ZF-08 (docs/sim-findings.md), fixed
    def test_fragments_of_a_held_flow_in_one_list(self):
        """One classify carrying the first and then a later fragment of an undecided flow's
        datagram. `ip_packet_layer` used to set the action per net buffer, "the last one wins": the
        ABSORB flag of the held first fragment stayed, so WFP swallowed the whole list and the later
        fragment, never copied, was gone. The action is now set once, after the walk: the list is
        absorbed, and the later fragment, let through after the held one, is copied and
        injected."""
        with loaded(self) as s:
            flow = s.flow("udp")
            s.establish(flow)
            first, later = split_v4(flow, "outbound", b"f" * 2000, 1480)
            s.classify([first, later], "outbound")
            injected = wait_injected(s.sim, 2, settle=0.1)
            self.assertCountEqual([i.data for i in injected], [first, later],
                                  "both fragments must reach the wire once accepted")

    # ZF-08 (docs/sim-findings.md)
    def test_later_fragment_ahead_of_a_held_first_one_is_dropped(self):
        """Pins a simplification: a packet let through *before* a held packet in the same classify
        is dropped with the absorbed list, not copied. Here a later fragment comes ahead of its
        held first fragment, so the datagram is lost (fails closed). Neither this order nor a
        verdict changing mid-list is documented at the IP packet layer; injecting those packets
        would need a second walk over the list."""
        with loaded(self) as s:
            flow = s.flow("udp")
            s.establish(flow)
            first, later = split_v4(flow, "outbound", b"f" * 2000, 1480)
            self.assertTrue(s.classify([later, first], "outbound").absorb)
            injected = wait_injected(s.sim, 1, settle=0.2)
            self.assertEqual([i.data for i in injected], [first], "only the held first fragment goes out")

    # ZF-01 (docs/sim-findings.md), fixed
    def test_fragments_of_a_blocked_flow_in_one_list(self):
        """The first fragment of a PERMANENT_BLOCK flow followed, in the same classify, by a later
        fragment. The later fragment's permit used to overwrite the block, so the classify returned
        PERMIT and the blocked first fragment went out with the list. The strictest action now
        wins: the list is blocked."""
        with loaded(self) as s:
            flow = s.flow("udp")
            s.establish(flow, Verdict.PERMANENT_BLOCK)
            first, later = split_v4(flow, "outbound", b"b" * 2000, 1480)
            for packets in ([first, later], [later, first]):
                outcome = s.classify(packets, "outbound")
                self.assertEqual(
                    outcome_name(outcome), "block", "a blocked flow's first fragment must not go out"
                )


def struct_echo(ident: int, seq: int, data: bytes) -> bytes:
    """The body of an ICMP / ICMPv6 echo message: identifier, sequence number, data."""
    return ident.to_bytes(2, "big") + seq.to_bytes(2, "big") + data


# ==== Sizes ================================================================================


class SizeTests(unittest.TestCase):
    """The size extremes: an empty segment (a pure ACK, an empty UDP datagram), one byte (a TCP
    keepalive probe), a full 1500-byte Ethernet MTU, a 9000-byte jumbo frame, and the largest IPv4
    (65535) and IPv6 (65535-byte payload, 65575 in all) datagrams -- what the IP packet layer sees
    for large UDP sends before fragmentation and for LSO / GSO sends."""

    @staticmethod
    def payload_for(flow: Flow, total: int) -> bytes:
        """The payload that makes a packet of `flow` `total` bytes long."""
        header = (40 if flow.is_v6 else 20) + (20 if flow.protocol == TCP else 8)
        return bytes((i * 7 + 3) & 0xFF for i in range(total - header))

    def check_sizes(self, sizes, *, v6_sizes=None, payload_sizes=False):
        """Every size in `sizes` (`v6_sizes` for IPv6), TCP and UDP, both ways: total packet sizes,
        or payload sizes with `payload_sizes`."""
        with loaded(self) as s:
            for v6 in (False, True):
                for protocol in ("tcp", "udp"):
                    for direction in ("outbound", "inbound"):
                        flow = s.flow(protocol, v6=v6)
                        s.establish(flow, direction=direction)
                        for size in (v6_sizes or sizes) if v6 else sizes:
                            with self.subTest(v6=v6, protocol=protocol, direction=direction, size=size):
                                if payload_sizes:
                                    payload = bytes(range(size))
                                else:
                                    payload = self.payload_for(flow, size)
                                packet = build(flow, direction, payload)
                                if not payload_sizes:
                                    self.assertEqual(len(packet), size)
                                s.expect_held(packet, direction, flow, note=f"size {size}")

    def test_empty_and_one_byte(self):
        """No payload (a pure ACK, an empty UDP datagram: the bare headers) and one byte (a TCP
        keepalive probe)."""
        self.check_sizes([0, 1], payload_sizes=True)

    def test_mtu_and_jumbo(self):
        """1500 (Ethernet MTU) and 9000 (jumbo frame) bytes in all."""
        self.check_sizes([1500, 9000])

    def test_largest_datagrams(self):
        """The largest IPv4 packet (65535) and IPv6 packet (payload 65535, 65575 in all): event
        payload and injected copy whole, nothing truncated at 64 KiB."""
        self.check_sizes([65535], v6_sizes=[65575])

    def test_large_send_offload_segments(self):
        """Large send offload: tcpip.sys hands the IP packet layer one TCP segment of up to 64 KiB
        (LSOv1, the real IPv4 total length) or more (LSOv2, the IPv4 total length / IPv6 payload
        length left 0), and the NIC cuts it into MSS-sized packets. Keyed, held, and the agent and
        the injected copy get every byte. (The copy does not carry the LSO info: see the TODO in
        packet_callouts.rs `clone_packet`; the mock cannot show what the NIC then does.)"""
        with loaded(self) as s:
            for v6 in (False, True):
                flow = s.flow("tcp", v6=v6)
                s.establish(flow)
                src, dst, sport, dport = ends(flow, "outbound")
                lsov1 = build(flow, "outbound", self.payload_for(flow, 65535))
                # LSO seeds the checksum with the pseudo-header sum without the length.
                seed = ~transport_checksum(src, dst, TCP, b"", 0) & 0xFFFF
                segment = tcp(src, dst, sport, dport, bytes(range(256)) * 512, checksum=seed)
                lsov2 = (ipv6(src, dst, TCP, segment, payload_length=0) if v6
                         else ipv4(src, dst, TCP, segment, total_length=0))
                for name, packet in (("LSOv1", lsov1), ("LSOv2", lsov2)):
                    with self.subTest(v6=v6, kind=name, size=len(packet)):
                        s.expect_held(packet, "outbound", flow, note=name)

    def test_largest_datagrams_are_counted(self):
        """The counters add up largest-size packets without truncation."""
        with loaded(self) as s:
            flow = s.flow("udp", v6=True)
            s.establish(flow, Verdict.PERMANENT_ACCEPT)
            packet = build(flow, "outbound", self.payload_for(flow, 65575))
            for _ in range(3):
                s.classify(packet, "outbound")
            end = s.end(flow)
            self.assertEqual((end.tx_packets, end.tx_bytes), (3, 3 * 65575))


# ==== TCP ====================================================================================


class TcpShapeTests(unittest.TestCase):
    """TCP header shapes: SYN / SYN-ACK with options (Windows sends MSS, window scale, SACK-permitted;
    Linux and macOS add timestamps), a data offset up to 15 words, RST and FIN."""

    def test_syn_and_syn_ack_with_options(self):
        """The handshake with options, of a connection decided packet by packet: the SYN out (after
        the ALE connect), the SYN-ACK in, a data segment with timestamps; and the largest TCP header
        (data offset 15, 40 bytes of options). Each keyed by the ports, delivered unchanged."""
        with loaded(self) as s:
            for v6 in (False, True):
                with self.subTest(v6=v6):
                    flow = s.flow("tcp", v6=v6)
                    s.establish(flow)
                    syn = build(flow, "outbound", transport={
                        "flags": SYN, "ack": 0, "window": 64240,
                        "options": tcp_options(mss=1460, window_scale=8, sack_permitted=True)})
                    s.expect_held(syn, "outbound", flow, note="SYN")
                    syn_ack = build(flow, "inbound", transport={
                        "flags": SYN | ACK, "options": tcp_options(mss=1440, sack_permitted=True,
                                                                   timestamps=(7, 1), window_scale=7)})
                    s.expect_held(syn_ack, "inbound", flow, note="SYN-ACK")
                    data = build(flow, "outbound", b"GET / HTTP/1.1\r\n\r\n",
                                 transport={"options": tcp_options(timestamps=(8, 7))})
                    s.expect_held(data, "outbound", flow, note="data with timestamps")
                    widest = build(
                        flow, "inbound", b"x", transport={"options": tcp_options(mss=1400, pad_to=40)}
                    )
                    self.assertEqual(widest[ip_header_len(widest) + 12] >> 4, 15)
                    s.expect_held(widest, "inbound", flow, note="data offset 15")

    def test_rst_and_fin_follow_the_verdict(self):
        """FIN and RST segments are packets of their connection: permitted for PERMANENT_ACCEPT,
        blocked for PERMANENT_BLOCK, both ways -- also after the endpoint closed (the entry stays,
        ended, until the cleanup)."""
        with loaded(self) as s:
            for verdict, expected in (
                (Verdict.PERMANENT_ACCEPT, "permit"), (Verdict.PERMANENT_BLOCK, "block")
            ):
                flow = s.flow("tcp")
                s.establish(flow, verdict)
                for when in ("open", "after close"):
                    if when == "after close":
                        s.end(flow)
                    for direction in ("outbound", "inbound"):
                        for flags in (FIN | ACK, RST, RST | ACK):
                            with self.subTest(
                                verdict=verdict.name, when=when, direction=direction, flags=flags
                            ):
                                packet = build(flow, direction, transport={"flags": flags})
                                self.assertEqual(outcome_name(s.classify(packet, direction)), expected)

    def test_rst_of_a_held_connection_reaches_the_agent(self):
        """A RST (an application abort, or the peer refusing) of a connection decided packet by
        packet is held and handed over like any segment."""
        with loaded(self) as s:
            flow = s.flow("tcp", v6=True)
            s.establish(flow)
            for direction in ("outbound", "inbound"):
                s.expect_held(
                    build(flow, direction, transport={"flags": RST | ACK}), direction, flow, note="RST"
                )

    def test_offloaded_checksum_is_completed(self):
        """With checksum offload, an outbound TCP segment leaves tcpip.sys with only the
        pseudo-header sum in its checksum field; the NIC finishes it. A copy injected without the
        offload info must carry the full checksum, so `recalc_header_checksums` rewrites it: the
        intended rewrite. The agent is shown the driver's copy, so it sees the completed checksum
        too; nothing else changes."""
        with loaded(self) as s:
            flow = s.flow("tcp")
            s.establish(flow)
            src, dst, sport, dport = ends(flow, "outbound")
            body = b"offloaded"
            # The stack seeds the field with the folded pseudo-header sum, not complemented.
            seed = ~transport_checksum(src, dst, TCP, b"", 20 + len(body)) & 0xFFFF
            packet = ipv4(src, dst, TCP, tcp(src, dst, sport, dport, body, checksum=seed))
            HeaderFieldTests.assert_checksum_rewrite(self, s, packet, "outbound", flow, 36, TCP)

    # ZF-22 (docs/sim-findings.md), fixed
    def test_inbound_corrupt_checksum_is_not_repaired(self):
        """An inbound segment whose TCP checksum is wrong -- corrupted on the way, which the
        checksum exists to catch. Unanswered it would be dropped by tcpip.sys. The NIC did not
        verify it (no flags) or found it bad: the driver's copy keeps the checksum as it came, so
        the stack drops the injected copy too instead of delivering corrupted data as valid. (It
        used to be recalculated, inbound as outbound.)"""
        for note, flags in [("not checked", 0), ("failed", RX_TCP_FAILED | RX_IP_SUCCEEDED)]:
            with self.subTest(note), loaded(self) as s:
                flow = s.flow("tcp")
                s.establish(flow, direction="inbound")
                src, dst, sport, dport = ends(flow, "inbound")
                good = tcp(src, dst, sport, dport, b"payload as sent")
                bad_checksum = (int.from_bytes(good[16:18], "big") ^ 0x5A5A) or 1
                packet = ipv4(
                    src, dst, TCP, tcp(src, dst, sport, dport, b"payload as sent", checksum=bad_checksum)
                )
                s.expect_held(packet, "inbound", flow, note=f"corrupt TCP checksum, {note}", rx_checksum=flags)

    def test_inbound_verified_checksum_is_completed(self):
        """An inbound segment whose checksum field is not valid although the NIC verified its data
        and says so (RSC merging segments, a Hyper-V switch between VMs on one host leaving the
        checksum unfilled). The copy loses the receive flags, so the driver writes the checksums
        the NIC verified; otherwise the stack would drop the injected copy."""
        with loaded(self) as s:
            flow = s.flow("tcp")
            s.establish(flow, direction="inbound")
            src, dst, sport, dport = ends(flow, "inbound")
            body = b"coalesced"
            seed = ~transport_checksum(src, dst, TCP, b"", 20 + len(body)) & 0xFFFF
            packet = ipv4(src, dst, TCP, tcp(src, dst, sport, dport, body, checksum=seed))
            HeaderFieldTests.assert_checksum_rewrite(
                self, s, packet, "inbound", flow, 36, TCP, rx_checksum=RX_TCP_SUCCEEDED | RX_IP_SUCCEEDED
            )


# ==== UDP and IP header fields ================================================================


class HeaderFieldTests(unittest.TestCase):
    """Header fields that disagree with the buffer or carry edge values: a zero UDP checksum, a UDP
    or IPv4 length that disagrees with the packet, TTL / hop limit 0."""

    def assert_checksum_rewrite(self, s, packet, direction, flow, at, protocol, **classify_args):
        """`packet` is held; the agent's copy and the injected copy are the same bytes and differ
        from `packet` at most in the checksum at offset `at`, which (for `protocol`) is valid."""
        self.assertTrue(s.classify(packet, direction, **classify_args).absorb, "the packet must be held")
        event = wait_event(s.sim, is_packet_event)
        self.assertIsNotNone(event, "the agent was not asked")
        self.assertEqual(event.flow, flow, "keyed to the wrong flow")
        [copy] = wait_injected(s.sim, 1, settle=0.05)
        self.assertEqual(event.payload, copy.data, "the agent must see the bytes that are injected")
        self.assertEqual(copy.data[:at] + copy.data[at + 2:], packet[:at] + packet[at + 2:],
                         "only the checksum may change")
        if protocol is not None:
            src, dst, _, _ = ends(flow, direction)
            self.assertEqual(
                transport_checksum(src, dst, protocol, copy.data[20:]), 0, "the rewritten checksum is invalid"
            )

    def test_udp_zero_checksum(self):
        """IPv4 UDP with checksum 0 ("none", RFC 768: some DNS servers, tunnels, games). Held and
        keyed. Outbound the copy the driver keeps (`clone_packet`) gets a valid checksum filled in
        by `recalc_header_checksums`, which any receiver accepts -- an intended rewrite; the agent
        is shown that copy, so it sees what will be injected. Inbound, not verified by the NIC, the
        copy is left as it came: 0 is valid for IPv4 UDP."""
        with loaded(self) as s:
            for direction in ("outbound", "inbound"):
                with self.subTest(direction=direction):
                    flow = s.flow("udp")
                    s.establish(flow, direction=direction)
                    src, dst, sport, dport = ends(flow, direction)
                    packet = ipv4(src, dst, UDP, udp(src, dst, sport, dport, b"no checksum", checksum=0))
                    if direction == "outbound":
                        self.assert_checksum_rewrite(s, packet, direction, flow, 26, UDP)
                    else:
                        s.expect_held(packet, direction, flow, note="UDP checksum 0")

    def test_udp_length_field_disagrees(self):
        """A UDP length field shorter than the datagram (trailing bytes) or longer (truncated): the
        key comes from the ports regardless, and the copy the agent sees and the one injected keep
        every byte but possibly the UDP checksum (recomputed over the length the field claims when
        the datagram holds that many bytes)."""
        with loaded(self) as s:
            for name, length in (("short", 12), ("long", 200)):
                with self.subTest(length=name):
                    flow = s.flow("udp")
                    s.establish(flow)
                    src, dst, sport, dport = ends(flow, "outbound")
                    packet = ipv4(
                        src, dst, UDP, udp(src, dst, sport, dport, b"0123456789abcdef", length=length)
                    )
                    self.assert_checksum_rewrite(s, packet, "outbound", flow, 26, None)

    def test_ipv4_total_length_disagrees(self):
        """An IPv4 total length below the buffer (trailing bytes: a short frame's Ethernet padding
        left on the buffer) or above it (a buffer cut short). Keyed by the ports; the agent and the
        injected copy get the buffer as it was, trailing bytes included: nothing cut, nothing read
        past, and no checksum rewritten over bytes the header does not claim."""
        with loaded(self) as s:
            for name in ("padded", "short buffer"):
                for direction in ("outbound", "inbound"):
                    with self.subTest(case=name, direction=direction):
                        flow = s.flow("udp")
                        s.establish(flow, direction=direction)
                        src, dst, sport, dport = ends(flow, direction)
                        body = udp(src, dst, sport, dport, b"tiny")
                        if name == "padded":
                            packet = ipv4(src, dst, UDP, body) + bytes(6)
                        else:
                            packet = ipv4(src, dst, UDP, body, total_length=20 + len(body) + 6)
                        s.expect_held(packet, direction, flow, note=name)

    def test_ttl_and_hop_limit_zero(self):
        """TTL / hop limit 0 (a traceroute probe, a packet that expires at the next hop): the packet
        layer does not care; keyed, held, injected unchanged (the TTL is not touched)."""
        with loaded(self) as s:
            for v6 in (False, True):
                for direction in ("outbound", "inbound"):
                    with self.subTest(v6=v6, direction=direction):
                        flow = s.flow("udp", v6=v6)
                        s.establish(flow, direction=direction)
                        ip = {"hop_limit": 0} if v6 else {"ttl": 0}
                        s.expect_held(
                            build(flow, direction, b"expiring", ip=ip), direction, flow, note="TTL 0"
                        )


# ==== ICMP and other protocols ==================================================================


class IcmpAndOtherProtocolTests(unittest.TestCase):
    """Packets without a connection: ICMP / ICMPv6 (echo, errors that quote another packet's
    header, neighbour discovery), IGMP, GRE, ESP, SCTP and others. packet_callouts.rs treats every
    protocol but TCP and UDP as a temporary verdict: each packet goes to the agent, keyed by the
    addresses with ports 0; packet_util.rs reads no ports for them."""

    ROUTER4, ROUTER6 = "192.0.2.1", "2001:db8:ffff::1"

    def test_echo_request_and_reply(self):
        """ping: echo request out, echo reply in, IPv4 and IPv6."""
        with loaded(self) as s:
            request = ipv4(
                LOCAL4, "1.1.1.1", ICMP, icmp(8, 0, struct_echo(1, 1, b"abcdefghijklmnopqrstuvwabcdefghi"))
            )
            reply = ipv4(
                "1.1.1.1", LOCAL4, ICMP, icmp(0, 0, struct_echo(1, 1, b"abcdefghijklmnopqrstuvwabcdefghi"))
            )
            s.expect_held(request, "outbound", Flow("icmp", LOCAL4, 0, "1.1.1.1", 0), note="echo request")
            s.expect_held(reply, "inbound", Flow("icmp", LOCAL4, 0, "1.1.1.1", 0), note="echo reply")
            request6 = ipv6(
                LOCAL6, REMOTE6, ICMPV6, icmpv6(LOCAL6, REMOTE6, 128, 0, struct_echo(1, 1, b"ping6"))
            )
            reply6 = ipv6(
                REMOTE6, LOCAL6, ICMPV6, icmpv6(REMOTE6, LOCAL6, 129, 0, struct_echo(1, 1, b"ping6"))
            )
            s.expect_held(request6, "outbound", Flow("icmpv6", LOCAL6, 0, REMOTE6, 0), note="echo request v6")
            s.expect_held(reply6, "inbound", Flow("icmpv6", LOCAL6, 0, REMOTE6, 0), note="echo reply v6")

    def test_icmp_errors_quoting_a_packet(self):
        """ICMP errors carry the start of the packet that caused them: port unreachable for a UDP
        probe (traceroute's last hop, a closed DNS port), fragmentation needed (PMTU discovery,
        with the next-hop MTU), time exceeded from a router. The quoted ports belong to another
        flow; the error is keyed by its own addresses (router / peer and local), protocol ICMP,
        ports 0, and delivered whole."""
        with loaded(self) as s:
            probe = ipv4(LOCAL4, REMOTE4, UDP, udp(LOCAL4, REMOTE4, 33434, 53, b"probe"))
            quoted = probe[:28]
            errors = {
                "port unreachable": (REMOTE4, icmp(3, 3, bytes(4) + quoted)),
                "fragmentation needed": (self.ROUTER4, icmp(3, 4, b"\x00\x00\x05\x78" + quoted)),
                "time exceeded": (self.ROUTER4, icmp(11, 0, bytes(4) + quoted)),
            }
            for name, (sender, message) in errors.items():
                with self.subTest(error=name):
                    packet = ipv4(sender, LOCAL4, ICMP, message)
                    s.expect_held(packet, "inbound", Flow("icmp", LOCAL4, 0, sender, 0), note=name)

    def test_icmpv6_packet_too_big(self):
        """ICMPv6 Packet Too Big (PMTU discovery over IPv6, where routers never fragment): as much
        of the offending packet as fits the 1280-byte minimum MTU, so the error itself is 1280
        bytes. Keyed by the router's address, delivered whole."""
        with loaded(self) as s:
            big = ipv6(LOCAL6, REMOTE6, TCP, tcp(LOCAL6, REMOTE6, 50123, 443, bytes(1400)))
            message = icmpv6(self.ROUTER6, LOCAL6, 2, 0, (1280).to_bytes(4, "big") + big[:1280 - 48])
            packet = ipv6(self.ROUTER6, LOCAL6, ICMPV6, message)
            self.assertEqual(len(packet), 1280)
            s.expect_held(
                packet, "inbound", Flow("icmpv6", LOCAL6, 0, self.ROUTER6, 0), note="packet too big"
            )

    def test_neighbour_discovery(self):
        """Neighbour solicitation to the solicited-node multicast address and router advertisement
        to all-nodes, both with hop limit 255 from link-local addresses."""
        with loaded(self) as s:
            target = bytes.fromhex("20010db8000000000000000000000005")
            ns = ipv6("fe80::1", "ff02::1:ff00:5", ICMPV6,
                      icmpv6("fe80::1", "ff02::1:ff00:5", 135, 0, bytes(4) + target), hop_limit=255)
            s.expect_held(ns, "inbound", Flow("icmpv6", "ff02::1:ff00:5", 0, "fe80::1", 0), note="NS")
            ra = ipv6(
                "fe80::1", "ff02::1", ICMPV6, icmpv6("fe80::1", "ff02::1", 134, 0, bytes(12)), hop_limit=255
            )
            s.expect_held(ra, "inbound", Flow("icmpv6", "ff02::1", 0, "fe80::1", 0), note="RA")

    def test_other_protocols(self):
        """GRE (PPTP, tunnels), ESP (IPsec), SCTP (has ports, which the driver does not read), AH,
        protocol 255, IPv6 No Next Header (59): held per packet, keyed by protocol and addresses
        with ports 0, delivered whole."""
        inner = ipv4("172.16.0.1", "172.16.0.2", ICMP, icmp(8, 0, struct_echo(9, 9, b"in tunnel")))
        bodies = {
            GRE: b"\x00\x00\x08\x00" + inner,
            ESP: (0x1001).to_bytes(4, "big") + (1).to_bytes(4, "big") + bytes(range(48)),
            SCTP: (5000).to_bytes(2, "big") + (5001).to_bytes(2, "big") + bytes(8) + bytes(16),
            AH: bytes(24),
            255: b"experimental",
        }
        with loaded(self) as s:
            for protocol, body in bodies.items():
                for direction in ("outbound", "inbound"):
                    with self.subTest(protocol=protocol, direction=direction):
                        src, dst = (LOCAL4, REMOTE4) if direction == "outbound" else (REMOTE4, LOCAL4)
                        s.expect_held(
                            ipv4(src, dst, protocol, body), direction, Flow(protocol, LOCAL4, 0, REMOTE4, 0)
                        )
            empty = ipv6(LOCAL6, REMOTE6, NO_NEXT_HEADER, b"")
            s.expect_held(
                empty, "outbound", Flow(NO_NEXT_HEADER, LOCAL6, 0, REMOTE6, 0), note="no next header"
            )

    def test_blocked_connectionless_packet_is_dropped(self):
        """A BLOCK answer for a held ICMP error or GRE packet: nothing is injected."""
        flows = {
            Flow("icmp", LOCAL4, 0, REMOTE4, 0): Verdict.BLOCK, Flow(GRE, LOCAL4, 0, REMOTE4, 0):
            Verdict.BLOCK
        }
        with loaded(self, flows) as s:
            for packet, direction in ((ipv4(REMOTE4, LOCAL4, ICMP, icmp(3, 3, bytes(32))), "inbound"),
                                      (ipv4(LOCAL4, REMOTE4, GRE, bytes(24)), "outbound")):
                self.assertTrue(s.classify(packet, direction).absorb)
                self.assertTrue(
                    wait_for(lambda: s.sim.packet_cache_len == 0), "the BLOCK answer did not land"
                )
                self.assertEqual(wait_injected(s.sim, 0, settle=0.1), [], "a blocked packet was injected")


# ==== Addresses =============================================================================


class AddressTests(unittest.TestCase):
    """Loopback, link-local, multicast and broadcast addresses. The key is built the same way for
    all of them; the inject path differs for loopback (`Key::is_loopback`, on the local address)."""

    def test_loopback(self):
        """127.0.0.1, another 127/8 address and ::1, TCP both ways (a local web server, a dev proxy):
        held, keyed, injected with the loopback flag."""
        with loaded(self) as s:
            for local, remote in (("127.0.0.1", "127.0.0.1"), ("127.5.5.5", "127.5.5.5"), ("::1", "::1")):
                flow = Flow("tcp", local, next(_ports), remote, 8080)
                s.establish(flow)
                for direction in ("outbound", "inbound"):
                    with self.subTest(local=local, direction=direction):
                        _, copy = s.expect_held(
                            build(flow, direction, b"local"), direction, flow, note="loopback"
                        )
                        self.assertTrue(copy.loopback, "a loopback packet must be injected as loopback")

    def test_link_local(self):
        """169.254/16 (APIPA) and fe80::/10 (printers, casting, LLMNR peers): ordinary flows, not
        loopback."""
        with loaded(self) as s:
            for local, remote in (("169.254.10.5", "169.254.10.1"), ("fe80::5", "fe80::1")):
                flow = Flow("udp", local, next(_ports), remote, 5355)
                s.establish(flow)
                for direction in ("outbound", "inbound"):
                    with self.subTest(local=local, direction=direction):
                        _, copy = s.expect_held(
                            build(flow, direction, b"llmnr"), direction, flow, note="link-local"
                        )
                        self.assertFalse(copy.loopback)

    def test_multicast(self):
        """mDNS (224.0.0.251:5353, ff02::fb), SSDP (239.255.255.250:1900): the query out after the
        ALE connect to the group; a datagram to the group in, keyed with the group as the local
        address, after the ALE accept of the same."""
        with loaded(self) as s:
            for local, group, port in ((LOCAL4, "224.0.0.251", 5353), (LOCAL4, "239.255.255.250", 1900),
                                       ("fe80::5", "ff02::fb", 5353)):
                with self.subTest(group=group):
                    out = Flow("udp", local, port, group, port)
                    s.establish(out)
                    s.expect_held(build(out, "outbound", b"query"), "outbound", out, note="to a group")
                    peer = "10.0.0.7" if ":" not in group else "fe80::7"
                    into = Flow("udp", group, port, peer, port)
                    s.establish(into, direction="inbound")
                    s.expect_held(build(into, "inbound", b"announce"), "inbound", into, note="from a group")

    def test_broadcast(self):
        """DHCP: the discover from 0.0.0.0:68 to 255.255.255.255:67, the offer back to
        255.255.255.255:68; NetBIOS name service to the subnet broadcast 10.0.0.255:137."""
        with loaded(self) as s:
            discover = Flow("udp", "0.0.0.0", 68, "255.255.255.255", 67)
            s.establish(discover)
            s.expect_held(build(discover, "outbound", bytes(240)), "outbound", discover, note="DHCP discover")
            offer = Flow("udp", "255.255.255.255", 68, "10.0.0.1", 67)
            s.establish(offer, direction="inbound")
            s.expect_held(build(offer, "inbound", bytes(300)), "inbound", offer, note="DHCP offer")
            netbios = Flow("udp", LOCAL4, 137, "10.0.0.255", 137)
            s.establish(netbios)
            s.expect_held(
                build(netbios, "outbound", bytes(50)), "outbound", netbios, note="NetBIOS broadcast"
            )


# ==== Header size metadata ===================================================================


class HeaderSizeMetadataTests(unittest.TestCase):
    """How the inbound callout finds the IP header: the WFP IP header size metadata (packet_callouts.rs,
    `get_ip_header_size`), falling back to the fixed 20 / 40 bytes when it is absent."""

    def test_metadata_absent_without_options(self):
        """Without the metadata a plain header is still found (fixed-size fallback)."""
        with loaded(self) as s:
            for v6 in (False, True):
                with self.subTest(v6=v6):
                    flow = s.flow("udp", v6=v6)
                    s.establish(flow, direction="inbound")
                    s.expect_held(build(flow, "inbound", b"plain"), "inbound", flow, ip_header_size=0)

    def test_unknown_inbound_flows_go_on_to_ale(self):
        """An inbound TCP / UDP packet of no known connection is left for ALE (permitted, no entry
        created) also when it carries IPv4 options or an IPv6 extension chain: the key must come out
        right for the lookup to miss cleanly rather than match a wrong entry."""
        with loaded(self) as s:
            for v6, ip in (
                (False, {"options": ipv4_options(12)}), (True, {"ext": [hop_by_hop(), dest_opts()]})
            ):
                for protocol in ("tcp", "udp"):
                    with self.subTest(v6=v6, protocol=protocol):
                        flow = s.flow(protocol, v6=v6)
                        s.expect_passed(
                            build(flow, "inbound", b"hello", ip=ip), "inbound", note="unknown flow"
                        )
                        self.assertIsNone(
                            s.sim.verdict_for(flow), "the packet layer must not create an entry"
                        )

    def test_retreat_past_the_headroom_fails_closed(self):
        """Metadata larger than the bytes in front of the data offset (an inconsistent indication):
        the retreat fails, and the packet is blocked and absorbed, not parsed shifted."""
        with loaded(self) as s:
            flow = s.flow("udp")
            s.establish(flow, direction="inbound")
            outcome = s.classify(build(flow, "inbound", b"x"), "inbound", ip_header_size=60)
            self.assertTrue(outcome.absorb and outcome.block, outcome_name(outcome))
            self.assertEqual([e for e in drain_events(s.sim, quiet=0.05) if is_packet_event(e)], [])


# ==== Truncations (isolated: a panic would take the test process down) =======================

ISOLATED = textwrap.dedent("""
    import json, sys
    sys.path.insert(0, {tests!r})
    from packet_builder import *
    from zfsim import Flow, Verdict, wait_verdict
    from support import attached

    def policy(event):
        return Verdict.ACCEPT if event.kind == "connection" else None

    shapes = [
        ipv4(
            "10.0.0.5", "1.2.3.4", TCP, tcp("10.0.0.5", "1.2.3.4", 40000, 443, b"x" * 8),
            options=ipv4_options(40)
        ),
        ipv4("10.0.0.5", "1.2.3.4", UDP, udp("10.0.0.5", "1.2.3.4", 40001, 53, b"y" * 8), mf=True),
        ipv6("fd00::5", "fd00::1", TCP, tcp("fd00::5", "fd00::1", 40002, 443, b"z"),
             ext=[hop_by_hop(), dest_opts(total=256), srh(["fd00::9"] * 4), fragment_header(0, True)]),
        ipv6("fd00::5", "fd00::1", UDP, udp("fd00::5", "fd00::1", 40003, 53, b"w"),
             ext=[hop_by_hop(), dest_opts(), dest_opts(), dest_opts(), dest_opts()]),
    ]
    held = 0
    with attached(policy) as (sim, _agent):
        for shape in shapes:
            for cut in range(1, len(shape) + 1):
                packet = shape[:cut]
                for direction in ("outbound", "inbound"):
                    offset = 0
                    if direction == "inbound":
                        offset = min(ip_header_len(packet + bytes(64)), len(packet))
                    v6 = packet[0] >> 4 == 6
                    size = offset if direction == "inbound" else 0
                    outcome, _ = sim.packet_list([[(packet, offset)]], direction, ip_header_size=size, v6=v6)
                    held += outcome.absorb
        flow = Flow("tcp", "10.0.0.5", 41000, "1.2.3.4", 443)
        assert sim.ale_connect(flow, pid=1).absorb
        verdict = wait_verdict(sim, flow)
    print(json.dumps({{"verdict": int(verdict) if verdict else None, "held": held}}))
""")


class TruncationTests(unittest.TestCase):
    def test_every_prefix_of_complex_headers(self):
        """Every prefix of packets with the most complex headers (40 bytes of IPv4 options; an IPv6
        chain of four headers with a 256-byte one; five headers), both directions, at the packet
        layer: tcpip.sys never indicates a cut header, but the parsers must bound every read by the
        buffer. Run in a child process: an out-of-bounds read panics the driver and with it the
        process. The driver must survive and still decide a new connection."""
        script = ISOLATED.format(tests=str(Path(__file__).resolve().parent))
        result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
        self.assertEqual(
            result.returncode, 0, f"the driver died on a truncated header:\n{result.stderr[-3000:]}"
        )
        state = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(
            state["verdict"], int(Verdict.ACCEPT), "the driver stopped deciding after the truncations"
        )


if __name__ == "__main__":
    unittest.main()
