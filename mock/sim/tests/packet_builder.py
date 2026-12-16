"""Byte-exact IP packets for the packet-shape tests (test_packet_shapes.py).

Everything is built by hand with `struct`, checksums included, so a test knows
every byte of what it hands the driver and can demand the same bytes back in the
event payload and the injected copy. Nothing here talks to the driver.

Layers compose bottom-up: build the transport segment for the packet's own
source and destination (`tcp`, `udp`, `icmp`, `icmpv6`), then wrap it in
`ipv4` (with options and fragment fields) or `ipv6` (with an extension-header
chain). `net_buffer` turns a packet into the `(bytes, data_offset)` pair
`Sim.packet_list` takes, positioned the way WFP indicates it.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

TCP, UDP, ICMP, IGMP, ICMPV6 = 6, 17, 1, 2, 58
GRE, ESP, AH, SCTP, NO_NEXT_HEADER = 47, 50, 51, 132, 59
HOP_BY_HOP, ROUTING, FRAGMENT, DEST_OPTS = 0, 43, 44, 60

# TCP flags
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80


def addr(text: str) -> bytes:
    return ipaddress.ip_address(text).packed


def inet_checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def pseudo_header(src: str, dst: str, protocol: int, length: int) -> bytes:
    s, d = addr(src), addr(dst)
    if len(s) == 4:
        return s + d + struct.pack(">BBH", 0, protocol, length)
    return s + d + struct.pack(">IxxxB", length, protocol)


def transport_checksum(src: str, dst: str, protocol: int, segment: bytes, length: int | None = None) -> int:
    """The TCP / UDP / ICMPv6 checksum of `segment` (its checksum field zeroed by the caller).
    `length` is the pseudo-header length, the segment's own by default."""
    length = len(segment) if length is None else length
    return inet_checksum(pseudo_header(src, dst, protocol, length) + segment)


# ---- Transport ----------------------------------------------------------------


def tcp_options(
    *,
    mss: int | None = None,
    sack_permitted: bool = False,
    timestamps: tuple[int, int] | None = None,
    window_scale: int | None = None,
    pad_to: int | None = None,
) -> bytes:
    """TCP options as a SYN carries them (Windows: MSS, NOP, WS, NOP, NOP, SACK-permitted; Linux
    adds timestamps), NOP-padded to a 4-byte boundary (or to `pad_to` bytes)."""
    out = b""
    if mss is not None:
        out += struct.pack(">BBH", 2, 4, mss)
    if window_scale is not None:
        out += b"\x01" + struct.pack(">BBB", 3, 3, window_scale)
    if sack_permitted:
        out += b"\x01\x01" + struct.pack(">BB", 4, 2)
    if timestamps is not None:
        out += b"\x01\x01" + struct.pack(">BBII", 8, 10, *timestamps)
    target = pad_to if pad_to is not None else -(-len(out) // 4) * 4
    return out + b"\x01" * (target - len(out))


def tcp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"", *, flags: int = ACK | PSH,
        seq: int = 1000, ack: int = 2000, window: int = 0xFFFF, options: bytes = b"",
        data_offset: int | None = None, checksum: int | None = None) -> bytes:
    """A TCP segment `src:sport -> dst:dport`. `options` must be a multiple of 4 bytes;
    `data_offset` (in words) overrides the computed one. `checksum` overrides the computed checksum
    (an offload seed, a corrupted one)."""
    assert len(options) % 4 == 0 and len(options) <= 40, "TCP options: a multiple of 4, at most 40 bytes"
    offset = data_offset if data_offset is not None else 5 + len(options) // 4
    header = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, offset << 4, flags, window, 0, 0) + options
    segment = header + payload
    if checksum is None:
        checksum = transport_checksum(src, dst, TCP, segment)
    return segment[:16] + struct.pack(">H", checksum) + segment[18:]


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"", *, length: int | None = None,
        checksum: int | None = None) -> bytes:
    """A UDP datagram `src:sport -> dst:dport`. `length` overrides the length field; `checksum`
    overrides the checksum (0 = "no checksum", IPv4 only)."""
    length_field = 8 + len(payload) if length is None else length
    datagram = struct.pack(">HHHH", sport, dport, length_field, 0) + payload
    if checksum is None:
        checksum = transport_checksum(src, dst, UDP, datagram) or 0xFFFF
    return datagram[:6] + struct.pack(">H", checksum) + datagram[8:]


def icmp(icmp_type: int, code: int, body: bytes = b"") -> bytes:
    """An ICMPv4 message: type, code, checksum, then `body` (rest-of-header + data)."""
    message = struct.pack(">BBH", icmp_type, code, 0) + body
    return message[:2] + struct.pack(">H", inet_checksum(message)) + message[4:]


def icmpv6(src: str, dst: str, icmp_type: int, code: int, body: bytes = b"") -> bytes:
    """An ICMPv6 message; its checksum covers the IPv6 pseudo-header."""
    message = struct.pack(">BBH", icmp_type, code, 0) + body
    return message[:2] + struct.pack(">H", transport_checksum(src, dst, ICMPV6, message)) + message[4:]


def igmpv3_report(groups: list[str]) -> bytes:
    """IGMPv3 membership report (type 0x22): one MODE_IS_EXCLUDE record per group, no sources."""
    records = b"".join(struct.pack(">BBH4s", 2, 0, 0, addr(g)) for g in groups)
    message = struct.pack(">BBHHH", 0x22, 0, 0, 0, len(groups)) + records
    return message[:2] + struct.pack(">H", inet_checksum(message)) + message[4:]


def igmp_query(group: str = "0.0.0.0", max_resp: int = 100) -> bytes:
    """IGMPv2 general (or group-specific) membership query, type 0x11."""
    message = struct.pack(">BBH4s", 0x11, max_resp, 0, addr(group))
    return message[:2] + struct.pack(">H", inet_checksum(message)) + message[4:]


# ---- IPv4 -----------------------------------------------------------------------

ROUTER_ALERT_V4 = bytes([0x94, 0x04, 0x00, 0x00])  # RFC 2113, what IGMP reports carry


def ipv4_options(length: int) -> bytes:
    """`length` bytes of IPv4 options (a multiple of 4, up to 40): a Router Alert, then a Record
    Route option filling the rest (its pointer at the first slot), NOP / EOL padded."""
    assert length % 4 == 0 and 0 <= length <= 40
    if length == 0:
        return b""
    out = ROUTER_ALERT_V4
    room = length - len(out)
    if room >= 7:
        slots = (room - 3) // 4
        out += bytes([7, 3 + 4 * slots, 4]) + bytes(4 * slots)
    out += b"\x01" * (length - len(out) - 1) + b"\x00" if len(out) < length else b""
    return out[:length]


def ipv4(src: str, dst: str, protocol: int, body: bytes, *, options: bytes = b"", ttl: int = 64, tos: int = 0,
         ident: int = 0x1234, df: bool = False, mf: bool = False, frag_offset: int = 0,
         total_length: int | None = None, ihl: int | None = None) -> bytes:
    """An IPv4 packet around `body` with a correct header checksum. `frag_offset` is in bytes (a
    multiple of 8). `total_length` / `ihl` override the computed fields (the checksum covers what
    is written)."""
    assert len(options) % 4 == 0 and len(options) <= 40
    assert frag_offset % 8 == 0
    header_len = 20 + len(options)
    ihl = header_len // 4 if ihl is None else ihl
    total = header_len + len(body) if total_length is None else total_length
    flags = (0x4000 if df else 0) | (0x2000 if mf else 0) | (frag_offset // 8)
    header = struct.pack(">BBHHHBBH4s4s", 0x40 | ihl, tos, total, ident, flags, ttl, protocol, 0,
                         addr(src), addr(dst)) + options
    header = header[:10] + struct.pack(">H", inet_checksum(header)) + header[12:]
    return header + body


# ---- IPv6 -----------------------------------------------------------------------


@dataclass
class Ext:
    """One IPv6 extension header: its protocol number and its bytes after the Next Header byte
    (the Next Header byte is filled in when the chain is built)."""

    kind: int
    rest: bytes

    def __len__(self) -> int:
        return 1 + len(self.rest)


def _options_header(kind: int, options: bytes, total: int | None) -> Ext:
    """Hop-by-Hop / Destination Options: `options`, PadN-padded to `total` bytes (a multiple of 8,
    at least the options plus 2)."""
    body_len = 2 + len(options)
    total = total if total is not None else -(-body_len // 8) * 8
    assert total % 8 == 0 and total >= body_len and total <= 2048
    pad = total - body_len
    if pad == 1:
        padding = b"\x00"  # Pad1
    elif pad > 1:
        padding = b""
        while pad > 0:  # PadN carries at most 255 data bytes
            chunk = min(pad, 257)
            if pad - chunk == 1:
                chunk -= 1
            padding += bytes([1, chunk - 2]) + bytes(chunk - 2)
            pad -= chunk
    else:
        padding = b""
    return Ext(kind, bytes([total // 8 - 1]) + options + padding)


ROUTER_ALERT_V6 = bytes([0x05, 0x02, 0x00, 0x00])  # Router Alert, MLD (RFC 2711)


def hop_by_hop(options: bytes = ROUTER_ALERT_V6, *, total: int | None = None) -> Ext:
    return _options_header(HOP_BY_HOP, options, total)


def dest_opts(options: bytes = b"", *, total: int | None = None) -> Ext:
    return _options_header(DEST_OPTS, options, total)


def srh(segments: list[str], *, segments_left: int = 0) -> Ext:
    """Segment Routing Header (routing type 4, RFC 8754) listing `segments`: 8 + 16 * n bytes."""
    n = len(segments)
    fixed = struct.pack(">BBBBBH", 2 * n, 4, segments_left, max(n - 1, 0), 0, 0)
    rest = fixed + b"".join(addr(s) for s in segments)
    return Ext(ROUTING, rest)


def fragment_header(offset: int = 0, more: bool = False, ident: int = 0xABCD, *, reserved: int = 0) -> Ext:
    """Fragment header (8 bytes): `offset` in bytes (a multiple of 8). `reserved` is the byte RFC 8200
    reserves (sent 0, ignored on receipt)."""
    assert offset % 8 == 0
    return Ext(FRAGMENT, struct.pack(">BHI", reserved, offset | (1 if more else 0), ident))


def ah_header(payload_len_words: int = 4) -> Ext:
    """Authentication Header (RFC 4302): its length is in 4-byte units minus 2."""
    rest = struct.pack(">BHII", payload_len_words, 0, 0x100, 1) + bytes((payload_len_words + 2) * 4 - 12)
    return Ext(AH, rest)


def ipv6(src: str, dst: str, protocol: int, body: bytes, *, ext: list[Ext] = (), hop_limit: int = 64,
         traffic_class: int = 0, flow_label: int = 0, payload_length: int | None = None) -> bytes:
    """An IPv6 packet: fixed header, the `ext` chain in order, then `body` (protocol `protocol`)."""
    chain = b""
    kinds = [e.kind for e in ext] + [protocol]
    for i, e in enumerate(ext):
        chain += bytes([kinds[i + 1]]) + e.rest
    first = kinds[0]
    plen = len(chain) + len(body) if payload_length is None else payload_length
    word = (6 << 28) | (traffic_class << 20) | flow_label
    return struct.pack(">IHBB16s16s", word, plen, first, hop_limit, addr(src), addr(dst)) + chain + body


# ---- Parsing (to position a packet the way WFP indicates it) ---------------------

IPV6_EXT_KINDS = {HOP_BY_HOP, ROUTING, FRAGMENT, DEST_OPTS, AH, 135, 139, 140}


def ip_header_len(packet: bytes) -> int:
    """The bytes in front of the transport header: IHL * 4, or the fixed IPv6 header and the whole
    extension-header chain. What WFP reports as the IP header size of an inbound packet, and where
    the inbound packet layer's data offset sits."""
    if packet[0] >> 4 == 4:
        return (packet[0] & 0xF) * 4
    offset, kind = 40, packet[6]
    while kind in IPV6_EXT_KINDS and offset + 2 <= len(packet):
        nxt, size = packet[offset], packet[offset + 1]
        if kind == FRAGMENT and offset + 4 <= len(packet) and int.from_bytes(packet[offset + 2:offset + 4], "big") >> 3:
            # A later fragment: what follows the Fragment header is payload, not more headers.
            return offset + 8
        offset += (size + 2) * 4 if kind == AH else 8 if kind == FRAGMENT else (size + 1) * 8
        kind = nxt
    return offset


def net_buffer(packet: bytes, direction: str, *, headroom: bytes = b"") -> tuple[bytes, int]:
    """`packet` as the `(bytes, data_offset)` net buffer WFP hands the IP packet layer: outbound at
    the IP header, inbound at the transport header (past options / extension headers). `headroom`
    is put in front (a MAC header, unused buffer space) that the data offset skips."""
    offset = len(headroom) + (ip_header_len(packet) if direction == "inbound" else 0)
    return headroom + packet, offset
