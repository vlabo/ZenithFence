use alloc::string::{String, ToString};
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv6Address, Ipv6Packet, TcpPacket, UdpPacket,
    IPV4_HEADER_LEN, IPV6_HEADER_LEN,
};
use wdk::filter_engine::net_buffer::NetBuffer;

use crate::device::Packet;
use crate::{
    connection::{Direction, Key, RedirectInfo},
    dbg, err,
};

/// `Redirect` is a trait that defines a method for redirecting network packets.
///
/// This trait is used to implement different strategies for redirecting packets,
/// depending on the specific requirements of the application.
pub trait Redirect {
    /// Redirects a network packet based on the provided `RedirectInfo`.
    ///
    /// # Arguments
    ///
    /// * `redirect_info` - A struct containing information about how to redirect the packet.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the packet was successfully redirected.
    /// * `Err(String)` if there was an error redirecting the packet.
    fn redirect(&mut self, redirect_info: RedirectInfo) -> Result<(), String>;
}

impl Redirect for Packet {
    fn redirect(&mut self, redirect_info: RedirectInfo) -> Result<(), String> {
        if let Packet::PacketLayer(nbl, inject_info) = self {
            let Some(data) = nbl.get_data_mut() else {
                return Err("trying to redirect immutable NBL".to_string());
            };

            if inject_info.inbound {
                redirect_inbound_packet(
                    data,
                    redirect_info.local_address,
                    redirect_info.remote_address,
                    redirect_info.remote_port,
                )
            } else {
                redirect_outbound_packet(
                    data,
                    redirect_info.redirect_address,
                    redirect_info.redirect_port,
                    redirect_info.unify,
                )
            }
            return Ok(());
        }
        // return Err("can't redirect from non packet layer".to_string());
        return Ok(());
    }
}

/// Redirects an outbound packet to a specified remote address and port.
///
/// # Arguments
///
/// * `packet` - A mutable reference to the packet data.
/// * `remote_address` - The IP address to redirect the packet to.
/// * `remote_port` - The port to redirect the packet to.
/// * `unify` - If true, the source and destination addresses of the packet will be set to the same value.
///
/// This function modifies the packet in-place to change its destination address and port.
/// It also updates the checksums for the IP and transport layer headers.
/// If the `unify` parameter is true, it sets the source and destination addresses to be the same.
/// If the remote address is a loopback address, it sets the source address to the loopback address.
pub fn redirect_outbound_packet(
    packet: &mut [u8],
    remote_address: IpAddress,
    remote_port: u16,
    unify: bool,
) {
    match remote_address {
        IpAddress::Ipv4(remote_address) => {
            if let Ok(mut ip_packet) = Ipv4Packet::new_checked(packet) {
                if unify {
                    ip_packet.set_dst_addr(ip_packet.src_addr());
                } else {
                    ip_packet.set_dst_addr(remote_address);
                    if remote_address.is_loopback() {
                        ip_packet.set_src_addr(Ipv4Address::new(127, 0, 0, 1));
                    }
                }
                ip_packet.fill_checksum();
                let src_addr = ip_packet.src_addr();
                let dst_addr = ip_packet.dst_addr();
                if ip_packet.next_header() == IpProtocol::Udp {
                    if let Ok(mut udp_packet) = UdpPacket::new_checked(ip_packet.payload_mut()) {
                        udp_packet.set_dst_port(remote_port);
                        udp_packet
                            .fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
                    }
                }
                if ip_packet.next_header() == IpProtocol::Tcp {
                    if let Ok(mut tcp_packet) = TcpPacket::new_checked(ip_packet.payload_mut()) {
                        tcp_packet.set_dst_port(remote_port);
                        tcp_packet
                            .fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
                    }
                }
            }
        }
        IpAddress::Ipv6(remote_address) => {
            if let Ok(mut ip_packet) = Ipv6Packet::new_checked(packet) {
                ip_packet.set_dst_addr(remote_address);
                if unify {
                    ip_packet.set_dst_addr(ip_packet.src_addr());
                } else {
                    ip_packet.set_dst_addr(remote_address);
                    if remote_address.is_loopback() {
                        ip_packet.set_src_addr(Ipv6Address::LOCALHOST);
                    }
                }
                let src_addr = ip_packet.src_addr();
                let dst_addr = ip_packet.dst_addr();
                if ip_packet.next_header() == IpProtocol::Udp {
                    if let Ok(mut udp_packet) = UdpPacket::new_checked(ip_packet.payload_mut()) {
                        udp_packet.set_dst_port(remote_port);
                        udp_packet
                            .fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
                    }
                }
                if ip_packet.next_header() == IpProtocol::Tcp {
                    if let Ok(mut tcp_packet) = TcpPacket::new_checked(ip_packet.payload_mut()) {
                        tcp_packet.set_dst_port(remote_port);
                        tcp_packet
                            .fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
                    }
                }
            }
        }
    }
}

/// Redirects an inbound packet to a local address.
///
/// This function takes a mutable reference to a packet and modifies it in place.
/// It changes the destination address to the provided local address and the source address
/// to the original remote address. It also sets the source port to the original remote port.
/// The function handles both IPv4 and IPv6 addresses.
///
/// # Arguments
///
/// * `packet` - A mutable reference to the packet data.
/// * `local_address` - The local IP address to redirect the packet to.
/// * `original_remote_address` - The original remote IP address of the packet.
/// * `original_remote_port` - The original remote port of the packet.
///
pub fn redirect_inbound_packet(
    packet: &mut [u8],
    local_address: IpAddress,
    original_remote_address: IpAddress,
    original_remote_port: u16,
) {
    match local_address {
        IpAddress::Ipv4(local_address) => {
            let IpAddress::Ipv4(original_remote_address) = original_remote_address else {
                return;
            };

            if let Ok(mut ip_packet) = Ipv4Packet::new_checked(packet) {
                ip_packet.set_dst_addr(local_address);
                ip_packet.set_src_addr(original_remote_address);
                ip_packet.fill_checksum();
                let src_addr = ip_packet.src_addr();
                let dst_addr = ip_packet.dst_addr();
                if ip_packet.next_header() == IpProtocol::Udp {
                    if let Ok(mut udp_packet) = UdpPacket::new_checked(ip_packet.payload_mut()) {
                        udp_packet.set_src_port(original_remote_port);
                        udp_packet
                            .fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
                    }
                }
                if ip_packet.next_header() == IpProtocol::Tcp {
                    if let Ok(mut tcp_packet) = TcpPacket::new_checked(ip_packet.payload_mut()) {
                        tcp_packet.set_src_port(original_remote_port);
                        tcp_packet
                            .fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
                    }
                }
            }
        }
        IpAddress::Ipv6(local_address) => {
            if let Ok(mut ip_packet) = Ipv6Packet::new_checked(packet) {
                let IpAddress::Ipv6(original_remote_address) = original_remote_address else {
                    return;
                };
                ip_packet.set_dst_addr(local_address);
                ip_packet.set_src_addr(original_remote_address);
                let src_addr = ip_packet.src_addr();
                let dst_addr = ip_packet.dst_addr();
                if ip_packet.next_header() == IpProtocol::Udp {
                    if let Ok(mut udp_packet) = UdpPacket::new_checked(ip_packet.payload_mut()) {
                        udp_packet.set_src_port(original_remote_port);
                        udp_packet
                            .fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
                    }
                }
                if ip_packet.next_header() == IpProtocol::Tcp {
                    if let Ok(mut tcp_packet) = TcpPacket::new_checked(ip_packet.payload_mut()) {
                        tcp_packet.set_src_port(original_remote_port);
                        tcp_packet
                            .fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
                    }
                }
            }
        }
    }
}

/// Which checksums `recalc_header_checksums` writes.
#[derive(Clone, Copy)]
pub struct ChecksumRewrite {
    pub ip: bool,
    pub tcp: bool,
    pub udp: bool,
}

impl ChecksumRewrite {
    /// Every checksum. An outbound packet's are often left to the NIC (checksum offload), and its
    /// copy does not carry the offload info; a loopback packet never crossed a wire.
    pub const ALL: Self = Self {
        ip: true,
        tcp: true,
        udp: true,
    };

    /// Only those the miniport verified (`flags`: `rx_checksum`). A received packet's checksum
    /// field can be invalid although its data was verified (RSC, a Hyper-V switch), and its copy
    /// does not carry the receive flags. A checksum not verified is left as received, so the stack
    /// checks it after the copy is injected: a segment corrupted in transit is not "repaired".
    pub fn verified(flags: u32) -> Self {
        use wdk::filter_engine::net_buffer::rx_checksum::{
            IP_SUCCEEDED, TCP_SUCCEEDED, UDP_SUCCEEDED,
        };
        Self {
            ip: flags & IP_SUCCEEDED != 0,
            tcp: flags & TCP_SUCCEEDED != 0,
            udp: flags & UDP_SUCCEEDED != 0,
        }
    }
}

pub fn recalc_header_checksums(packet: &mut [u8], ipv6: bool, which: ChecksumRewrite) {
    if ipv6 {
        if let Ok(mut ip_packet) = Ipv6Packet::new_checked(packet) {
            let src_addr = ip_packet.src_addr();
            let dst_addr = ip_packet.dst_addr();
            if which.udp && ip_packet.next_header() == IpProtocol::Udp {
                if let Ok(mut udp_packet) = UdpPacket::new_checked(ip_packet.payload_mut()) {
                    udp_packet
                        .fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
                }
            }
            if which.tcp && ip_packet.next_header() == IpProtocol::Tcp {
                if let Ok(mut tcp_packet) = TcpPacket::new_checked(ip_packet.payload_mut()) {
                    tcp_packet
                        .fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
                }
            }
        }
    } else {
        if let Ok(mut ip_packet) = Ipv4Packet::new_checked(packet) {
            if which.ip {
                ip_packet.fill_checksum();
            }
            // A fragment carries only a piece of the transport segment: the first one a
            // checksum that covers the whole segment, the later ones no transport header
            // at all. Leave the transport bytes alone. Fragmentation happens after
            // checksum offload, so a fragment never needs a checksum filled in.
            if ip_packet.more_frags() || ip_packet.frag_offset() != 0 {
                return;
            }
            let src_addr = ip_packet.src_addr();
            let dst_addr = ip_packet.dst_addr();
            if which.udp && ip_packet.next_header() == IpProtocol::Udp {
                if let Ok(mut udp_packet) = UdpPacket::new_checked(ip_packet.payload_mut()) {
                    udp_packet
                        .fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
                }
            }
            if which.tcp && ip_packet.next_header() == IpProtocol::Tcp {
                if let Ok(mut tcp_packet) = TcpPacket::new_checked(ip_packet.payload_mut()) {
                    tcp_packet
                        .fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
                }
            }
        }
    }
}

/// Whether the packet's local address (its source outbound, its destination inbound)
/// is a loopback address. Reads only the fixed IP header, so it works for a packet
/// that has no key (a later fragment). `nb` must start at the IP header.
pub fn is_local_loopback(nb: &NetBuffer, ipv6: bool, direction: Direction) -> bool {
    if ipv6 {
        let mut header = [0u8; IPV6_HEADER_LEN];
        if nb.read_bytes(&mut header).is_err() {
            return false;
        }
        let ip = Ipv6Packet::new_unchecked(&header[..]);
        match direction {
            Direction::Outbound => ip.src_addr().is_loopback(),
            Direction::Inbound => ip.dst_addr().is_loopback(),
        }
    } else {
        let mut header = [0u8; IPV4_HEADER_LEN];
        if nb.read_bytes(&mut header).is_err() {
            return false;
        }
        let ip = Ipv4Packet::new_unchecked(&header[..]);
        match direction {
            Direction::Outbound => ip.src_addr().is_loopback(),
            Direction::Inbound => ip.dst_addr().is_loopback(),
        }
    }
}

#[allow(dead_code)]
fn print_packet(packet: &[u8]) {
    if let Ok(ip_packet) = Ipv4Packet::new_checked(packet) {
        if ip_packet.next_header() == IpProtocol::Udp {
            if let Ok(udp_packet) = UdpPacket::new_checked(ip_packet.payload()) {
                dbg!("packet {} {}", ip_packet, udp_packet);
            }
        }
        if ip_packet.next_header() == IpProtocol::Tcp {
            if let Ok(tcp_packet) = TcpPacket::new_checked(ip_packet.payload()) {
                dbg!("packet {} {}", ip_packet, tcp_packet);
            }
        }
    } else {
        err!("failed to print packet: invalid ip header: {:?}", packet);
    }
}

/// Reads the source and destination ports from the start of a TCP or UDP header.
fn get_ports(packet: &[u8], protocol: smoltcp::wire::IpProtocol) -> (u16, u16) {
    match protocol {
        smoltcp::wire::IpProtocol::Tcp => {
            let tcp_packet = TcpPacket::new_unchecked(packet);
            (tcp_packet.src_port(), tcp_packet.dst_port())
        }
        smoltcp::wire::IpProtocol::Udp => {
            let udp_packet = UdpPacket::new_unchecked(packet);
            (udp_packet.src_port(), udp_packet.dst_port())
        }
        _ => (0, 0), // No ports for other protocols
    }
}

/// Upper bound on an IPv4 header: the fixed 20 bytes plus the 40 bytes of
/// options that the 4-bit IHL field can express.
const MAX_IPV4_HEADER_LEN: usize = 60;

/// Reads the first `len` bytes of the net buffer into `buffer[..len]`.
///
/// `NetBuffer::read_bytes` always reads from the start of the buffer and
/// fails if the requested length exceeds the packet, so anything past the fixed
/// header (IPv4 options, IPv6 extension headers, the transport header) is
/// reached by reading successively larger prefixes and indexing into them.
fn read_prefix(nb: &NetBuffer, buffer: &mut [u8], len: usize) -> Result<(), ()> {
    if len > buffer.len() {
        return Err(());
    }
    nb.read_bytes(&mut buffer[..len])
}

/// This function extracts a key from a given IPv4 net buffer.
/// The key contains the protocol, local and remote addresses and ports.
///
/// # Arguments
///
/// * `nb` - A reference to the net buffer from which the key will be extracted.
/// * `direction` - The direction of the packet (Inbound or Outbound).
///
/// # Returns
///
/// * `Ok(Some(Key))` - A key containing the protocol, local and remote addresses and ports.
/// * `Ok(None)` - The packet is a fragment other than the first; it has no transport header.
/// * `Err(String)` - An error message if the function fails to get net_buffer data.
pub fn get_key_from_nb_v4(nb: &NetBuffer, direction: Direction) -> Result<Option<Key>, String> {
    // Buffer large enough for the largest possible IPv4 header, options included, and the
    // first 4 transport bytes (source + destination ports).
    let mut headers = [0u8; MAX_IPV4_HEADER_LEN + 4];

    // Read the fixed part of the header; it carries the IHL that locates the transport header.
    if read_prefix(nb, &mut headers, IPV4_HEADER_LEN).is_err() {
        return Err("failed to get net_buffer data".to_string());
    }
    let (src_addr, dst_addr, protocol, header_len, frag_offset) = {
        let ip_packet = Ipv4Packet::new_unchecked(&headers[..IPV4_HEADER_LEN]);
        (
            ip_packet.src_addr(),
            ip_packet.dst_addr(),
            ip_packet.next_header(),
            ip_packet.header_len() as usize,
            ip_packet.frag_offset(),
        )
    };

    // Only the first fragment carries the transport header. In a later one the bytes after the IP
    // header are payload, not ports.
    if frag_offset != 0 {
        return Ok(None);
    }

    // The header length comes from the packet itself, so validate it before using it as an
    // offset. IHL < 5 is malformed; IHL > 15 cannot be expressed in 4 bits.
    if header_len < IPV4_HEADER_LEN || header_len > MAX_IPV4_HEADER_LEN {
        return Err("invalid ipv4 header length".to_string());
    }

    // Parse the layer-4 ports for TCP and UDP. Options sit between the fixed header and the
    // transport header, so the ports are at header_len, which is only IPV4_HEADER_LEN when the
    // packet carries no options.
    let (src_port, dst_port) = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        let needed = header_len + 4;
        if read_prefix(nb, &mut headers, needed).is_err() {
            return Err("failed to read ipv4 transport header".to_string());
        }
        get_ports(&headers[header_len..needed], protocol)
    } else {
        (0, 0)
    };

    // Build key
    match direction {
        Direction::Outbound => Ok(Some(Key {
            protocol,
            local_address: IpAddress::Ipv4(src_addr),
            local_port: src_port,
            remote_address: IpAddress::Ipv4(dst_addr),
            remote_port: dst_port,
        })),
        Direction::Inbound => Ok(Some(Key {
            protocol,
            local_address: IpAddress::Ipv4(dst_addr),
            local_port: dst_port,
            remote_address: IpAddress::Ipv4(src_addr),
            remote_port: src_port,
        })),
    }
}

// NOTE: The IPv6 extension-header parsing below is duplicated in the Linux eBPF
// parser (`get_key_skb` in cmds/ebpf-firewall/modules/headers/key.h). Keep the
// two implementations in sync.

// IPv6 extension-header protocol numbers.
const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_DSTOPT: u8 = 60;

/// Bounds the extension-header walk by bytes, not by header count: RFC 8200 bounds
/// neither the number of headers nor (below 2 KiB) their size, and tcpip.sys accepts
/// long chains. Any chain that fits in this many bytes is walked to its end, so the
/// packet is keyed by its real transport header. A longer chain, or one cut short by
/// the end of the packet, is an error; it is never keyed by an extension header's
/// number as if that were the transport protocol.
const MAX_IPV6_EXT_CHAIN_LEN: usize = 1024;

/// The Fragment header has no length field: it is always 8 bytes, and its second
/// byte is reserved and ignored on reception (RFC 8200 4.5).
const IPV6_FRAGMENT_HEADER_LEN: usize = 8;

fn is_ipv6_ext_header(next_header: u8) -> bool {
    matches!(
        next_header,
        IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPT
    )
}

/// This function extracts a key from a given IPv6 net buffer.
/// The key contains the protocol, local and remote addresses and ports.
///
/// IPv6 packets may carry a chain of extension headers (Hop-by-Hop, Routing,
/// Fragment, Destination Options) between the fixed header and the transport
/// header. The chain is walked so the key reflects the real transport protocol
/// and ports rather than the first extension header.
///
/// # Arguments
///
/// * `nb` - A reference to the net buffer from which the key will be extracted.
/// * `direction` - The direction of the packet (Inbound or Outbound).
///
/// # Returns
///
/// * `Ok(Some(Key))` - A key containing the protocol, local and remote addresses and ports.
/// * `Ok(None)` - The packet is a fragment other than the first; it has no transport header.
/// * `Err(String)` - An error message if the function fails to get net_buffer data
///   or the packet carries a malformed extension-header chain.
pub fn get_key_from_nb_v6(nb: &NetBuffer, direction: Direction) -> Result<Option<Key>, String> {
    // Buffer large enough for the fixed IPv6 header, the bounded extension-header
    // chain, and the first 4 transport bytes (source + destination ports).
    let mut headers = [0u8; IPV6_HEADER_LEN + MAX_IPV6_EXT_CHAIN_LEN + 4];

    // Read the fixed IPv6 header to get the addresses and the first Next Header.
    if read_prefix(nb, &mut headers, IPV6_HEADER_LEN).is_err() {
        return Err("failed to get net_buffer data".to_string());
    }
    let (src_addr, dst_addr, mut nexthdr) = {
        let ip_packet = Ipv6Packet::new_unchecked(&headers[..IPV6_HEADER_LEN]);
        (
            ip_packet.src_addr(),
            ip_packet.dst_addr(),
            u8::from(ip_packet.next_header()),
        )
    };

    // l4_offset starts right after the fixed 40-byte IPv6 header.
    let mut l4_offset = IPV6_HEADER_LEN;

    // Walk the extension-header chain until the Next Header is an L4 protocol. Most
    // packets carry none and skip this. Otherwise copy as much of the packet as the
    // buffer holds, once, and walk the chain in that copy: every read is bounded by
    // `available`, and running past it (the chain is longer than the packet or than
    // MAX_IPV6_EXT_CHAIN_LEN) is an error, never a key for another protocol.
    if is_ipv6_ext_header(nexthdr) {
        let available = core::cmp::min(nb.get_data_length() as usize, headers.len());
        if read_prefix(nb, &mut headers, available).is_err() {
            return Err("failed to read ipv6 extension headers".to_string());
        }
        let chain = &headers[..available];

        // Each header is at least 8 bytes and l4_offset only grows, so this ends
        // within available / 8 steps.
        while is_ipv6_ext_header(nexthdr) {
            // Each extension header starts with [next_header:u8][hdr_ext_len:u8].
            let (Some(&ext_next_header), Some(&ext_hdr_len_units)) =
                (chain.get(l4_offset), chain.get(l4_offset + 1))
            else {
                return Err("ipv6 extension-header chain does not fit".to_string());
            };

            let ext_hdr_len = if nexthdr == IPPROTO_FRAGMENT {
                // Only the first fragment carries the transport header. The Fragment header
                // holds the offset in the upper 13 bits of bytes 2-3; in a later fragment the
                // bytes after the extension headers are payload, not ports.
                let (Some(&hi), Some(&lo)) = (chain.get(l4_offset + 2), chain.get(l4_offset + 3))
                else {
                    return Err("failed to read ipv6 fragment header".to_string());
                };
                if u16::from_be_bytes([hi, lo]) >> 3 != 0 {
                    return Ok(None);
                }
                IPV6_FRAGMENT_HEADER_LEN
            } else {
                // Extension-header length is given in 8-octet units, not counting the
                // first 8 octets, so the total length is (hdrlen + 1) * 8.
                (ext_hdr_len_units as usize + 1) * 8
            };

            // Move past this extension header; its Next Header drives the next step.
            l4_offset += ext_hdr_len;
            nexthdr = ext_next_header;
        }
    }

    // nexthdr now holds the L4 protocol number and l4_offset points at the L4 header.
    let protocol = IpProtocol::from(nexthdr);

    // Parse the layer-4 ports for TCP and UDP.
    let (src_port, dst_port) = if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        let needed = l4_offset + 4;
        if read_prefix(nb, &mut headers, needed).is_err() {
            return Err("failed to read ipv6 transport header".to_string());
        }
        get_ports(&headers[l4_offset..needed], protocol)
    } else {
        (0, 0)
    };

    // Build key
    match direction {
        Direction::Outbound => Ok(Some(Key {
            protocol,
            local_address: IpAddress::Ipv6(src_addr),
            local_port: src_port,
            remote_address: IpAddress::Ipv6(dst_addr),
            remote_port: dst_port,
        })),
        Direction::Inbound => Ok(Some(Key {
            protocol,
            local_address: IpAddress::Ipv6(dst_addr),
            local_port: dst_port,
            remote_address: IpAddress::Ipv6(src_addr),
            remote_port: src_port,
        })),
    }
}

// Converts a given key into connection information.
//
// This function takes a key, packet id, process id, and direction as input.
// It then uses these to create a new `ConnectionInfoV6` or `ConnectionInfoV4` object,
// depending on whether the IP addresses in the key are IPv6 or IPv4 respectively.
//
// # Arguments
//
// * `key` - A reference to the key object containing the connection details.
// * `packet_id` - The id of the packet.
// * `process_id` - The id of the process.
// * `direction` - The direction of the connection.
//
// # Returns
//
// * `Some(Box<dyn Info>)` - A boxed `Info` trait object if the key contains valid IPv4 or IPv6 addresses.
// * `None` - If the key does not contain valid IPv4 or IPv6 addresses.
// pub fn key_to_connection_info(
//     key: &Key,
//     packet_id: u64,
//     process_id: u64,
//     direction: Direction,
//     payload: &[u8],
// ) -> Option<Info> {
//     let (local_port, remote_port) = match key.protocol {
//         IpProtocol::Tcp | IpProtocol::Udp => (key.local_port, key.remote_port),
//         _ => (0, 0),
//     };

//     match (key.local_address, key.remote_address) {
//         (IpAddress::Ipv6(local_ip), IpAddress::Ipv6(remote_ip)) if key.is_ipv6() => {
//             Some(protocol::info::connection_info_v6(
//                 packet_id,
//                 process_id,
//                 direction as u8,
//                 u8::from(key.protocol),
//                 local_ip.0,
//                 remote_ip.0,
//                 local_port,
//                 remote_port,
//                 payload,
//             ))
//         }
//         (IpAddress::Ipv4(local_ip), IpAddress::Ipv4(remote_ip)) => {
//             Some(protocol::info::connection_info_v4(
//                 packet_id,
//                 process_id,
//                 direction as u8,
//                 u8::from(key.protocol),
//                 local_ip.0,
//                 remote_ip.0,
//                 local_port,
//                 remote_port,
//                 payload,
//             ))
//         }
//         _ => None,
//     }
// }
