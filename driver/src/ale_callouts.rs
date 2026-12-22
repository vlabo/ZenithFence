use crate::connection::{Connection, ConnectionV4, ConnectionV6, Direction, Key, Verdict};
use crate::device::{Device, Packet};

use crate::dbg;
use crate::id_cache;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Address, Ipv6Address, IPV4_HEADER_LEN, IPV6_HEADER_LEN,
};
use wdk::filter_engine::callout_data::CalloutData;
use wdk::filter_engine::layer::{
    self, FieldsAleAuthConnectV4, FieldsAleAuthConnectV6, FieldsAleAuthRecvAcceptV4,
    FieldsAleAuthRecvAcceptV6, ValueType,
};
use wdk::filter_engine::net_buffer::NetBufferList;
use wdk::filter_engine::packet::{Injector, TransportPacketList};

// ALE Layers

#[derive(Debug)]
#[allow(dead_code)]
struct AleLayerData {
    is_ipv6: bool,
    reauthorize: bool,
    process_id: u64,
    protocol: IpProtocol,
    direction: Direction,
    local_ip: IpAddress,
    local_port: u16,
    remote_ip: IpAddress,
    remote_port: u16,
    /// The interface that carries the packet: the one it goes out of (outbound) or came in on
    /// (inbound). Reported to user space. See `carrying_interface`.
    interface_index: u32,
    /// The interface that owns the local address. The inbound reinjection delivers the packet
    /// there.
    local_interface_index: u32,
    sub_interface_index: u32,
}

impl AleLayerData {
    fn as_key(&self) -> Key {
        let mut local_port = 0;
        let mut remote_port = 0;
        match self.protocol {
            IpProtocol::Tcp | IpProtocol::Udp => {
                local_port = self.local_port;
                remote_port = self.remote_port;
            }
            _ => {}
        }

        Key {
            protocol: self.protocol,
            local_address: self.local_ip,
            local_port,
            remote_address: self.remote_ip,
            remote_port,
        }
    }

    fn is_loopback(&self) -> bool {
        match (self.local_ip, self.remote_ip) {
            (IpAddress::Ipv4(local), IpAddress::Ipv4(remote)) => {
                local.is_loopback() || remote.is_loopback()
            }
            (IpAddress::Ipv6(local), IpAddress::Ipv6(remote)) => {
                local.is_loopback() || remote.is_loopback()
            }
            _ => false,
        }
    }
}

fn get_protocol(data: &CalloutData, index: usize) -> IpProtocol {
    IpProtocol::from(data.get_value_u8(index))
}

fn get_ipv4_address(data: &CalloutData, index: usize) -> IpAddress {
    IpAddress::Ipv4(Ipv4Address::from_octets(
        data.get_value_u32(index).to_be_bytes(),
    ))
}

fn get_ipv6_address(data: &CalloutData, index: usize) -> IpAddress {
    IpAddress::Ipv6(Ipv6Address::from_octets(
        *data.get_value_byte_array16(index),
    ))
}

/// The interface that carries the packet of an ALE classify, from `carrying_field`: the next-hop
/// interface of a connect, the arrival interface of an accept.
///
/// The layers' `InterfaceIndex` (`local_interface_index`) is the interface that owns the local
/// address. That is usually the same one, but not when the weak host model lets an address be used
/// on another interface. It stands in when WFP does not know the carrying interface.
fn carrying_interface(
    data: &CalloutData,
    carrying_field: usize,
    local_interface_index: u32,
) -> u32 {
    let Some(ValueType::FwpUint32) = data.get_value_type(carrying_field) else {
        return local_interface_index;
    };
    match data.get_value_u32(carrying_field) {
        0 => local_interface_index,
        index => index,
    }
}

pub fn ale_layer_connect_v4(data: CalloutData) {
    type Fields = FieldsAleAuthConnectV4;
    let local_interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let ale_data = AleLayerData {
        is_ipv6: false,
        reauthorize: data.is_reauthorize(Fields::Flags as usize),
        process_id: data.get_process_id().unwrap_or(0),
        protocol: get_protocol(&data, Fields::IpProtocol as usize),
        direction: Direction::Outbound,
        local_ip: get_ipv4_address(&data, Fields::IpLocalAddress as usize),
        local_port: data.get_value_u16(Fields::IpLocalPort as usize),
        remote_ip: get_ipv4_address(&data, Fields::IpRemoteAddress as usize),
        remote_port: data.get_value_u16(Fields::IpRemotePort as usize),
        interface_index: carrying_interface(
            &data,
            Fields::NexthopInterfaceIndex as usize,
            local_interface_index,
        ),
        local_interface_index,
        sub_interface_index: data.get_value_u32(Fields::SubInterfaceIndex as usize),
    };

    ale_layer_auth_outbound(data, ale_data);
}

pub fn ale_layer_accept_v4(data: CalloutData) {
    type Fields = FieldsAleAuthRecvAcceptV4;
    let local_interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let ale_data = AleLayerData {
        is_ipv6: false,
        reauthorize: data.is_reauthorize(Fields::Flags as usize),
        process_id: data.get_process_id().unwrap_or(0),
        protocol: get_protocol(&data, Fields::IpProtocol as usize),
        direction: Direction::Inbound,
        local_ip: get_ipv4_address(&data, Fields::IpLocalAddress as usize),
        local_port: data.get_value_u16(Fields::IpLocalPort as usize),
        remote_ip: get_ipv4_address(&data, Fields::IpRemoteAddress as usize),
        remote_port: data.get_value_u16(Fields::IpRemotePort as usize),
        interface_index: carrying_interface(
            &data,
            Fields::ArrivalInterfaceIndex as usize,
            local_interface_index,
        ),
        local_interface_index,
        sub_interface_index: data.get_value_u32(Fields::SubInterfaceIndex as usize),
    };
    ale_layer_auth_inbound(data, ale_data);
}

pub fn ale_layer_connect_v6(data: CalloutData) {
    type Fields = FieldsAleAuthConnectV6;

    let local_interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let ale_data = AleLayerData {
        is_ipv6: true,
        reauthorize: data.is_reauthorize(Fields::Flags as usize),
        process_id: data.get_process_id().unwrap_or(0),
        protocol: get_protocol(&data, Fields::IpProtocol as usize),
        direction: Direction::Outbound,
        local_ip: get_ipv6_address(&data, Fields::IpLocalAddress as usize),
        local_port: data.get_value_u16(Fields::IpLocalPort as usize),
        remote_ip: get_ipv6_address(&data, Fields::IpRemoteAddress as usize),
        remote_port: data.get_value_u16(Fields::IpRemotePort as usize),
        interface_index: carrying_interface(
            &data,
            Fields::NexthopInterfaceIndex as usize,
            local_interface_index,
        ),
        local_interface_index,
        sub_interface_index: data.get_value_u32(Fields::SubInterfaceIndex as usize),
    };

    ale_layer_auth_outbound(data, ale_data);
}

pub fn ale_layer_accept_v6(data: CalloutData) {
    type Fields = FieldsAleAuthRecvAcceptV6;
    let local_interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let ale_data = AleLayerData {
        is_ipv6: true,
        reauthorize: data.is_reauthorize(Fields::Flags as usize),
        process_id: data.get_process_id().unwrap_or(0),
        protocol: get_protocol(&data, Fields::IpProtocol as usize),
        direction: Direction::Inbound,
        local_ip: get_ipv6_address(&data, Fields::IpLocalAddress as usize),
        local_port: data.get_value_u16(Fields::IpLocalPort as usize),
        remote_ip: get_ipv6_address(&data, Fields::IpRemoteAddress as usize),
        remote_port: data.get_value_u16(Fields::IpRemotePort as usize),
        interface_index: carrying_interface(
            &data,
            Fields::ArrivalInterfaceIndex as usize,
            local_interface_index,
        ),
        local_interface_index,
        sub_interface_index: data.get_value_u32(Fields::SubInterfaceIndex as usize),
    };
    ale_layer_auth_inbound(data, ale_data);
}

// Outbound connections (ALE Auth Connect layers).
//
// The ALE layer runs *before* the packet layer for outbound traffic, so permitting here means the
// packet layer gets the chance to send the real packet to user space and reinject it.
fn ale_layer_auth_outbound(mut data: CalloutData, ale_data: AleLayerData) {
    let Some(device) = crate::entry::get_device() else {
        return;
    };

    // Never pend once the teardown has started. The packet cache is being drained and user space
    // is gone, so a pend made now would never be answered: its IRP would stay alive inside a
    // callout that is about to be unregistered, leaving the connecting thread stuck in the kernel.
    // Permit instead, the filters are being removed anyway.
    if device.is_shutting_down() {
        // This makes the connections created between driver unload and system shutdown invisible to user-space.
        // TODO: Is there anything we can do about it?
        data.action_permit();
        return;
    }

    // Only TCP and UDP are associated with a connection and handled here. Everything else is
    // permitted and handled by the packet layer.
    if !matches!(ale_data.protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        data.action_permit();
        return;
    }

    let key = ale_data.as_key();

    // Check if connection is already in cache. An ended connection counts as absent: its tuple
    // here belongs to a new socket reusing it (a fixed port, SO_REUSEADDR) within the minute the
    // ended entry is kept, and adding the new connection replaces the ended entry.
    let verdict = device.connection_cache.get_verdict(&key);

    // Connection already in cache.
    if let Some(verdict) = verdict {
        crate::dbg!("processing existing connection: {} {}", key, verdict);
        match verdict {
            // No verdict yet. User space may not know about this connection at all (e.g. it
            // existed before the driver was loaded), so send an info-only event that carries the
            // process id (missing packet id, nothing to reinject) and permit. The packet layer
            // sends the real packet and applies the actual verdict after user space decides.
            // A pended connect whose verdict timed out lands here too, when its completion
            // classifies it again (`Device::resolve_unanswered`).
            Verdict::Undecided => {
                if let Some(info) = id_cache::build_info_only(
                    &key,
                    ale_data.process_id,
                    ale_data.direction,
                    ale_data.interface_index,
                ) {
                    let _ = device.event_queue.push(info);
                }
                data.action_permit();
            }
            // A verdict exists:
            // Temporary verdicts are applied in the packet layer
            Verdict::Accept
            | Verdict::RedirectNameServer
            | Verdict::RedirectTunnel
            | Verdict::Block
            | Verdict::Drop => {
                data.action_permit();
            }
            // Permanent verdicts are applied here.
            Verdict::PermanentAccept => {
                data.action_permit();
            }
            Verdict::PermanentBlock | Verdict::Undeterminable | Verdict::Failed => {
                // Packet layer will not see this connection.
                crate::dbg!("permanent block {}", key);
                data.action_block();
            }
            Verdict::PermanentDrop => {
                // Packet layer will not see this connection.
                crate::dbg!("permanent drop {}", key);
                data.block_and_absorb();
            }
        }
    } else {
        // New connection.
        if ale_data.reauthorize {
            // A reauthorized connection cannot be pended: there is no completion handle during
            // reauthorization. Resetting all filters to release it later works (that is what the
            // inbound path does) but the outbound packet layer runs after this one and can hold the
            // real packet without any of that, so it is the cheaper way round here. Just capture
            // the process id, inform user space with an info-only event (missing packet id) and
            // permit. The packet layer sends the real packet and reinjects it after the verdict.
            crate::dbg!(
                "reauthorized connection: {} PID: {}",
                key,
                ale_data.process_id
            );
            add_connection(device, &key, &ale_data, None, None);
            if let Some(info) = id_cache::build_info_only(
                &key,
                ale_data.process_id,
                ale_data.direction,
                ale_data.interface_index,
            ) {
                let _ = device.event_queue.push(info);
            }
            data.action_permit();
        } else {
            // First packet of a new connection (a genuine connect()). Pend it so the verdict can
            // be returned as the result of the connect call; the packet is reinjected once user
            // space decides.
            crate::dbg!("pending connection: {} PID: {}", key, ale_data.process_id);
            // User space is not keeping up. Fail closed without pending: the connect fails, and
            // nothing is cached, so a retry is classified afresh.
            if device.is_backlogged() {
                data.action_block();
                return;
            }
            match save_packet_outbound(device, &mut data, &ale_data) {
                Ok(packet) => {
                    // The connection goes into the cache before user space hears about it: the
                    // verdict can arrive as soon as the event is queued, and it is stored on the
                    // cached connection. Only once the pend worked: a connect that could not be
                    // pended is blocked without caching (like the backlog above), so a retry is
                    // pended again instead of taken for a connection that predates the driver.
                    add_connection(device, &key, &ale_data, None, None);
                    device.queue_packet(
                        key,
                        packet,
                        ale_data.process_id,
                        ale_data.direction,
                        ale_data.interface_index,
                        true,
                    )
                }
                Err(err) => {
                    crate::err!("failed to pend packet: {}", err);
                }
            };

            // Drop the packet. It will be re-injected after user space returns a verdict.
            data.block_and_absorb();
        }
    }
}

// Inbound connections (ALE Auth Recv-Accept layers).
//
// Note that the ordering is the opposite of the outbound case: the inbound packet layer runs
// *before* this layer, and it only forwards packets that have no connection in the cache. So this
// callout is the entry point for new inbound connections; once a cache entry exists, following
// packets are handled by the packet layer and mostly never reach this layer.
fn ale_layer_auth_inbound(mut data: CalloutData, ale_data: AleLayerData) {
    let Some(device) = crate::entry::get_device() else {
        return;
    };

    // Never pend once the teardown has started. The packet cache is being drained and user space
    // is gone, so a pend made now would never be answered: its IRP would stay alive inside a
    // callout that is about to be unregistered, leaving the accepting thread stuck in the kernel.
    // Permit instead, the filters are being removed anyway.
    if device.is_shutting_down() {
        // This makes the connections created between driver unload and system shutdown invisible to user-space.
        // TODO: Is there anything we can do about it?
        data.action_permit();
        return;
    }

    // Only TCP and UDP are associated with a connection and handled here. Everything else was
    // already handled by the packet layer.
    if !matches!(ale_data.protocol, IpProtocol::Tcp | IpProtocol::Udp) {
        data.action_permit();
        return;
    }

    let key = ale_data.as_key();

    // Check if connection is already in cache. An ended connection counts as absent: its tuple
    // here belongs to a new socket reusing it (a fixed port, SO_REUSEADDR) within the minute the
    // ended entry is kept, and adding the new connection replaces the ended entry.
    let verdict = device.connection_cache.get_verdict(&key);

    // Connection already in cache.
    if let Some(verdict) = verdict {
        crate::dbg!("processing existing connection: {} {}", key, verdict);
        match verdict {
            // No verdict yet: the connection is already pended and user space has not decided.
            // Save this packet too so it is sent to user space and reinjected with the verdict.
            Verdict::Undecided => {
                // User space is not keeping up: keep it blocked, without copying it.
                if device.is_backlogged() {
                    data.block_and_absorb();
                    return;
                }
                crate::dbg!("saving packet: {}", key);
                match save_packet_inbound(device, &mut data, &ale_data, false) {
                    Ok(packet) => device.queue_packet(
                        key,
                        packet,
                        ale_data.process_id,
                        ale_data.direction,
                        ale_data.interface_index,
                        true,
                    ),
                    Err(err) => {
                        crate::err!("failed to pend packet: {}", err);
                    }
                };
                data.block_and_absorb();
            }
            // Accepting verdicts continue to the packet layer, which applies the redirects and
            // keeps counting bandwidth.
            Verdict::PermanentAccept
            | Verdict::Accept
            | Verdict::RedirectNameServer
            | Verdict::RedirectTunnel => {
                data.action_permit();
            }
            Verdict::PermanentBlock | Verdict::Undeterminable | Verdict::Failed => {
                // Packet layer will not see this connection.
                crate::dbg!("permanent block {}", key);
                data.action_block();
            }
            Verdict::PermanentDrop => {
                // Packet layer will not see this connection.
                crate::dbg!("permanent drop {}", key);
                data.block_and_absorb();
            }
            // Unlike the outbound case, blocking temporary verdicts are enforced here: the packet
            // layer already ran for this packet, so permitting would let it through.
            Verdict::Block => {
                data.action_block();
            }
            Verdict::Drop => {
                data.block_and_absorb();
            }
        }
    } else {
        // Special case for incoming loopback connections.
        if ale_data.is_loopback() {
            // Pending an inbound loopback connection does not work. Set the verdict to accept and
            // send an info-only event (missing packet id, nothing to reinject) to user space.
            crate::dbg!(
                "loopback inbound connection: {} PID: {}",
                key,
                ale_data.process_id
            );
            // The inbound packet layer ran before this layer and found no entry, so it passed this
            // packet uncounted. Count it on the new connection.
            let first_rx = inbound_packet_size(&data, &ale_data);
            add_connection(
                device,
                &key,
                &ale_data,
                Some(Verdict::Accept),
                Some(first_rx),
            );

            if let Some(info) = id_cache::build_info_only(
                &key,
                ale_data.process_id,
                ale_data.direction,
                ale_data.interface_index,
            ) {
                let _ = device.event_queue.push(info);
            }

            data.action_permit();
            return;
        }

        // Only the first packet of a connection can be pended: reauthorize == false. A
        // reauthorized connection has no completion handle, so the packet is instead held by
        // resetting all filters once the verdict arrives (see `pend_filter_rest`). That reset
        // opens a WFP write transaction, of which only one can be open at a time, so it can lose
        // the race against a concurrent reset; the verdict path queues those and retries them
        // (see `Device::reset_filters_and_inject`) instead of dropping the packet.
        crate::dbg!("pending connection: {} {}", key, ale_data.direction);
        // User space is not keeping up. Fail closed without pending: nothing is cached, so the
        // next attempt is classified afresh.
        if device.is_backlogged() {
            data.action_block();
            return;
        }
        // The connection goes into the cache before user space hears about it: the verdict can
        // arrive as soon as the event is queued, and it is stored on the cached connection.
        crate::dbg!("adding connection: {} PID: {}", key, ale_data.process_id);
        // The packet layer passed this packet uncounted (no entry yet), and its reinjection after
        // the verdict happens at the transport layer, which the packet layer does not see. Count
        // it here, once.
        let first_rx = inbound_packet_size(&data, &ale_data);
        add_connection(device, &key, &ale_data, None, Some(first_rx));

        let can_pend_connection = !ale_data.reauthorize;
        match save_packet_inbound(device, &mut data, &ale_data, can_pend_connection) {
            Ok(packet) => device.queue_packet(
                key,
                packet,
                ale_data.process_id,
                ale_data.direction,
                ale_data.interface_index,
                true,
            ),
            Err(err) => {
                crate::err!("failed to pend packet: {}", err);
            }
        };

        // Drop the packet. It will be re-injected after user space returns a verdict.
        data.block_and_absorb();
    }
}

/// `first_rx`: the size of an inbound packet the connection received before it existed (the packet
/// this ALE classify carries), counted before the connection is published.
fn add_connection(
    device: &Device,
    key: &Key,
    ale_data: &AleLayerData,
    verdict: Option<Verdict>,
    first_rx: Option<u64>,
) {
    if ale_data.is_ipv6 {
        if let Ok(conn) = ConnectionV6::from_key(key, ale_data.process_id, ale_data.direction) {
            if let Some(verdict) = verdict {
                conn.set_verdict(verdict);
            }
            if let Some(bytes) = first_rx {
                conn.update_bandwidth_data(bytes, Direction::Inbound);
            }
            device.connection_cache.add_v6(conn);
        } else {
            crate::err!("failed to add ipv6 connection");
        }
    } else {
        if let Ok(conn) = ConnectionV4::from_key(key, ale_data.process_id, ale_data.direction) {
            if let Some(verdict) = verdict {
                conn.set_verdict(verdict);
            }
            if let Some(bytes) = first_rx {
                conn.update_bandwidth_data(bytes, Direction::Inbound);
            }
            device.connection_cache.add_v4(conn);
        } else {
            crate::err!("failed to add ipv4 connection");
        }
    }
}

// Pends the outbound connect operation, capturing the packet so it can be reinjected after the
// verdict. Only called for a genuine new connection (reauthorize == false).
fn save_packet_outbound(
    device: &Device,
    callout_data: &mut CalloutData,
    ale_data: &AleLayerData,
) -> Result<Packet, alloc::string::String> {
    // During the connect state of an outbound TCP connection there is no packet data yet, so
    // nothing is captured. UDP carries the datagram, which is captured for reinjection.
    let packet_list = match ale_data.protocol {
        IpProtocol::Udp => create_packet_list(device, callout_data, ale_data),
        _ => None,
    };
    match callout_data.pend_operation(packet_list) {
        Ok(classify_defer) => Ok(Packet::AleLayer(classify_defer)),
        Err(err) => Err(alloc::format!("failed to defer connection: {}", err)),
    }
}

// Captures the inbound packet so it can be reinjected after the verdict.
//
// `pend` selects how the operation is deferred: with a completion handle (only available when
// reauthorize == false) or, when there is none, by resetting the filters once the verdict arrives.
fn save_packet_inbound(
    device: &Device,
    callout_data: &mut CalloutData,
    ale_data: &AleLayerData,
    pend: bool,
) -> Result<Packet, alloc::string::String> {
    // Inbound packets always carry data, unlike the connect state of an outbound TCP connection.
    let packet_list = create_packet_list(device, callout_data, ale_data);

    if pend {
        match callout_data.pend_operation(packet_list) {
            Ok(classify_defer) => Ok(Packet::AleLayer(classify_defer)),
            Err(err) => Err(alloc::format!("failed to defer connection: {}", err)),
        }
    } else {
        Ok(Packet::AleLayer(callout_data.pend_filter_rest(packet_list)))
    }
}

/// The IP header size of the packet an inbound ALE classify carries. The IP header is not a fixed
/// size: IPv4 may carry options and IPv6 a chain of extension headers. WFP reports the real size in
/// the ip header size metadata field; fall back to the fixed length only when the field is absent,
/// and ignore values smaller than it as malformed (same handling as the inbound packet layer).
fn inbound_ip_header_size(callout_data: &CalloutData, ale_data: &AleLayerData) -> u32 {
    let fixed_ip_header_len = if ale_data.is_ipv6 {
        IPV6_HEADER_LEN as u32
    } else {
        IPV4_HEADER_LEN as u32
    };
    match callout_data.get_ip_header_size() {
        Some(size) if size >= fixed_ip_header_len => size,
        _ => fixed_ip_header_len,
    }
}

/// The whole IP packet an inbound ALE classify carries, as the inbound packet layer would count
/// it. At this layer the net buffer starts at the transport payload, so the header sizes are added
/// from the metadata. A missing transport header size only makes the byte count short.
fn inbound_packet_size(callout_data: &CalloutData, ale_data: &AleLayerData) -> u64 {
    let nbl = NetBufferList::new(callout_data.get_layer_data() as _);
    let Some(nb) = nbl.iter_net_buffers().next() else {
        return 0;
    };
    let transport_header_size = callout_data.get_transport_header_size().unwrap_or(0);
    inbound_ip_header_size(callout_data, ale_data) as u64
        + transport_header_size as u64
        + nb.get_data_length() as u64
}

fn create_packet_list(
    device: &Device,
    callout_data: &mut CalloutData,
    ale_data: &AleLayerData,
) -> Option<TransportPacketList> {
    let nbl = NetBufferList::new(callout_data.get_layer_data() as _);

    // The ALE layers hand over a single packet, so only the first net buffer of the list is ever
    // relevant here (unlike the packet layers, which walk the whole chain).
    let Some(mut nb) = nbl.iter_net_buffers().next() else {
        crate::err!("no net buffer in ale layer data");
        return None;
    };

    let mut inbound = false;
    if let Direction::Inbound = ale_data.direction {
        // At this layer the net buffer starts at the transport payload. Retreat it back over the
        // transport and IP headers so the whole packet can be cloned and reinjected. The net
        // buffer will auto advance after it loses scope.
        //
        let ip_header_size = inbound_ip_header_size(callout_data, ale_data);
        // Unlike the IP header, the transport header has no safe fallback size (TCP may carry
        // options), and retreating by a wrong amount would clone a shifted packet.
        let Some(transport_header_size) = callout_data.get_transport_header_size() else {
            crate::err!("no transport header size in ale layer data");
            return None;
        };
        let retreat_size = ip_header_size + transport_header_size;
        // A failed retreat leaves the offset at the transport header, so the clone would be
        // missing the headers it has to be reinjected with.
        if let Err(err) = nb.retreat(retreat_size, true) {
            crate::err!("failed to retreat net buffer: {}", err);
            return None;
        }
        inbound = true;
    }

    let address: &[u8] = match &ale_data.remote_ip {
        IpAddress::Ipv4(address) => &address.octets(),
        IpAddress::Ipv6(address) => &address.octets(),
    };
    Injector::from_ale_callout(
        ale_data.is_ipv6,
        callout_data,
        &nb,
        &device.network_allocator,
        address,
        inbound,
        ale_data.local_interface_index,
        ale_data.sub_interface_index,
    )
    .inspect_err(|err| crate::err!("failed to clone packet: {}", err))
    .ok()
}

pub fn endpoint_closure_v4(data: CalloutData) {
    type Fields = layer::FieldsAleEndpointClosureV4;
    let Some(device) = crate::entry::get_device() else {
        return;
    };
    let ip_address_type = data.get_value_type(Fields::IpLocalAddress as usize);
    if let Some(ValueType::FwpUint32) = ip_address_type {
        let key = Key {
            protocol: get_protocol(&data, Fields::IpProtocol as usize),
            local_address: get_ipv4_address(&data, Fields::IpLocalAddress as usize),
            local_port: data.get_value_u16(Fields::IpLocalPort as usize),
            remote_address: get_ipv4_address(&data, Fields::IpRemoteAddress as usize),
            remote_port: data.get_value_u16(Fields::IpRemotePort as usize),
        };

        let info = device.connection_cache.end_v4(key, |conn| {
            conn.end_info(data.get_process_id().unwrap_or(0))
        });
        if let Some(info) = info {
            let _ = device.event_queue.push(info);
        }
    } else {
        // Invalid ip address type. Just ignore the error.
        // err!(
        //     device.logger,
        //     "unknown ipv4 address type: {:?}",
        //     ip_address_type
        // );
    }
}

pub fn endpoint_closure_v6(data: CalloutData) {
    type Fields = layer::FieldsAleEndpointClosureV6;
    let Some(device) = crate::entry::get_device() else {
        return;
    };
    let local_ip_address_type = data.get_value_type(Fields::IpLocalAddress as usize);
    let remote_ip_address_type = data.get_value_type(Fields::IpRemoteAddress as usize);

    if let Some(ValueType::FwpByteArray16Type) = local_ip_address_type {
        if let Some(ValueType::FwpByteArray16Type) = remote_ip_address_type {
            let key = Key {
                protocol: get_protocol(&data, Fields::IpProtocol as usize),
                local_address: get_ipv6_address(&data, Fields::IpLocalAddress as usize),
                local_port: data.get_value_u16(Fields::IpLocalPort as usize),
                remote_address: get_ipv6_address(&data, Fields::IpRemoteAddress as usize),
                remote_port: data.get_value_u16(Fields::IpRemotePort as usize),
            };

            let info = device.connection_cache.end_v6(key, |conn| {
                conn.end_info(data.get_process_id().unwrap_or(0))
            });
            if let Some(info) = info {
                let _ = device.event_queue.push(info);
            }
        }
    }
}

/// A port was released (or its assignment discarded): every connection on it ends. Each end event
/// carries the pid of the connection's start event, the one the agent knows it by.
// TODO: known issue (ZF-20). The connection's pid can differ from the pid of the release (a socket
// handle duplicated or inherited into another process), and is 0 for a connection the packet layer
// re-created after an eviction, though the release may carry the real one.
pub fn ale_resource_monitor(data: CalloutData) {
    let Some(device) = crate::entry::get_device() else {
        return;
    };
    match data.layer {
        layer::Layer::AleResourceAssignmentV4Discard => {
            type Fields = layer::FieldsAleResourceAssignmentV4;
            let process_id = data.get_process_id().unwrap_or(0);
            dbg!(
                "Port {}/{} Ipv4 assign request discarded pid={}",
                data.get_value_u16(Fields::IpLocalPort as usize),
                get_protocol(&data, Fields::IpProtocol as usize),
                process_id,
            );
            device.connection_cache.end_all_on_port_v4(
                (
                    get_protocol(&data, Fields::IpProtocol as usize),
                    data.get_value_u16(Fields::IpLocalPort as usize),
                ),
                |conn| {
                    let _ = device
                        .event_queue
                        .push(conn.end_info(conn.get_process_id()));
                },
            );
        }
        layer::Layer::AleResourceAssignmentV6Discard => {
            type Fields = layer::FieldsAleResourceAssignmentV6;
            let process_id = data.get_process_id().unwrap_or(0);
            dbg!(
                "Port {}/{} Ipv6 assign request discarded pid={}",
                data.get_value_u16(Fields::IpLocalPort as usize),
                get_protocol(&data, Fields::IpProtocol as usize),
                process_id,
            );
            device.connection_cache.end_all_on_port_v6(
                (
                    get_protocol(&data, Fields::IpProtocol as usize),
                    data.get_value_u16(Fields::IpLocalPort as usize),
                ),
                |conn| {
                    let _ = device
                        .event_queue
                        .push(conn.end_info(conn.get_process_id()));
                },
            );
        }
        layer::Layer::AleResourceReleaseV4 => {
            type Fields = layer::FieldsAleResourceReleaseV4;
            let process_id = data.get_process_id().unwrap_or(0);
            dbg!(
                "Port {}/{} ipv4 released pid={}",
                data.get_value_u16(Fields::IpLocalPort as usize),
                get_protocol(&data, Fields::IpProtocol as usize),
                process_id,
            );
            device.connection_cache.end_all_on_port_v4(
                (
                    get_protocol(&data, Fields::IpProtocol as usize),
                    data.get_value_u16(Fields::IpLocalPort as usize),
                ),
                |conn| {
                    let _ = device
                        .event_queue
                        .push(conn.end_info(conn.get_process_id()));
                },
            );
        }
        layer::Layer::AleResourceReleaseV6 => {
            type Fields = layer::FieldsAleResourceReleaseV6;
            let process_id = data.get_process_id().unwrap_or(0);
            dbg!(
                "Port {}/{} ipv6 released pid={}",
                data.get_value_u16(Fields::IpLocalPort as usize),
                get_protocol(&data, Fields::IpProtocol as usize),
                process_id,
            );
            device.connection_cache.end_all_on_port_v6(
                (
                    get_protocol(&data, Fields::IpProtocol as usize),
                    data.get_value_u16(Fields::IpLocalPort as usize),
                ),
                |conn| {
                    let _ = device
                        .event_queue
                        .push(conn.end_info(conn.get_process_id()));
                },
            );
        }
        _ => {}
    }
}
