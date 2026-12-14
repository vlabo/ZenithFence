use alloc::string::String;
use smoltcp::wire::{IPV4_HEADER_LEN, IPV6_HEADER_LEN};
use wdk::filter_engine::callout_data::CalloutData;
use wdk::filter_engine::layer;
use wdk::filter_engine::net_buffer::{NetBuffer, NetBufferListIter};
use wdk::filter_engine::packet::InjectInfo;

use crate::connection::{Connection, ConnectionV4, ConnectionV6, Direction, Key, Verdict};
use crate::connection_cache::ConnectionCache;
use crate::device::{Device, Packet};
use crate::packet_util::{
    get_key_from_nb_v4, get_key_from_nb_v6, is_local_loopback, recalc_header_checksums, Redirect,
};
use crate::{err, warn};

trait IpVersion: Connection + Sized {
    const HEADER_LEN: u32;
    const IS_IPV6: bool;
    fn get_key_from_nb(nb: &NetBuffer, direction: Direction) -> Result<Option<Key>, String>;
    fn with_connection<R>(
        cache: &ConnectionCache,
        key: &Key,
        f: impl FnOnce(&Self) -> R,
    ) -> Option<R>;
    /// Caches an undecided outbound connection for `key`, with no process id.
    fn add_undecided_outbound(cache: &ConnectionCache, key: &Key) -> Result<(), String>;
}

impl IpVersion for ConnectionV4 {
    const HEADER_LEN: u32 = IPV4_HEADER_LEN as u32;
    const IS_IPV6: bool = false;

    fn get_key_from_nb(nb: &NetBuffer, direction: Direction) -> Result<Option<Key>, String> {
        get_key_from_nb_v4(nb, direction)
    }

    fn with_connection<R>(
        cache: &ConnectionCache,
        key: &Key,
        f: impl FnOnce(&Self) -> R,
    ) -> Option<R> {
        cache.with_connection_v4(key, f)
    }

    fn add_undecided_outbound(cache: &ConnectionCache, key: &Key) -> Result<(), String> {
        cache.add_v4(ConnectionV4::from_key(key, 0, Direction::Outbound)?);
        Ok(())
    }
}

impl IpVersion for ConnectionV6 {
    const HEADER_LEN: u32 = IPV6_HEADER_LEN as u32;
    const IS_IPV6: bool = true;

    fn get_key_from_nb(nb: &NetBuffer, direction: Direction) -> Result<Option<Key>, String> {
        get_key_from_nb_v6(nb, direction)
    }

    fn with_connection<R>(
        cache: &ConnectionCache,
        key: &Key,
        f: impl FnOnce(&Self) -> R,
    ) -> Option<R> {
        cache.with_connection_v6(key, f)
    }

    fn add_undecided_outbound(cache: &ConnectionCache, key: &Key) -> Result<(), String> {
        cache.add_v6(ConnectionV6::from_key(key, 0, Direction::Outbound)?);
        Ok(())
    }
}

// -------- IP packet layers

// Out packet v4
pub fn ip_packet_layer_outbound_v4(data: CalloutData) {
    type Fields = layer::FieldsOutboundIppacketV4;
    let interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let sub_interface_index = data.get_value_u32(Fields::SubInterfaceIndex as usize);
    let compartment_id = data.get_value_u32(Fields::CompartmentId as usize) as i32;

    ip_packet_layer::<ConnectionV4>(
        data,
        Direction::Outbound,
        interface_index,
        sub_interface_index,
        compartment_id,
    );
}

// In packet v4
pub fn ip_packet_layer_inbound_v4(data: CalloutData) {
    type Fields = layer::FieldsInboundIppacketV4;
    let interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let sub_interface_index = data.get_value_u32(Fields::SubInterfaceIndex as usize);
    let compartment_id = data.get_value_u32(Fields::CompartmentId as usize) as i32;

    ip_packet_layer::<ConnectionV4>(
        data,
        Direction::Inbound,
        interface_index,
        sub_interface_index,
        compartment_id,
    );
}

// Out packet v6
pub fn ip_packet_layer_outbound_v6(data: CalloutData) {
    type Fields = layer::FieldsOutboundIppacketV6;
    let interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let sub_interface_index = data.get_value_u32(Fields::SubInterfaceIndex as usize);
    let compartment_id = data.get_value_u32(Fields::CompartmentId as usize) as i32;

    ip_packet_layer::<ConnectionV6>(
        data,
        Direction::Outbound,
        interface_index,
        sub_interface_index,
        compartment_id,
    );
}

// In packet v6
pub fn ip_packet_layer_inbound_v6(data: CalloutData) {
    type Fields = layer::FieldsInboundIppacketV6;
    let interface_index = data.get_value_u32(Fields::InterfaceIndex as usize);
    let sub_interface_index = data.get_value_u32(Fields::SubInterfaceIndex as usize);
    let compartment_id = data.get_value_u32(Fields::CompartmentId as usize) as i32;

    ip_packet_layer::<ConnectionV6>(
        data,
        Direction::Inbound,
        interface_index,
        sub_interface_index,
        compartment_id,
    );
}

/// What one net buffer of a classify needs. A classify has a single action (and a single absorb
/// flag) for everything it carries, so these are combined over the whole chain in
/// `ip_packet_layer`, never written to the classify one by one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NbAction {
    /// The original may go out as it is.
    Permit,
    /// The original must not go out, and needs nothing else.
    Block,
    /// The original must not go out and is taken care of: a copy is held for user space or was
    /// injected redirected, or it is dropped on purpose.
    Absorb,
}

/// What injecting a copy of one of the classify's packets needs; the same for all of them.
struct InjectCtx {
    direction: Direction,
    ipv6: bool,
    interface_index: u32,
    sub_interface_index: u32,
    compartment_id: i32,
}

// ip_packet_layer generic function handling all packet callouts
fn ip_packet_layer<T: IpVersion>(
    mut data: CalloutData,
    direction: Direction,
    interface_index: u32,
    sub_interface_index: u32,
    compartment_id: i32,
) {
    // Get the current device object.
    let Some(device) = crate::entry::get_device() else {
        // Should never happen.
        return;
    };

    // Stop inspecting once the teardown has started. The event queue is already run down, so a
    // packet cached here would never get a verdict, and holding traffic with block_and_absorb
    // while the driver unloads would black-hole it. Permit instead.
    if device.is_shutting_down() {
        // This makes the connections created between driver unload and system shutdown invisible to user-space.
        // TODO: Is there anything we can do about it?
        data.action_permit();
        return;
    }

    // Allow previously injected packets.
    if device
        .injector
        .was_network_packet_injected_by_self(data.get_layer_data() as _, T::IS_IPV6)
    {
        data.action_permit();
        return;
    }

    let ctx = InjectCtx {
        direction,
        ipv6: T::IS_IPV6,
        interface_index,
        sub_interface_index,
        compartment_id,
    };
    let ip_header_size = data.get_ip_header_size();

    // A classify carries a list of net buffers (outbound, one send can be several packets), each
    // an independent packet with its own data offset and length, so all packet work is done per
    // net buffer. The packets usually share a flow and a verdict, but need not: a later fragment
    // has no key and is always let through, and a verdict can change between two packets. The
    // classify has one action, so each packet is decided on its own (`NbAction`) and the action
    // is set once, after the walk, the strictest one winning:
    // - any Absorb: block and absorb. A packet let through after that is copied and injected
    //   (a held first fragment followed by its later fragments).
    // - otherwise any Block: block. The other packets go with it (a blocked first fragment's
    //   later fragments are useless anyway).
    // - otherwise: permit.
    // A packet let through *before* the first Absorb is dropped with the list. That takes a later
    // fragment ahead of its first fragment, or a verdict changing mid-list; neither is documented
    // for this layer, and dropping fails closed (TCP retransmits).
    let mut seen_permit = false;
    let mut seen_block = false;
    let mut absorbing = false;

    for nbl in NetBufferListIter::new(data.get_layer_data() as _) {
        for mut nb in nbl.iter_net_buffers() {
            let action = match retreat_to_ip_header::<T>(&mut nb, direction, ip_header_size) {
                Ok(()) => net_buffer_action::<T>(device, &nb, &ctx),
                // A failed retreat leaves the offset at the transport header, so parsing on would
                // read a shifted packet and derive a key for the wrong connection. Drop it.
                Err(err) => {
                    err!("failed to retreat net buffer: {}", err);
                    NbAction::Absorb
                }
            };

            match action {
                NbAction::Permit if absorbing => inject_copy(device, &nb, &ctx),
                NbAction::Permit => seen_permit = true,
                NbAction::Block => seen_block = true,
                NbAction::Absorb => absorbing = true,
            }
            // `nb` drops here: an inbound retreat is undone.
        }
    }

    if absorbing {
        data.block_and_absorb();
    } else if seen_block {
        data.action_block();
    } else if seen_permit {
        data.action_permit();
    }
}

/// Inbound, a net buffer starts at the transport header: moves it back to the IP header for as
/// long as `nb` lives (it auto advances when dropped). Outbound it already starts there.
///
/// The IP header is not a fixed size: IPv4 may carry options and IPv6 may carry a chain of
/// extension headers, both of which sit between the start of the IP header and the transport
/// header. WFP reports the real distance in the ip header size metadata field, so retreating by
/// the fixed header length would land inside the header and every subsequent parse would read
/// shifted garbage. Fall back to the fixed length only if the field is absent, and ignore values
/// smaller than it as malformed.
fn retreat_to_ip_header<T: IpVersion>(
    nb: &mut NetBuffer,
    direction: Direction,
    ip_header_size: Option<u32>,
) -> Result<(), String> {
    if let Direction::Inbound = direction {
        let retreat_len = match ip_header_size {
            Some(size) if size >= T::HEADER_LEN => size,
            _ => T::HEADER_LEN,
        };
        nb.retreat(retreat_len, true)?;
    }
    Ok(())
}

/// Decides one packet of a classify, and does what a held or redirected packet needs (copy and
/// queue for user space, or copy, redirect and inject). Never touches the classify's action.
fn net_buffer_action<T: IpVersion>(device: &Device, nb: &NetBuffer, ctx: &InjectCtx) -> NbAction {
    let direction = ctx.direction;

    // Get key from packet.
    let key = match T::get_key_from_nb(nb, direction) {
        Ok(Some(key)) => key,
        // A fragment other than the first has no transport header to classify by. The first
        // fragment carries the decision: without it the datagram is never reassembled, and
        // inbound ALE sees the reassembled packet.
        Ok(None) => return NbAction::Permit,
        // A packet that cannot be keyed cannot be matched to its flow, so it is not let through:
        // with no action set WFP would fall through to the next filter, normally a permit, and a
        // blocked flow's packet would pass. This covers a truncated or malformed header, an IPv6
        // extension-header chain too long to walk, and an IPv6 first fragment that ends inside
        // the chain (RFC 8200 4.5 says to discard it). Block, not absorb: nothing is copied or
        // held, so there is nothing to answer or reinject.
        Err(err) => {
            warn!("failed to get key from net buffer: {}", err);
            return NbAction::Block;
        }
    };

    let mut process_id = 0;
    let packet_size = nb.get_data_length() as u64;

    if matches!(
        key.protocol,
        smoltcp::wire::IpProtocol::Tcp | smoltcp::wire::IpProtocol::Udp
    ) {
        // TCP and UDP connections are created by the ALE layer, except for an outbound
        // flow the cache has forgotten (below).

        // Check if there is already connection object. Everything needed from it is
        // taken while its port is locked.
        let found = T::with_connection(&device.connection_cache, &key, |conn| {
            conn.update_bandwidth_data(packet_size, direction);
            (
                conn.get_verdict(),
                conn.get_process_id(),
                conn.redirect_info(),
            )
        });
        if let Some((verdict, conn_process_id, redirect_info)) = found {
            // Connection object found.
            process_id = conn_process_id;

            match verdict {
                // Temporary verdicts are held below.
                Verdict::Undecided | Verdict::Accept | Verdict::Block | Verdict::Drop => {}
                Verdict::PermanentAccept => return NbAction::Permit,
                Verdict::PermanentBlock => return NbAction::Block,
                Verdict::Undeterminable | Verdict::PermanentDrop | Verdict::Failed => {
                    return NbAction::Absorb
                }
                Verdict::RedirectNameServer | Verdict::RedirectTunnel => {
                    if let Some(redirect_info) = redirect_info {
                        match clone_packet(
                            device,
                            nb,
                            direction,
                            ctx.ipv6,
                            key.is_loopback(),
                            ctx.interface_index,
                            ctx.sub_interface_index,
                            ctx.compartment_id,
                        ) {
                            Ok(mut packet) => {
                                let _ = packet.redirect(redirect_info);
                                if let Err(err) = device.inject_permitted_packet(packet) {
                                    err!("failed to inject packet: {}", err);
                                }
                            }
                            Err(err) => err!("failed to clone packet: {}", err),
                        }
                    }

                    // This will block the original packet. Even if injection failed.
                    return NbAction::Absorb;
                }
            }
        } else if matches!(direction, Direction::Inbound) {
            // An inbound packet without a connection continues to the ALE layer, which
            // creates the connection.
            //
            // TODO(stale-flows): the ALE layer only sees the first packet of a flow
            // Windows does not know yet. The inbound packets of an established flow the
            // cache has forgotten (evicted as stale, or cleared) pass it unexamined, until
            // the flow's next outbound packet has user space decide it again (below).
            // Deciding them here needs the owner, which this layer does not know.
            return NbAction::Permit;
        } else {
            // An outbound packet without a connection belongs to a flow the cache no
            // longer holds: one evicted as stale (see `clean_ended_connections`) or
            // cleared, whose socket is still open. While Windows keeps its own state for
            // the flow (a TCP connection or a connected UDP socket: as long as the socket
            // is open) it does not classify the flow at the ALE layer again, so this is
            // the only place it can be decided. Cache it undecided and send the packet to
            // user space like any other undecided one; dropping it here would cut the
            // flow off for good. The process id is unknown at this layer, so user space
            // resolves the owner from the tuple.
            //
            // The leftover packets of a closed connection land here too, once its cache
            // entry is gone; user space decides those as well.
            if let Err(err) = T::add_undecided_outbound(&device.connection_cache, &key) {
                err!("failed to add connection {}: {}", key, err);
                return NbAction::Absorb;
            }
        }
    }

    // Undecided (every protocol other than TCP / UDP, or a temporary verdict): hold a copy for
    // user space. The decision is not made yet; if anything fails, the packet is not let through.

    // User space is not keeping up: keep it blocked, without copying it.
    if device.is_backlogged() {
        return NbAction::Absorb;
    }

    match clone_packet(
        device,
        nb,
        direction,
        ctx.ipv6,
        key.is_loopback(),
        ctx.interface_index,
        ctx.sub_interface_index,
        ctx.compartment_id,
    ) {
        // Send to Userspace
        Ok(packet) => device.queue_packet(key, packet, process_id, direction, false),
        Err(err) => err!("failed to clone packet: {}", err),
    }
    NbAction::Absorb
}

/// Copies a packet that is let through but goes out of the stack with an absorbed classify, and
/// injects the copy as permitted. Its decision is made; user space is not asked.
fn inject_copy(device: &Device, nb: &NetBuffer, ctx: &InjectCtx) {
    // A later fragment has no key; take loopback from its IP header.
    let loopback = is_local_loopback(nb, ctx.ipv6, ctx.direction);
    match clone_packet(
        device,
        nb,
        ctx.direction,
        ctx.ipv6,
        loopback,
        ctx.interface_index,
        ctx.sub_interface_index,
        ctx.compartment_id,
    ) {
        Ok(packet) => {
            if let Err(err) = device.inject_permitted_packet(packet) {
                err!("failed to inject packet: {}", err);
            }
        }
        Err(err) => err!("failed to clone packet: {}", err),
    }
}

fn clone_packet(
    device: &Device,
    nb: &NetBuffer,
    direction: Direction,
    ipv6: bool,
    loopback: bool,
    interface_index: u32,
    sub_interface_index: u32,
    compartment_id: i32,
) -> Result<Packet, String> {
    // TODO: Large send (LSO). An outbound TCP packet can be up to 64 KB, left for the NIC to split
    // as the TcpLargeSendNetBufferListInfo of the original NBL says. The copy does not carry that
    // info, and `recalc_header_checksums` writes a full TCP checksum where LSO expects the
    // pseudo-header seed. Copy the info, and seed instead of recompute for LSO packets. Needs
    // testing on a real NIC with LSO enabled.
    let mut clone = nb.clone_as_nbl(&device.network_allocator)?;
    let inbound = match direction {
        Direction::Outbound => false,
        Direction::Inbound => true,
    };
    if let Some(data) = clone.get_data_mut() {
        recalc_header_checksums(data, ipv6);
    }
    Ok(Packet::PacketLayer(
        clone,
        InjectInfo {
            ipv6,
            inbound,
            loopback,
            interface_index,
            sub_interface_index,
            compartment_id,
        },
    ))
}
