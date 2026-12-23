use core::mem;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use alloc::{collections::VecDeque, string::String, vec::Vec};
use protocol::info::{ConnectionInfoV4, ConnectionInfoV6};
use smoltcp::wire::{IpAddress, IpProtocol};
use wdk::rw_spin_lock::Mutex;

use crate::{
    connection::{Direction, Key},
    device::Packet,
    event::Event,
};

pub const PACKET_MISSING_ID: u64 = u64::MAX;

/// The most packets held for a verdict at once. This bounds the memory a stalled user space can
/// make the driver hold to 3.75 MiB (the entry array, allocated at load) + packet payload.
/// Callers check `is_full` before capturing a packet, so concurrent callouts can overshoot it by
/// about one entry per processor.
pub const MAX_PENDING_PACKETS: usize = 32_768;

pub struct Entry<T> {
    pub value: T,
    id: u64,
    /// When the entry was pushed (`get_monotonic_ms`).
    queued_at_ms: u64,
}

pub struct IdCache {
    values: Mutex<VecDeque<Entry<(Key, Packet)>>>,
    // Interior-mutable so `push` can take `&self`: in the kernel multiple
    // callouts pend packets concurrently (the device is reached through a
    // shared global), so the cache must be safe under `&self`. The id is handed
    // out with `fetch_add` *while holding the values lock* (see `push`).
    next_id: AtomicU64,
    /// ALE-layer packets taken out by `pop_expired`.
    expired: AtomicUsize,
}

impl IdCache {
    /// Allocates the whole entry array now, so a push does not allocate it. Fails if the pool has
    /// no room for it, so the load fails instead of the allocation panicking.
    pub fn new() -> Result<Self, String> {
        let mut values = VecDeque::new();
        if values.try_reserve_exact(MAX_PENDING_PACKETS).is_err() {
            return Err(alloc::format!(
                "failed to allocate a packet cache of {} entries",
                MAX_PENDING_PACKETS
            ));
        }
        Ok(Self {
            values: Mutex::new(values),
            next_id: AtomicU64::new(1), // 0 is invalid id
            expired: AtomicUsize::new(0),
        })
    }

    /// Whether the cache holds `MAX_PENDING_PACKETS`, so no more packets should be captured.
    pub fn is_full(&self) -> bool {
        self.values.read_lock().len() >= MAX_PENDING_PACKETS
    }

    /// Adds a packet awaiting a verdict. Returns its id and the event that tells user space about
    /// it. `interface_index` is the interface the packet goes out of or came in on.
    pub fn push(
        &self,
        value: (Key, Packet),
        process_id: u64,
        direction: Direction,
        interface_index: u32,
        ale_layer: bool,
    ) -> (u64, Option<Event>) {
        // Assign the id and enqueue under the *same* lock. This keeps the deque
        // ordered by id (pop_id relies on `binary_search_by_key`) and makes
        // duplicate ids impossible even when two threads push concurrently --
        // assigning the id before the lock would let the push order invert
        // relative to id order and break the search invariant.
        let mut values = self.values.write_lock();
        let id = self.next_id.fetch_add(1, Ordering::SeqCst); // Assuming this will not overflow.
        let info = build_info(
            &value.0,
            id,
            process_id,
            direction,
            interface_index,
            &value.1,
            ale_layer,
        );
        // Taken under the lock too, so the deque is in time order as well as in id order.
        let queued_at_ms = wdk::utils::get_monotonic_ms();
        values.push_back(Entry {
            value,
            id,
            queued_at_ms,
        });

        // PACKET_MISSING_ID is not checked since there needs to be 18446744073709551614 connection created until it reaches that id.
        // Practically impossible and the impact is just one dropped packet.

        return (id, info);
    }

    pub fn pop_id(&self, id: u64) -> Option<(Key, Packet)> {
        if id == PACKET_MISSING_ID {
            return None;
        }

        let mut values = self.values.write_lock();
        if let Ok(index) = values.binary_search_by_key(&id, |val| val.id) {
            return Some(values.remove(index).unwrap().value);
        }
        None
    }

    /// Runs `f` on the payload of the packet `id`, holding the cache shared. `f` gets an empty
    /// payload when the packet is no longer cached, or there never was one.
    pub fn with_payload<R>(&self, id: u64, f: impl FnOnce(&[u8]) -> R) -> R {
        if id == PACKET_MISSING_ID {
            return f(&[]);
        }

        let values = self.values.read_lock();
        let payload = values
            .binary_search_by_key(&id, |val| val.id)
            .ok()
            .and_then(|index| get_payload(&values[index].value.1));
        f(payload.unwrap_or(&[]))
    }

    /// A copy of the payload of the packet `id`, which must be `len` bytes long. Empty if the
    /// packet is no longer cached or there is no memory for the copy.
    pub fn copy_payload(&self, id: u64, len: usize) -> Vec<u8> {
        let mut copy = Vec::new();
        if len == 0 {
            return copy;
        }
        // Allocated before the cache's lock is taken.
        if copy.try_reserve_exact(len).is_err() {
            crate::err!("no memory to copy a payload of {} bytes", len);
            return copy;
        }
        self.with_payload(id, |payload| {
            if payload.len() == len {
                copy.extend_from_slice(payload);
            }
        });
        copy
    }

    #[allow(dead_code)]
    pub fn get_entries_count(&self) -> usize {
        let values = self.values.read_lock();
        return values.len();
    }

    /// Ids of the packets currently waiting for a verdict, oldest first.
    pub fn pending_ids(&self) -> Vec<u64> {
        let values = self.values.read_lock();
        return values.iter().map(|entry| entry.id).collect();
    }

    /// Takes out every ALE-layer packet pushed before `cutoff_ms` (`get_monotonic_ms`). A cutoff of
    /// 0, which a caller's saturating subtraction gives while the clock is younger than its window,
    /// takes out nothing: no timestamp is below it, so a packet pushed at clock 0 is not old enough.
    ///
    /// Only ALE-layer packets expire. Each one is a pended or deferred classify that holds the
    /// connecting thread, or the connection, until it is completed, so it must be released even
    /// when user space never answers. A packet-layer packet is a copy whose original was already
    /// absorbed: nothing waits on it, so it stays until its verdict arrives or the cache is drained
    /// (`pop_all`), however long user space is suspended. `MAX_PENDING_PACKETS` bounds how many can
    /// pile up.
    pub fn pop_expired(&self, cutoff_ms: u64) -> Vec<(Key, Packet)> {
        let mut expired = Vec::new();
        let mut values = self.values.write_lock();
        // The deque is in time order, so the entries old enough form a prefix of it. The
        // packet-layer entries in that prefix stay in place, which keeps the deque in id order for
        // `pop_id`; they are walked over again on every pass, at most `MAX_PENDING_PACKETS` of them.
        let mut old = values.partition_point(|entry| entry.queued_at_ms < cutoff_ms);
        let mut index = 0;
        while index < old {
            if !matches!(values[index].value.1, Packet::AleLayer(_)) {
                index += 1;
                continue;
            }
            if let Some(entry) = values.remove(index) {
                expired.push(entry.value);
            }
            old -= 1;
        }
        self.expired.fetch_add(expired.len(), Ordering::Relaxed);
        expired
    }

    /// The number of ALE-layer packets that expired without a verdict.
    pub fn get_expired_count(&self) -> usize {
        self.expired.load(Ordering::Relaxed)
    }

    pub fn pop_all(&self) -> VecDeque<Entry<(Key, Packet)>> {
        let mut new_values = VecDeque::with_capacity(1);
        let mut values = self.values.write_lock();
        mem::swap(&mut *values, &mut new_values);

        return new_values;
    }
}

fn get_payload<'a>(packet: &'a Packet) -> Option<&'a [u8]> {
    match packet {
        Packet::PacketLayer(nbl, _) => nbl.get_data(),
        Packet::AleLayer(defer) => {
            let p = match defer {
                wdk::filter_engine::callout_data::ClassifyDefer::Initial(_, p) => p,
                wdk::filter_engine::callout_data::ClassifyDefer::Reauthorization(_, p) => p,
            };
            if let Some(tpl) = p {
                tpl.net_buffer_list_queue.get_data()
            } else {
                None
            }
        }
    }
}

/// Builds an informational-only event that carries no packet to reinject (it uses
/// [`PACKET_MISSING_ID`]). Used when the ALE layer only needs to tell user space about a
/// connection and its process id, leaving the real packet to be sent and reinjected by the
/// packet layer. This is the case for inbound loopback and for reauthorized outbound
/// connections (which cannot be pended).
pub fn build_info_only(
    key: &Key,
    process_id: u64,
    direction: Direction,
    interface_index: u32,
) -> Option<Event> {
    connection_event(
        key,
        PACKET_MISSING_ID,
        process_id,
        direction,
        interface_index,
        4, // Transport layer
        0,
    )
}

/// Builds the event that hands a captured packet to user space. It carries the payload length
/// only: the payload is copied from the packet cache when the event is read.
pub fn build_info(
    key: &Key,
    packet_id: u64,
    process_id: u64,
    direction: Direction,
    interface_index: u32,
    packet: &Packet,
    ale_layer: bool,
) -> Option<Event> {
    // Where the payload starts. Outbound ALE hands over the packet from its
    // transport header; inbound ALE is cloned after retreating over the IP and
    // transport headers (ale_callouts), and the packet layers see the IP header.
    let payload_layer = match (ale_layer, direction) {
        (true, Direction::Outbound) => 4, // Transport layer
        _ => 3,                           // Network layer
    };

    let payload_len = get_payload(packet).map_or(0, |payload| payload.len() as u32);

    connection_event(
        key,
        packet_id,
        process_id,
        direction,
        interface_index,
        payload_layer,
        payload_len,
    )
}

fn connection_event(
    key: &Key,
    id: u64,
    process_id: u64,
    direction: Direction,
    interface_index: u32,
    payload_layer: u8,
    payload_len: u32,
) -> Option<Event> {
    let (local_port, remote_port) = match key.protocol {
        IpProtocol::Tcp | IpProtocol::Udp => (key.local_port, key.remote_port),
        _ => (0, 0),
    };

    match (key.local_address, key.remote_address) {
        (IpAddress::Ipv6(local_ip), IpAddress::Ipv6(remote_ip)) if key.is_ipv6() => {
            Some(Event::ConnectionV6(ConnectionInfoV6 {
                id,
                process_id,
                direction: direction as u8,
                protocol: u8::from(key.protocol),
                local_ip: local_ip.octets(),
                remote_ip: remote_ip.octets(),
                local_port,
                remote_port,
                interface_index,
                payload_layer,
                payload_len,
            }))
        }
        (IpAddress::Ipv4(local_ip), IpAddress::Ipv4(remote_ip)) => {
            Some(Event::ConnectionV4(ConnectionInfoV4 {
                id,
                process_id,
                direction: direction as u8,
                protocol: u8::from(key.protocol),
                local_ip: local_ip.octets(),
                remote_ip: remote_ip.octets(),
                local_port,
                remote_port,
                interface_index,
                payload_layer,
                payload_len,
            }))
        }
        _ => None,
    }
}
