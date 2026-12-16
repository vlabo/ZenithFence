use crate::event::Event;
use alloc::string::{String, ToString};
use core::{
    fmt::{Debug, Display},
    sync::atomic::{AtomicU64, AtomicU8, Ordering},
};
use num::FromPrimitive;
use num_derive::FromPrimitive;
use protocol::info::{ConnectionEndV4, ConnectionEndV6, ConnectionUpdateV4, ConnectionUpdateV6};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Address, Ipv6Address};

pub static PM_DNS_PORT: u16 = 53;
pub static PM_SPN_PORT: u16 = 717;

// Make sure this in sync with the Go version
#[derive(Copy, Clone, FromPrimitive)]
#[repr(u8)]
#[rustfmt::skip]
pub enum Verdict {
    Undecided          = 0, // Undecided is the default status of new connections.
    Undeterminable     = 1,
    Accept             = 2,
    PermanentAccept    = 3,
    Block              = 4,
    PermanentBlock     = 5,
    Drop               = 6,
    PermanentDrop      = 7,
    RedirectNameServer = 8,
    RedirectTunnel     = 9,
    Failed             = 10,
}

impl Display for Verdict {
    #[rustfmt::skip]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Verdict::Undecided          => write!(f, "Undecided"),
            Verdict::Undeterminable     => write!(f, "Undeterminable"),
            Verdict::Accept             => write!(f, "Accept"),
            Verdict::PermanentAccept    => write!(f, "PermanentAccept"),
            Verdict::Block              => write!(f, "Block"),
            Verdict::PermanentBlock     => write!(f, "PermanentBlock"),
            Verdict::Drop               => write!(f, "Drop"),
            Verdict::PermanentDrop      => write!(f, "PermanentDrop"),
            Verdict::RedirectNameServer => write!(f, "RedirectNameServer"),
            Verdict::RedirectTunnel     => write!(f, "RedirectTunnel"),
            Verdict::Failed             => write!(f, "Failed"),
        }
    }
}

#[allow(dead_code)]
impl Verdict {
    /// Returns true if the verdict is a redirect.
    pub fn is_redirect(&self) -> bool {
        matches!(self, Verdict::RedirectNameServer | Verdict::RedirectTunnel)
    }

    /// Returns true if the verdict is a permanent verdict.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Verdict::PermanentAccept
                | Verdict::PermanentBlock
                | Verdict::PermanentDrop
                | Verdict::RedirectNameServer
                | Verdict::RedirectTunnel
        )
    }
}

/// Direction of the connection.
#[derive(Copy, Clone, FromPrimitive)]
#[repr(u8)]
pub enum Direction {
    Outbound = 0,
    Inbound = 1,
}

impl Display for Direction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Direction::Outbound => write!(f, "Outbound"),
            Direction::Inbound => write!(f, "Inbound"),
        }
    }
}

impl Debug for Direction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self)
    }
}

pub trait Connection {
    /// What tells apart the connections on one local port (the cache slot already fixes the
    /// protocol and the local port). The cache keeps it inline, next to the pointer to the
    /// connection, so a lookup scans contiguous memory and only dereferences the match.
    type CompactKey: Copy + PartialEq;

    /// The compact key of this connection.
    fn compact_key(&self) -> Self::CompactKey;
    /// The compact key of `key`, or `None` if `key` is of the other IP version.
    fn compact_key_of(key: &Key) -> Option<Self::CompactKey>;

    fn redirect_info(&self) -> Option<RedirectInfo> {
        let redirect_address = if self.is_ipv6() {
            IpAddress::Ipv6(Ipv6Address::LOCALHOST)
        } else {
            IpAddress::Ipv4(Ipv4Address::LOCALHOST)
        };

        match self.get_verdict() {
            Verdict::RedirectNameServer => Some(RedirectInfo {
                local_address: self.get_local_address(),
                remote_address: self.get_remote_address(),
                remote_port: self.get_remote_port(),
                redirect_port: PM_DNS_PORT,
                unify: false,
                redirect_address,
            }),
            Verdict::RedirectTunnel => Some(RedirectInfo {
                local_address: self.get_local_address(),
                remote_address: self.get_remote_address(),
                remote_port: self.get_remote_port(),
                redirect_port: PM_SPN_PORT,
                unify: true,
                redirect_address,
            }),
            _ => None,
        }
    }

    /// Returns true if the connection is equal to the given key for redirecting. The key is considered equal if the remote port and address are equal.
    fn redirect_equals(&self, key: &Key) -> bool;
    /// Returns the protocol of the connection.
    fn get_protocol(&self) -> IpProtocol;
    /// Returns the verdict of the connection.
    fn get_verdict(&self) -> Verdict;
    /// Returns the local address of the connection.
    fn get_local_address(&self) -> IpAddress;
    /// Returns the local port of the connection.
    fn get_local_port(&self) -> u16;
    /// Returns the remote address of the connection.
    fn get_remote_address(&self) -> IpAddress;
    /// Returns the remote port of the connection.
    fn get_remote_port(&self) -> u16;
    /// Returns true if the connection is an IPv6 connection.
    fn is_ipv6(&self) -> bool;
    /// Returns the direction of the connection.
    fn get_direction(&self) -> Direction;
    // Returns the process id of the connection.
    fn get_process_id(&self) -> u64;
    /// Ends the connection at `timestamp`, unless it has already ended. Returns true only for the
    /// call that ended it, so its end is reported once whatever signals arrive (endpoint closure,
    /// port release, both, on any CPU) and the first end time is kept.
    fn end(&self, timestamp: u64) -> bool;
    /// Returns true if the connection has ended.
    fn has_ended(&self) -> bool {
        self.get_end_time() > 0
    }
    /// Returns the timestamp when the connection ended.
    fn get_end_time(&self) -> u64;
    /// Returns the timestamp when the connection was last accessed.
    fn get_last_accessed_time(&self) -> u64;
    /// Sets the timestamp when the connection was last accessed.
    fn set_last_accessed_time(&self, timestamp: u64);
    fn set_verdict(&self, verdict: Verdict);
    /// Sets the verdict to `new` only if it is `current`. Returns whether it did.
    fn replace_verdict(&self, current: Verdict, new: Verdict) -> bool;

    fn get_bandwidth_usage(&self) -> &BandwidthUsage;

    /// The event that tells user space the connection ended, with its final counters.
    fn end_info(&self, process_id: u64) -> Event;
    /// The event that reports the connection's counters (GetConnectionsUpdate).
    fn update_info(&self) -> Event;

    fn update_bandwidth_data(&self, bytes: u64, direction: Direction) {
        // Update bandwidth usage.
        match direction {
            Direction::Inbound => {
                // Inbound traffic.
                self.get_bandwidth_usage()
                    .rx_packets
                    .fetch_add(1, Ordering::SeqCst);
                self.get_bandwidth_usage()
                    .rx_bytes
                    .fetch_add(bytes, Ordering::SeqCst);
            }
            Direction::Outbound => {
                // Outbound traffic.
                self.get_bandwidth_usage()
                    .tx_packets
                    .fetch_add(1, Ordering::SeqCst);
                self.get_bandwidth_usage()
                    .tx_bytes
                    .fetch_add(bytes, Ordering::SeqCst);
            }
        }
    }
}

pub struct BandwidthUsage {
    pub rx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
}

impl Clone for BandwidthUsage {
    fn clone(&self) -> Self {
        Self {
            rx_bytes: AtomicU64::new(self.rx_bytes.load(Ordering::SeqCst)),
            rx_packets: AtomicU64::new(self.rx_packets.load(Ordering::SeqCst)),
            tx_bytes: AtomicU64::new(self.tx_bytes.load(Ordering::SeqCst)),
            tx_packets: AtomicU64::new(self.tx_packets.load(Ordering::SeqCst)),
        }
    }
}

impl BandwidthUsage {
    /// Accumulates another counter set into this one. Used when merging a
    /// duplicate connection so its traffic accounting is not lost.
    pub(crate) fn add_from(&self, other: &BandwidthUsage) {
        self.rx_bytes
            .fetch_add(other.rx_bytes.load(Ordering::SeqCst), Ordering::SeqCst);
        self.rx_packets
            .fetch_add(other.rx_packets.load(Ordering::SeqCst), Ordering::SeqCst);
        self.tx_bytes
            .fetch_add(other.tx_bytes.load(Ordering::SeqCst), Ordering::SeqCst);
        self.tx_packets
            .fetch_add(other.tx_packets.load(Ordering::SeqCst), Ordering::SeqCst);
    }
}

pub struct ConnectionV4 {
    pub(crate) protocol: IpProtocol,
    pub(crate) local_address: Ipv4Address,
    pub(crate) local_port: u16,
    pub(crate) remote_address: Ipv4Address,
    pub(crate) remote_port: u16,
    pub(crate) verdict: AtomicU8,
    pub(crate) last_accessed_timestamp: AtomicU64,
    pub(crate) bandwidth_usage: BandwidthUsage,
    pub(crate) process_id: u64,
    pub(crate) end_timestamp: AtomicU64,
    pub(crate) direction: Direction,
}

pub struct ConnectionV6 {
    pub(crate) protocol: IpProtocol,
    pub(crate) local_address: Ipv6Address,
    pub(crate) local_port: u16,
    pub(crate) remote_address: Ipv6Address,
    pub(crate) remote_port: u16,
    pub(crate) verdict: AtomicU8,
    pub(crate) last_accessed_timestamp: AtomicU64,
    pub(crate) bandwidth_usage: BandwidthUsage,
    pub(crate) process_id: u64,
    pub(crate) end_timestamp: AtomicU64,
    pub(crate) direction: Direction,
}

/// `Connection::CompactKey` of an IPv4 connection.
#[derive(Copy, Clone, PartialEq)]
pub struct CompactKeyV4 {
    local_address: Ipv4Address,
    remote_address: Ipv4Address,
    remote_port: u16,
}

/// `Connection::CompactKey` of an IPv6 connection.
#[derive(Copy, Clone, PartialEq)]
pub struct CompactKeyV6 {
    local_address: Ipv6Address,
    remote_address: Ipv6Address,
    remote_port: u16,
}

#[derive(Debug)]
pub struct RedirectInfo {
    pub(crate) local_address: IpAddress,
    pub(crate) remote_address: IpAddress,
    pub(crate) remote_port: u16,
    pub(crate) redirect_port: u16,
    pub(crate) unify: bool,
    pub(crate) redirect_address: IpAddress,
}

impl ConnectionV4 {
    /// Creates a new ipv4 connection from the given key.
    pub fn from_key(key: &Key, process_id: u64, direction: Direction) -> Result<Self, String> {
        let IpAddress::Ipv4(local_address) = key.local_address else {
            return Err("wrong ip address version".to_string());
        };

        let IpAddress::Ipv4(remote_address) = key.remote_address else {
            return Err("wrong ip address version".to_string());
        };

        let timestamp = wdk::utils::get_monotonic_ms();

        Ok(Self {
            protocol: key.protocol,
            local_address,
            local_port: key.local_port,
            remote_address,
            remote_port: key.remote_port,
            verdict: AtomicU8::new(Verdict::Undecided as u8),
            last_accessed_timestamp: AtomicU64::new(timestamp),
            bandwidth_usage: BandwidthUsage {
                rx_bytes: AtomicU64::new(0),
                rx_packets: AtomicU64::new(0),
                tx_bytes: AtomicU64::new(0),
                tx_packets: AtomicU64::new(0),
            },
            process_id,
            direction,
            end_timestamp: AtomicU64::new(0),
        })
    }
}

impl Connection for ConnectionV4 {
    type CompactKey = CompactKeyV4;

    fn compact_key(&self) -> CompactKeyV4 {
        CompactKeyV4 {
            local_address: self.local_address,
            remote_address: self.remote_address,
            remote_port: self.remote_port,
        }
    }

    fn compact_key_of(key: &Key) -> Option<CompactKeyV4> {
        match (key.local_address, key.remote_address) {
            (IpAddress::Ipv4(local_address), IpAddress::Ipv4(remote_address)) => {
                Some(CompactKeyV4 {
                    local_address,
                    remote_address,
                    remote_port: key.remote_port,
                })
            }
            _ => None,
        }
    }

    fn redirect_equals(&self, key: &Key) -> bool {
        match FromPrimitive::from_u8(self.verdict.load(Ordering::SeqCst)) {
            Some(Verdict::RedirectNameServer) => {
                if key.remote_port != PM_DNS_PORT {
                    return false;
                }

                match key.remote_address {
                    IpAddress::Ipv4(a) => a.is_loopback(),
                    IpAddress::Ipv6(_) => false,
                }
            }
            Some(Verdict::RedirectTunnel) => {
                if key.remote_port != PM_SPN_PORT {
                    return false;
                }
                key.local_address.eq(&key.remote_address)
            }
            _ => false,
        }
    }

    fn get_protocol(&self) -> IpProtocol {
        self.protocol
    }

    fn get_verdict(&self) -> Verdict {
        use num_traits::FromPrimitive;
        Verdict::from_u8(self.verdict.load(Ordering::SeqCst)).unwrap_or(Verdict::Undecided)
    }

    fn get_local_address(&self) -> IpAddress {
        IpAddress::Ipv4(self.local_address)
    }

    fn get_local_port(&self) -> u16 {
        self.local_port
    }

    fn get_remote_address(&self) -> IpAddress {
        IpAddress::Ipv4(self.remote_address)
    }

    fn get_remote_port(&self) -> u16 {
        self.remote_port
    }

    fn is_ipv6(&self) -> bool {
        false
    }

    fn get_process_id(&self) -> u64 {
        self.process_id
    }

    fn get_direction(&self) -> Direction {
        self.direction
    }

    fn end(&self, timestamp: u64) -> bool {
        // 0 means "not ended" (`has_ended`), so an end at clock 0 is stored as 1.
        self.end_timestamp
            .compare_exchange(0, timestamp.max(1), Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn get_end_time(&self) -> u64 {
        self.end_timestamp.load(Ordering::SeqCst)
    }

    fn get_last_accessed_time(&self) -> u64 {
        self.last_accessed_timestamp.load(Ordering::SeqCst)
    }

    fn set_last_accessed_time(&self, timestamp: u64) {
        self.last_accessed_timestamp
            .store(timestamp, Ordering::SeqCst);
    }

    fn set_verdict(&self, verdict: Verdict) {
        self.verdict.store(verdict as u8, Ordering::SeqCst);
    }

    fn replace_verdict(&self, current: Verdict, new: Verdict) -> bool {
        self.verdict
            .compare_exchange(current as u8, new as u8, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn get_bandwidth_usage(&self) -> &BandwidthUsage {
        &self.bandwidth_usage
    }

    fn end_info(&self, process_id: u64) -> Event {
        let bandwidth = &self.bandwidth_usage;
        Event::EndV4(ConnectionEndV4 {
            process_id,
            direction: self.direction as u8,
            protocol: self.protocol.into(),
            local_ip: self.local_address.octets(),
            remote_ip: self.remote_address.octets(),
            local_port: self.local_port,
            remote_port: self.remote_port,
            rx_bytes: bandwidth.rx_bytes.load(Ordering::SeqCst),
            rx_packets: bandwidth.rx_packets.load(Ordering::SeqCst),
            tx_bytes: bandwidth.tx_bytes.load(Ordering::SeqCst),
            tx_packets: bandwidth.tx_packets.load(Ordering::SeqCst),
        })
    }

    fn update_info(&self) -> Event {
        let bandwidth = &self.bandwidth_usage;
        Event::UpdateV4(ConnectionUpdateV4 {
            protocol: self.protocol.into(),
            local_ip: self.local_address.octets(),
            remote_ip: self.remote_address.octets(),
            local_port: self.local_port,
            remote_port: self.remote_port,
            rx_bytes: bandwidth.rx_bytes.load(Ordering::SeqCst),
            rx_packets: bandwidth.rx_packets.load(Ordering::SeqCst),
            tx_bytes: bandwidth.tx_bytes.load(Ordering::SeqCst),
            tx_packets: bandwidth.tx_packets.load(Ordering::SeqCst),
        })
    }
}

impl Clone for ConnectionV4 {
    fn clone(&self) -> Self {
        Self {
            protocol: self.protocol,
            local_address: self.local_address,
            local_port: self.local_port,
            remote_address: self.remote_address,
            remote_port: self.remote_port,
            verdict: AtomicU8::new(self.verdict.load(Ordering::SeqCst)),
            bandwidth_usage: self.bandwidth_usage.clone(),
            last_accessed_timestamp: AtomicU64::new(
                self.last_accessed_timestamp.load(Ordering::SeqCst),
            ),
            process_id: self.process_id,
            end_timestamp: AtomicU64::new(self.end_timestamp.load(Ordering::SeqCst)),
            direction: self.direction,
        }
    }
}

impl ConnectionV6 {
    /// Creates a new ipv6 connection from the given key.
    pub fn from_key(key: &Key, process_id: u64, direction: Direction) -> Result<Self, String> {
        let IpAddress::Ipv6(local_address) = key.local_address else {
            return Err("wrong ip address version".to_string());
        };

        let IpAddress::Ipv6(remote_address) = key.remote_address else {
            return Err("wrong ip address version".to_string());
        };
        let timestamp = wdk::utils::get_monotonic_ms();

        Ok(Self {
            protocol: key.protocol,
            local_address,
            local_port: key.local_port,
            remote_address,
            remote_port: key.remote_port,
            verdict: AtomicU8::new(Verdict::Undecided as u8),
            last_accessed_timestamp: AtomicU64::new(timestamp),
            bandwidth_usage: BandwidthUsage {
                rx_bytes: AtomicU64::new(0),
                rx_packets: AtomicU64::new(0),
                tx_bytes: AtomicU64::new(0),
                tx_packets: AtomicU64::new(0),
            },
            process_id,
            direction,
            end_timestamp: AtomicU64::new(0),
        })
    }
}

impl Connection for ConnectionV6 {
    type CompactKey = CompactKeyV6;

    fn compact_key(&self) -> CompactKeyV6 {
        CompactKeyV6 {
            local_address: self.local_address,
            remote_address: self.remote_address,
            remote_port: self.remote_port,
        }
    }

    fn compact_key_of(key: &Key) -> Option<CompactKeyV6> {
        match (key.local_address, key.remote_address) {
            (IpAddress::Ipv6(local_address), IpAddress::Ipv6(remote_address)) => {
                Some(CompactKeyV6 {
                    local_address,
                    remote_address,
                    remote_port: key.remote_port,
                })
            }
            _ => None,
        }
    }

    fn redirect_equals(&self, key: &Key) -> bool {
        match Verdict::from_u8(self.verdict.load(Ordering::SeqCst)) {
            Some(Verdict::RedirectNameServer) => {
                if key.remote_port != PM_DNS_PORT {
                    return false;
                }

                match key.remote_address {
                    IpAddress::Ipv4(_) => false,
                    IpAddress::Ipv6(a) => a.is_loopback(),
                }
            }
            Some(Verdict::RedirectTunnel) => {
                if key.remote_port != PM_SPN_PORT {
                    return false;
                }
                key.local_address.eq(&key.remote_address)
            }
            _ => false,
        }
    }

    fn get_protocol(&self) -> IpProtocol {
        self.protocol
    }

    fn get_verdict(&self) -> Verdict {
        use num_traits::FromPrimitive;
        Verdict::from_u8(self.verdict.load(Ordering::SeqCst)).unwrap_or(Verdict::Undecided)
    }

    fn get_local_address(&self) -> IpAddress {
        IpAddress::Ipv6(self.local_address)
    }

    fn get_local_port(&self) -> u16 {
        self.local_port
    }

    fn get_remote_address(&self) -> IpAddress {
        IpAddress::Ipv6(self.remote_address)
    }

    fn get_remote_port(&self) -> u16 {
        self.remote_port
    }

    fn is_ipv6(&self) -> bool {
        true
    }

    fn get_process_id(&self) -> u64 {
        self.process_id
    }

    fn get_direction(&self) -> Direction {
        self.direction
    }

    fn end(&self, timestamp: u64) -> bool {
        // 0 means "not ended" (`has_ended`), so an end at clock 0 is stored as 1.
        self.end_timestamp
            .compare_exchange(0, timestamp.max(1), Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn get_end_time(&self) -> u64 {
        self.end_timestamp.load(Ordering::SeqCst)
    }

    fn get_last_accessed_time(&self) -> u64 {
        self.last_accessed_timestamp.load(Ordering::SeqCst)
    }

    fn set_last_accessed_time(&self, timestamp: u64) {
        self.last_accessed_timestamp
            .store(timestamp, Ordering::SeqCst);
    }

    fn set_verdict(&self, verdict: Verdict) {
        self.verdict.store(verdict as u8, Ordering::SeqCst);
    }

    fn replace_verdict(&self, current: Verdict, new: Verdict) -> bool {
        self.verdict
            .compare_exchange(current as u8, new as u8, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn get_bandwidth_usage(&self) -> &BandwidthUsage {
        &self.bandwidth_usage
    }

    fn end_info(&self, process_id: u64) -> Event {
        let bandwidth = &self.bandwidth_usage;
        Event::EndV6(ConnectionEndV6 {
            process_id,
            direction: self.direction as u8,
            protocol: self.protocol.into(),
            local_ip: self.local_address.octets(),
            remote_ip: self.remote_address.octets(),
            local_port: self.local_port,
            remote_port: self.remote_port,
            rx_bytes: bandwidth.rx_bytes.load(Ordering::SeqCst),
            rx_packets: bandwidth.rx_packets.load(Ordering::SeqCst),
            tx_bytes: bandwidth.tx_bytes.load(Ordering::SeqCst),
            tx_packets: bandwidth.tx_packets.load(Ordering::SeqCst),
        })
    }

    fn update_info(&self) -> Event {
        let bandwidth = &self.bandwidth_usage;
        Event::UpdateV6(ConnectionUpdateV6 {
            protocol: self.protocol.into(),
            local_ip: self.local_address.octets(),
            remote_ip: self.remote_address.octets(),
            local_port: self.local_port,
            remote_port: self.remote_port,
            rx_bytes: bandwidth.rx_bytes.load(Ordering::SeqCst),
            rx_packets: bandwidth.rx_packets.load(Ordering::SeqCst),
            tx_bytes: bandwidth.tx_bytes.load(Ordering::SeqCst),
            tx_packets: bandwidth.tx_packets.load(Ordering::SeqCst),
        })
    }
}

impl Clone for ConnectionV6 {
    fn clone(&self) -> Self {
        Self {
            protocol: self.protocol,
            local_address: self.local_address,
            local_port: self.local_port,
            remote_address: self.remote_address,
            remote_port: self.remote_port,
            verdict: AtomicU8::new(self.verdict.load(Ordering::SeqCst)),
            bandwidth_usage: self.bandwidth_usage.clone(),
            last_accessed_timestamp: AtomicU64::new(
                self.last_accessed_timestamp.load(Ordering::SeqCst),
            ),
            process_id: self.process_id,
            end_timestamp: AtomicU64::new(self.end_timestamp.load(Ordering::SeqCst)),
            direction: self.direction,
        }
    }
}

#[derive(Clone, Copy, PartialEq, PartialOrd, Eq, Ord)]
pub struct Key {
    pub protocol: IpProtocol,
    pub local_address: IpAddress,
    pub local_port: u16,
    pub remote_address: IpAddress,
    pub remote_port: u16,
}

impl core::fmt::Display for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "p: {} l: {}:{} r: {}:{}",
            self.protocol,
            self.local_address,
            self.local_port,
            self.remote_address,
            self.remote_port
        )
    }
}

impl Key {
    pub fn is_ipv6(&self) -> bool {
        match self.local_address {
            IpAddress::Ipv4(_) => false,
            IpAddress::Ipv6(_) => true,
        }
    }

    pub fn is_loopback(&self) -> bool {
        match self.local_address {
            IpAddress::Ipv4(ip) => ip.is_loopback(),
            IpAddress::Ipv6(ip) => ip.is_loopback(),
        }
    }

    #[allow(dead_code)]
    pub fn reverse(&self) -> Key {
        Key {
            protocol: self.protocol,
            local_address: self.remote_address,
            local_port: self.remote_port,
            remote_address: self.local_address,
            remote_port: self.local_port,
        }
    }
}
