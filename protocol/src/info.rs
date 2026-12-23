//! Events from the driver to user space.
//!
//! Every event goes on the wire as one frame:
//!
//! ```text
//! [info type: u8][data size: u32 LE][data]
//! ```
//!
//! `data` is one of the `#[repr(C, packed)]` structs below, sent as it is in memory. A connection
//! event's struct ends with `payload_len`, and that many bytes of the packet follow it. A log
//! line is `[severity: u8][text]`.
//!
//! The wire format is little-endian, and the structs are copied byte for byte, so this only
//! builds for little-endian targets (the driver is amd64 only).

use alloc::vec::Vec;
use zerocopy::{Immutable, IntoBytes};

#[cfg(not(target_endian = "little"))]
compile_error!("the event structs are sent as they are in memory, which must be little-endian");

/// The first byte of every frame: which event the data is.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InfoType {
    LogLine = 0,
    ConnectionIpv4 = 1,
    ConnectionIpv6 = 2,
    ConnectionEndEventV4 = 3,
    ConnectionEndEventV6 = 4,
    ConnectionUpdateEventV4 = 5,
    ConnectionUpdateEventV6 = 6,
    ConnectionUpdateEnd = 7,
}

/// The bytes in front of every event's data: the info type (u8) and the data size (u32).
pub const HEADER_SIZE: usize = 5;

// ---- Where events are written ---------------------------------------------------------------

/// Where an event is serialized to: a `Vec` that grows to fit it, or a `Writer` over a fixed
/// buffer.
pub trait Sink {
    fn put(&mut self, bytes: &[u8]);
    fn put_zeros(&mut self, count: usize);
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn put_zeros(&mut self, count: usize) {
        self.resize(self.len() + count, 0);
    }
}

/// Serializes an event into a fixed buffer, without allocating. The first `skip` bytes of the
/// event are left out (an earlier read sent them), and so is whatever does not fit in the buffer,
/// so an event too big for one read is sent across several.
pub struct Writer<'a> {
    buffer: &'a mut [u8],
    /// Bytes written into `buffer`. Never more than its length.
    written: usize,
    /// Bytes of the event still to leave out before writing starts.
    skip: usize,
}

impl<'a> Writer<'a> {
    pub fn new(buffer: &'a mut [u8], skip: usize) -> Self {
        Self {
            buffer,
            written: 0,
            skip,
        }
    }

    /// The bytes written into the buffer.
    pub fn written(&self) -> usize {
        self.written
    }

    /// Leaves out what is still to skip of the next `count` bytes. Returns how many are left to
    /// write.
    fn skip(&mut self, count: usize) -> usize {
        let skipped = count.min(self.skip);
        self.skip -= skipped;
        count - skipped
    }

    /// Takes room for up to `count` more bytes, as much as the buffer has left.
    fn take(&mut self, count: usize) -> &mut [u8] {
        let start = self.written;
        self.written += count.min(self.buffer.len() - start);
        &mut self.buffer[start..self.written]
    }
}

impl Sink for Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let left = self.skip(bytes.len());
        let bytes = &bytes[bytes.len() - left..];
        let room = self.take(left);
        let count = room.len();
        room.copy_from_slice(&bytes[..count]);
    }

    fn put_zeros(&mut self, count: usize) {
        let left = self.skip(count);
        self.take(left).fill(0);
    }
}

/// Writes the frame header of an event whose data is `data_size` bytes.
fn write_header(sink: &mut impl Sink, info_type: InfoType, data_size: usize) {
    sink.put(&[info_type as u8]);
    sink.put(&(data_size as u32).to_le_bytes());
}

// ---- Fixed-size events ----------------------------------------------------------------------

/// An event whose data is a packed struct, sent as it is in memory, followed by `payload_len()`
/// bytes of payload (only connection events carry one).
pub trait InfoEvent: IntoBytes + Immutable + Sized {
    const INFO_TYPE: InfoType;

    /// The bytes that follow the struct.
    fn payload_len(&self) -> usize {
        0
    }

    /// The size of the serialized event, header and payload included.
    fn serialized_size(&self) -> usize {
        HEADER_SIZE + size_of::<Self>() + self.payload_len()
    }

    /// Writes the event followed by `payload`. A `payload` that is not `payload_len()` bytes
    /// long (the packet is gone) is written as zeros, so the stream keeps its framing. Events
    /// without a payload take `&[]`.
    fn write(&self, sink: &mut impl Sink, payload: &[u8]) {
        let payload_len = self.payload_len();
        write_header(sink, Self::INFO_TYPE, size_of::<Self>() + payload_len);
        sink.put(self.as_bytes());
        if payload.len() == payload_len {
            sink.put(payload);
        } else {
            sink.put_zeros(payload_len);
        }
    }

    /// The serialized event, in a buffer of its own.
    fn to_vec(&self, payload: &[u8]) -> Vec<u8> {
        let mut vec = Vec::with_capacity(self.serialized_size());
        self.write(&mut vec, payload);
        vec
    }
}

/// A new connection (IPv4), or a packet of one that waits for a verdict. `payload_len` bytes of
/// the packet follow it.
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, Clone, Copy, Debug)]
pub struct ConnectionInfoV4 {
    /// The id a verdict for the packet refers to. `u64::MAX`: an info-only event, no packet.
    pub id: u64,
    pub process_id: u64,
    pub direction: u8,
    pub protocol: u8,
    pub local_ip: [u8; 4],
    pub remote_ip: [u8; 4],
    pub local_port: u16,
    pub remote_port: u16,
    /// The index (`IF_INDEX`) of the network interface the packet goes out of or came in on.
    /// 0 if not known.
    pub interface_index: u32,
    /// Where the payload starts: 3 at the IP header, 4 at the transport payload.
    pub payload_layer: u8,
    pub payload_len: u32,
}

/// A new connection (IPv6), or a packet of one that waits for a verdict. See
/// [`ConnectionInfoV4`].
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, Clone, Copy, Debug)]
pub struct ConnectionInfoV6 {
    pub id: u64,
    pub process_id: u64,
    pub direction: u8,
    pub protocol: u8,
    pub local_ip: [u8; 16],
    pub remote_ip: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub interface_index: u32,
    pub payload_layer: u8,
    pub payload_len: u32,
}

/// A connection ended (IPv4), with its final counters.
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, Clone, Copy, Debug)]
pub struct ConnectionEndV4 {
    pub process_id: u64,
    pub direction: u8,
    pub protocol: u8,
    pub local_ip: [u8; 4],
    pub remote_ip: [u8; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

/// A connection ended (IPv6), with its final counters.
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, Clone, Copy, Debug)]
pub struct ConnectionEndV6 {
    pub process_id: u64,
    pub direction: u8,
    pub protocol: u8,
    pub local_ip: [u8; 16],
    pub remote_ip: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

/// The counters of a connection (IPv4), for GetConnectionsUpdate.
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, Clone, Copy, Debug)]
pub struct ConnectionUpdateV4 {
    pub protocol: u8,
    pub local_ip: [u8; 4],
    pub remote_ip: [u8; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

/// The counters of a connection (IPv6), for GetConnectionsUpdate.
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, Clone, Copy, Debug)]
pub struct ConnectionUpdateV6 {
    pub protocol: u8,
    pub local_ip: [u8; 16],
    pub remote_ip: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
}

/// Signals the end of connection updates. `timestamp` is the driver's clock when the update was
/// taken; user space passes it back unchanged with the next GetConnectionsUpdate request.
#[repr(C, packed)]
#[derive(IntoBytes, Immutable, Clone, Copy, Debug)]
pub struct ConnectionUpdateEnd {
    pub timestamp: u64,
}

impl InfoEvent for ConnectionInfoV4 {
    const INFO_TYPE: InfoType = InfoType::ConnectionIpv4;
    fn payload_len(&self) -> usize {
        self.payload_len as usize
    }
}

impl InfoEvent for ConnectionInfoV6 {
    const INFO_TYPE: InfoType = InfoType::ConnectionIpv6;
    fn payload_len(&self) -> usize {
        self.payload_len as usize
    }
}

impl InfoEvent for ConnectionEndV4 {
    const INFO_TYPE: InfoType = InfoType::ConnectionEndEventV4;
}

impl InfoEvent for ConnectionEndV6 {
    const INFO_TYPE: InfoType = InfoType::ConnectionEndEventV6;
}

impl InfoEvent for ConnectionUpdateV4 {
    const INFO_TYPE: InfoType = InfoType::ConnectionUpdateEventV4;
}

impl InfoEvent for ConnectionUpdateV6 {
    const INFO_TYPE: InfoType = InfoType::ConnectionUpdateEventV6;
}

impl InfoEvent for ConnectionUpdateEnd {
    const INFO_TYPE: InfoType = InfoType::ConnectionUpdateEnd;
}

// ---- Log lines ------------------------------------------------------------------------------

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Severity {
    Trace = 1,
    Debug = 2,
    Info = 3,
    Warning = 4,
    Error = 5,
    Critical = 6,
    Disabled = 7,
}

/// A log line event, serialized as its text is written (`core::fmt::Write`). Unlike the other
/// events it has a buffer of its own: log lines are rare and their length varies.
pub struct LogLine(Vec<u8>);

impl LogLine {
    /// The most bytes a line grows to; text past it is dropped.
    const MAX_CAPACITY: usize = 500;

    /// An empty line, with room for `capacity` bytes of text.
    pub fn new(severity: Severity, capacity: usize) -> Self {
        let mut vec = Vec::with_capacity(HEADER_SIZE + 1 + capacity);
        write_header(&mut vec, InfoType::LogLine, 1);
        vec.push(severity as u8);
        Self(vec)
    }

    /// The serialized event, header included.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The size of the serialized event, header included.
    pub fn serialized_size(&self) -> usize {
        self.0.len()
    }

    pub fn write(&self, sink: &mut impl Sink) {
        sink.put(&self.0);
    }

    /// Sets the header's data size to what the buffer holds.
    fn update_size(&mut self) {
        let size = (self.0.len() - HEADER_SIZE) as u32;
        self.0[1..HEADER_SIZE].copy_from_slice(&size.to_le_bytes());
    }
}

impl core::fmt::Write for LogLine {
    fn write_str(&mut self, s: &str) -> Result<(), core::fmt::Error> {
        let space_left = self.0.capacity() - self.0.len();
        if s.len() > space_left {
            if self.0.capacity() < Self::MAX_CAPACITY {
                self.0.reserve(Self::MAX_CAPACITY);
            } else {
                return Ok(());
            }
        }

        self.0.extend_from_slice(s.as_bytes());
        self.update_size();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire layout: every struct is exactly as long as its fields, so nothing is padded.
    #[test]
    fn struct_sizes() {
        assert_eq!(
            size_of::<ConnectionInfoV4>(),
            8 + 8 + 1 + 1 + 4 + 4 + 2 + 2 + 4 + 1 + 4
        );
        assert_eq!(
            size_of::<ConnectionInfoV6>(),
            8 + 8 + 1 + 1 + 16 + 16 + 2 + 2 + 4 + 1 + 4
        );
        assert_eq!(
            size_of::<ConnectionEndV4>(),
            8 + 1 + 1 + 4 + 4 + 2 + 2 + 4 * 8
        );
        assert_eq!(
            size_of::<ConnectionEndV6>(),
            8 + 1 + 1 + 16 + 16 + 2 + 2 + 4 * 8
        );
        assert_eq!(size_of::<ConnectionUpdateV4>(), 1 + 4 + 4 + 2 + 2 + 4 * 8);
        assert_eq!(size_of::<ConnectionUpdateV6>(), 1 + 16 + 16 + 2 + 2 + 4 * 8);
        assert_eq!(size_of::<ConnectionUpdateEnd>(), 8);
    }

    /// A `Writer` that serializes an event in pieces, skipping what earlier pieces sent, produces
    /// the same bytes as serializing it into a `Vec` in one go.
    #[test]
    fn writer_resumes_events() {
        let payload: Vec<u8> = (0..37).collect();
        let conn = ConnectionInfoV6 {
            id: 1,
            process_id: 2,
            direction: 1,
            protocol: 6,
            local_ip: [7; 16],
            remote_ip: [9; 16],
            local_port: 80,
            remote_port: 443,
            interface_index: 12,
            payload_layer: 3,
            payload_len: payload.len() as u32,
        };
        let end = ConnectionEndV4 {
            process_id: 2,
            direction: 0,
            protocol: 17,
            local_ip: [1, 2, 3, 4],
            remote_ip: [5, 6, 7, 8],
            local_port: 53,
            remote_port: 5353,
            rx_bytes: 10,
            rx_packets: 11,
            tx_bytes: 12,
            tx_packets: 13,
        };

        let cases: [(Vec<u8>, usize, &dyn Fn(&mut Writer)); 2] = [
            (conn.to_vec(&payload), conn.serialized_size(), &|w| {
                conn.write(w, &payload)
            }),
            (end.to_vec(&[]), end.serialized_size(), &|w| {
                end.write(w, &[])
            }),
        ];
        for (expected, size, write) in cases {
            assert_eq!(expected.len(), size);
            for chunk in 1..=size + 1 {
                let mut out = Vec::new();
                while out.len() < size {
                    let mut buffer = vec![0xAA; chunk];
                    let mut writer = Writer::new(&mut buffer, out.len());
                    write(&mut writer);
                    let written = writer.written();
                    assert!(written > 0);
                    out.extend_from_slice(&buffer[..written]);
                }
                assert_eq!(out, expected, "chunk size {}", chunk);
            }
        }

        // A payload that is gone is sent as zeros of the announced length.
        let zeroed = conn.to_vec(&[]);
        assert_eq!(zeroed.len(), conn.serialized_size());
        assert!(zeroed[conn.serialized_size() - payload.len()..]
            .iter()
            .all(|b| *b == 0));
    }
}
