use protocol::info::{
    ConnectionEndV4, ConnectionEndV6, ConnectionInfoV4, ConnectionInfoV6, ConnectionUpdateEnd,
    ConnectionUpdateV4, ConnectionUpdateV6, InfoEvent, LogLine, Sink, Writer,
};

use crate::id_cache::{IdCache, PACKET_MISSING_ID};

/// An event waiting for user space to read it.
///
/// Every kind but the log line is a plain fixed-size value, so the event queue can hold them
/// without allocating. They are serialized when they are read, straight into the read buffer. A
/// packet event does not carry the packet: its payload is copied from the packet cache then.
pub enum Event {
    ConnectionV4(ConnectionInfoV4),
    ConnectionV6(ConnectionInfoV6),
    EndV4(ConnectionEndV4),
    EndV6(ConnectionEndV6),
    UpdateV4(ConnectionUpdateV4),
    UpdateV6(ConnectionUpdateV6),
    UpdateEnd(ConnectionUpdateEnd),
    /// Log lines stay dynamic: they are rare and their length varies.
    Log(LogLine),
}

impl Event {
    /// The size of the serialized event.
    pub fn serialized_size(&self) -> usize {
        match self {
            Event::ConnectionV4(info) => info.serialized_size(),
            Event::ConnectionV6(info) => info.serialized_size(),
            Event::EndV4(info) => info.serialized_size(),
            Event::EndV6(info) => info.serialized_size(),
            Event::UpdateV4(info) => info.serialized_size(),
            Event::UpdateV6(info) => info.serialized_size(),
            Event::UpdateEnd(info) => info.serialized_size(),
            Event::Log(line) => line.serialized_size(),
        }
    }

    /// The packet whose payload a packet event carries, and the payload's length. Other kinds
    /// carry none.
    pub fn payload_of(&self) -> (u64, usize) {
        match self {
            Event::ConnectionV4(info) => (info.id, info.payload_len as usize),
            Event::ConnectionV6(info) => (info.id, info.payload_len as usize),
            _ => (PACKET_MISSING_ID, 0),
        }
    }

    /// Serializes the event into `writer`. A packet event takes its payload from `packet_cache`;
    /// if the packet is no longer there (it expired), the payload is sent as zeros.
    pub fn write(&self, writer: &mut Writer, packet_cache: &IdCache) {
        let (id, _) = self.payload_of();
        packet_cache.with_payload(id, |payload| self.write_with_payload(writer, payload));
    }

    /// Serializes the event into `sink`, a packet event with `payload` (sent as zeros if it is not
    /// the announced length). Other kinds ignore `payload`.
    pub fn write_with_payload(&self, sink: &mut impl Sink, payload: &[u8]) {
        match self {
            Event::ConnectionV4(info) => info.write(sink, payload),
            Event::ConnectionV6(info) => info.write(sink, payload),
            Event::EndV4(info) => info.write(sink, &[]),
            Event::EndV6(info) => info.write(sink, &[]),
            Event::UpdateV4(info) => info.write(sink, &[]),
            Event::UpdateV6(info) => info.write(sink, &[]),
            Event::UpdateEnd(info) => info.write(sink, &[]),
            Event::Log(line) => line.write(sink),
        }
    }
}
