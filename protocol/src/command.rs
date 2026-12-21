//! Commands from user space to the driver.
//!
//! Each command arrives as one write:
//!
//! ```text
//! [command type: u8][body]
//! ```
//!
//! `body` is one of the `#[repr(C, packed)]` structs below, read as it is in memory
//! (little-endian, see `info`), or nothing for the commands that carry no data. Addresses are in
//! network order. Bytes after the body are ignored.

use core::fmt;

use num_derive::FromPrimitive;
use num_traits::FromPrimitive;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromPrimitive)]
#[rustfmt::skip]
pub enum CommandType {
    Shutdown              = 0,
    Verdict               = 1,
    UpdateV4              = 2,
    UpdateV6              = 3,
    ClearCache            = 4,
    GetConnectionsUpdate  = 5,
    GetLogs               = 6,
    PrintMemoryStats      = 7,
    CleanEndedConnections = 8,
}

/// The verdict for a packet that waits for one.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug, PartialEq, Eq,
)]
pub struct Verdict {
    /// The id of the packet's connection event.
    pub id: u64,
    pub verdict: u8,
}

/// A new verdict for the cached IPv4 connection with this tuple.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug, PartialEq, Eq,
)]
pub struct UpdateV4 {
    pub protocol: u8,
    pub local_address: [u8; 4],
    pub local_port: u16,
    pub remote_address: [u8; 4],
    pub remote_port: u16,
    pub verdict: u8,
}

/// A new verdict for the cached IPv6 connection with this tuple.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug, PartialEq, Eq,
)]
pub struct UpdateV6 {
    pub protocol: u8,
    pub local_address: [u8; 16],
    pub local_port: u16,
    pub remote_address: [u8; 16],
    pub remote_port: u16,
    pub verdict: u8,
}

/// A request for the counters of the connections that saw traffic since the previous update.
#[repr(C, packed)]
#[derive(
    FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy, Debug, PartialEq, Eq,
)]
pub struct ConnectionsUpdate {
    /// Opaque driver timestamp from the `ConnectionUpdateEnd` event of the previous
    /// update (0 for the first): connections active since then are reported.
    pub timestamp: u64,
}

/// A parsed command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Shutdown,
    Verdict(Verdict),
    UpdateV4(UpdateV4),
    UpdateV6(UpdateV6),
    ClearCache,
    GetConnectionsUpdate(ConnectionsUpdate),
    GetLogs,
    PrintMemoryStats,
    CleanEndedConnections,
}

/// Why a command could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The write held no bytes.
    Empty,
    /// The first byte is not a `CommandType`.
    UnknownType(u8),
    /// The body is shorter than the command's struct. `len` is the body's length.
    TooShort { command: CommandType, len: usize },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "empty command"),
            ParseError::UnknownType(value) => write!(f, "unknown command type {}", value),
            ParseError::TooShort { command, len } => {
                write!(f, "{:?} command too short ({} bytes)", command, len)
            }
        }
    }
}

/// Parses one command write. A body too short for its command is an error, never read out of
/// bounds.
pub fn parse(bytes: &[u8]) -> Result<Command, ParseError> {
    let (&first, body) = bytes.split_first().ok_or(ParseError::Empty)?;
    let command_type = CommandType::from_u8(first).ok_or(ParseError::UnknownType(first))?;

    Ok(match command_type {
        CommandType::Shutdown => Command::Shutdown,
        CommandType::Verdict => Command::Verdict(body_as(command_type, body)?),
        CommandType::UpdateV4 => Command::UpdateV4(body_as(command_type, body)?),
        CommandType::UpdateV6 => Command::UpdateV6(body_as(command_type, body)?),
        CommandType::ClearCache => Command::ClearCache,
        CommandType::GetConnectionsUpdate => {
            Command::GetConnectionsUpdate(body_as(command_type, body)?)
        }
        CommandType::GetLogs => Command::GetLogs,
        CommandType::PrintMemoryStats => Command::PrintMemoryStats,
        CommandType::CleanEndedConnections => Command::CleanEndedConnections,
    })
}

/// Reads the start of `body` as a `T`, the struct of `command`.
fn body_as<T: FromBytes>(command: CommandType, body: &[u8]) -> Result<T, ParseError> {
    T::read_from_prefix(body)
        .map(|(value, _rest)| value)
        .map_err(|_| ParseError::TooShort {
            command,
            len: body.len(),
        })
}

/// The size of a command's body: its struct, or 0 for the commands without one.
pub fn body_size(command_type: CommandType) -> usize {
    match command_type {
        CommandType::Verdict => size_of::<Verdict>(),
        CommandType::UpdateV4 => size_of::<UpdateV4>(),
        CommandType::UpdateV6 => size_of::<UpdateV6>(),
        CommandType::GetConnectionsUpdate => size_of::<ConnectionsUpdate>(),
        CommandType::Shutdown
        | CommandType::ClearCache
        | CommandType::GetLogs
        | CommandType::PrintMemoryStats
        | CommandType::CleanEndedConnections => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_unknown() {
        assert_eq!(parse(&[]), Err(ParseError::Empty));
        assert_eq!(parse(&[200]), Err(ParseError::UnknownType(200)));
        assert_eq!(parse(&[0]), Ok(Command::Shutdown));
        assert_eq!(
            parse(&[4, 0xFF]),
            Ok(Command::ClearCache),
            "extra bytes are ignored"
        );
    }

    /// A body shorter than its struct is an error, never an out-of-bounds read.
    #[test]
    fn short_bodies() {
        for command_type in [
            CommandType::Verdict,
            CommandType::UpdateV4,
            CommandType::UpdateV6,
            CommandType::GetConnectionsUpdate,
        ] {
            let size = body_size(command_type);
            for len in 0..size {
                let mut command = vec![0u8; 1 + len];
                command[0] = command_type as u8;
                assert_eq!(
                    parse(&command),
                    Err(ParseError::TooShort {
                        command: command_type,
                        len
                    }),
                );
            }
            let mut command = vec![0u8; 1 + size];
            command[0] = command_type as u8;
            assert!(
                parse(&command).is_ok(),
                "{:?} of {} bytes",
                command_type,
                size
            );
        }
    }
}
