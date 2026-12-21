//! Rust and Go agree on the wire format, without exchanging files.
//!
//! Both languages build the same messages from the same seeded generator ([`mix`]), serialize
//! them and hash the bytes (FNV-1a, 64 bit). The expected hashes in [`EXPECTED`] are written in
//! both tests, so both sides must produce the same bytes:
//!
//! - Events (driver -> user space): here the real serializer writes them. The Go test builds the
//!   same bytes from the structs its parser reads, and parses them back.
//! - Commands (user space -> driver): the Go test writes them with the real `Send*Command`. Here
//!   the bytes are built from the structs `command::parse` reads, and parsed back.
//!
//! KEEP `mix`, THE GENERATORS AND `EXPECTED` IN SYNC WITH kext_interface/wire_test.go. A protocol
//! change on purpose changes the hashes: the failing test prints the new ones, for both files.

use crate::command::{parse, Command, CommandType, ConnectionsUpdate, UpdateV4, UpdateV6, Verdict};
use crate::info::{
    ConnectionEndV4, ConnectionEndV6, ConnectionInfoV4, ConnectionInfoV6, ConnectionUpdateEnd,
    ConnectionUpdateV4, ConnectionUpdateV6, InfoEvent,
};
use zerocopy::{Immutable, IntoBytes};

/// Messages of each type that are hashed.
const RECORDS: u32 = 1000;

/// The FNV-1a hash of the `RECORDS` messages of each type, serialized one after another.
const EXPECTED: [(&str, u64); 11] = [
    ("ConnectionInfoV4", 0x788c_70f6_c30b_3074),
    ("ConnectionInfoV6", 0xb59b_e040_c6e4_f2a2),
    ("ConnectionEndV4", 0xd680_8443_f464_3df0),
    ("ConnectionEndV6", 0x1ab4_6f45_dae2_c288),
    ("ConnectionUpdateV4", 0xc84f_5a2d_46d0_785e),
    ("ConnectionUpdateV6", 0xd0c0_ee01_f62f_356d),
    ("ConnectionUpdateEnd", 0x9473_d620_b7db_076f),
    ("Verdict", 0xb2a4_c40a_a51e_f3e9),
    ("UpdateV4", 0x80ee_82b0_89c8_badd),
    ("UpdateV6", 0x21bf_65a5_3ca5_5f76),
    ("GetConnectionsUpdate", 0x8bea_d136_7a14_ce5f),
];

// ---- The generator: the same in Go -----------------------------------------------------------

/// The value of field `field` of message `index`: splitmix64 of both. All arithmetic wraps.
fn mix(index: u32, field: u32) -> u64 {
    let mut x = (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (field as u64).wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
    x ^= x >> 29;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 32;
    x
}

/// An IPv4 address: the low 4 bytes of `mix`, little-endian.
fn ip4(index: u32, field: u32) -> [u8; 4] {
    let m = mix(index, field).to_le_bytes();
    [m[0], m[1], m[2], m[3]]
}

/// An IPv6 address: `mix` of `field` then of `field + 0x1000`, little-endian.
fn ip6(index: u32, field: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&mix(index, field).to_le_bytes());
    out[8..].copy_from_slice(&mix(index, field + 0x1000).to_le_bytes());
    out
}

/// A connection event's payload: 0 to 16 bytes.
fn payload(index: u32) -> Vec<u8> {
    let len = (mix(index, 9) % 17) as usize;
    (0..len).map(|j| mix(index, 100 + j as u32) as u8).collect()
}

/// FNV-1a, 64 bit.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ *byte as u64).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn connection_v4(i: u32) -> ConnectionInfoV4 {
    ConnectionInfoV4 {
        id: mix(i, 0),
        process_id: mix(i, 1),
        direction: mix(i, 2) as u8,
        protocol: mix(i, 3) as u8,
        local_ip: ip4(i, 4),
        remote_ip: ip4(i, 5),
        local_port: mix(i, 6) as u16,
        remote_port: mix(i, 7) as u16,
        interface_index: mix(i, 10) as u32,
        payload_layer: mix(i, 8) as u8,
        payload_len: payload(i).len() as u32,
    }
}

fn connection_v6(i: u32) -> ConnectionInfoV6 {
    ConnectionInfoV6 {
        id: mix(i, 0),
        process_id: mix(i, 1),
        direction: mix(i, 2) as u8,
        protocol: mix(i, 3) as u8,
        local_ip: ip6(i, 4),
        remote_ip: ip6(i, 5),
        local_port: mix(i, 6) as u16,
        remote_port: mix(i, 7) as u16,
        interface_index: mix(i, 10) as u32,
        payload_layer: mix(i, 8) as u8,
        payload_len: payload(i).len() as u32,
    }
}

fn end_v4(i: u32) -> ConnectionEndV4 {
    ConnectionEndV4 {
        process_id: mix(i, 0),
        direction: mix(i, 1) as u8,
        protocol: mix(i, 2) as u8,
        local_ip: ip4(i, 3),
        remote_ip: ip4(i, 4),
        local_port: mix(i, 5) as u16,
        remote_port: mix(i, 6) as u16,
        rx_bytes: mix(i, 7),
        rx_packets: mix(i, 8),
        tx_bytes: mix(i, 9),
        tx_packets: mix(i, 10),
    }
}

fn end_v6(i: u32) -> ConnectionEndV6 {
    ConnectionEndV6 {
        process_id: mix(i, 0),
        direction: mix(i, 1) as u8,
        protocol: mix(i, 2) as u8,
        local_ip: ip6(i, 3),
        remote_ip: ip6(i, 4),
        local_port: mix(i, 5) as u16,
        remote_port: mix(i, 6) as u16,
        rx_bytes: mix(i, 7),
        rx_packets: mix(i, 8),
        tx_bytes: mix(i, 9),
        tx_packets: mix(i, 10),
    }
}

fn update_v4(i: u32) -> ConnectionUpdateV4 {
    ConnectionUpdateV4 {
        protocol: mix(i, 0) as u8,
        local_ip: ip4(i, 1),
        remote_ip: ip4(i, 2),
        local_port: mix(i, 3) as u16,
        remote_port: mix(i, 4) as u16,
        rx_bytes: mix(i, 5),
        rx_packets: mix(i, 6),
        tx_bytes: mix(i, 7),
        tx_packets: mix(i, 8),
    }
}

fn update_v6(i: u32) -> ConnectionUpdateV6 {
    ConnectionUpdateV6 {
        protocol: mix(i, 0) as u8,
        local_ip: ip6(i, 1),
        remote_ip: ip6(i, 2),
        local_port: mix(i, 3) as u16,
        remote_port: mix(i, 4) as u16,
        rx_bytes: mix(i, 5),
        rx_packets: mix(i, 6),
        tx_bytes: mix(i, 7),
        tx_packets: mix(i, 8),
    }
}

fn update_end(i: u32) -> ConnectionUpdateEnd {
    ConnectionUpdateEnd {
        timestamp: mix(i, 0),
    }
}

fn verdict(i: u32) -> Verdict {
    Verdict {
        id: mix(i, 0),
        verdict: mix(i, 1) as u8,
    }
}

fn command_update_v4(i: u32) -> UpdateV4 {
    UpdateV4 {
        protocol: mix(i, 0) as u8,
        local_address: ip4(i, 1),
        local_port: mix(i, 2) as u16,
        remote_address: ip4(i, 3),
        remote_port: mix(i, 4) as u16,
        verdict: mix(i, 5) as u8,
    }
}

fn command_update_v6(i: u32) -> UpdateV6 {
    UpdateV6 {
        protocol: mix(i, 0) as u8,
        local_address: ip6(i, 1),
        local_port: mix(i, 2) as u16,
        remote_address: ip6(i, 3),
        remote_port: mix(i, 4) as u16,
        verdict: mix(i, 5) as u8,
    }
}

fn connections_update(i: u32) -> ConnectionsUpdate {
    ConnectionsUpdate {
        timestamp: mix(i, 0),
    }
}

// ---- The checks ------------------------------------------------------------------------------

/// The messages `message(0..RECORDS)` hash to `name`'s entry in `EXPECTED`. On a mismatch, the
/// first message is shown, to compare with what the Go test prints for it.
fn check(name: &str, message: impl Fn(u32) -> Vec<u8>) -> Option<String> {
    let bytes: Vec<u8> = (0..RECORDS).flat_map(&message).collect();
    let hash = fnv1a(&bytes);
    let expected = EXPECTED.iter().find(|(n, _)| *n == name).unwrap().1;
    (hash != expected).then(|| {
        let first: String = message(0).iter().map(|b| format!("{b:02x}")).collect();
        format!("    (\"{name}\", 0x{hash:016x}), // first message: {first}")
    })
}

fn assert_all(failures: Vec<Option<String>>) {
    let failures: Vec<String> = failures.into_iter().flatten().collect();
    assert!(
        failures.is_empty(),
        "the bytes differ from the expected hashes (shared with kext_interface/wire_test.go). \
         If the protocol changed on purpose, these are the new entries:\n{}",
        failures.join("\n")
    );
}

/// The events the driver serializes give the bytes Go expects.
#[test]
fn events_match_go() {
    assert_all(vec![
        check("ConnectionInfoV4", |i| connection_v4(i).to_vec(&payload(i))),
        check("ConnectionInfoV6", |i| connection_v6(i).to_vec(&payload(i))),
        check("ConnectionEndV4", |i| end_v4(i).to_vec(&[])),
        check("ConnectionEndV6", |i| end_v6(i).to_vec(&[])),
        check("ConnectionUpdateV4", |i| update_v4(i).to_vec(&[])),
        check("ConnectionUpdateV6", |i| update_v6(i).to_vec(&[])),
        check("ConnectionUpdateEnd", |i| update_end(i).to_vec(&[])),
    ]);
}

/// The commands Go writes (by their hashes) are the bytes `parse` reads, and it reads every
/// field back.
#[test]
fn commands_match_go() {
    /// The command as Go writes it: the type byte, then the struct.
    fn command_bytes(command_type: CommandType, body: &(impl IntoBytes + Immutable)) -> Vec<u8> {
        let mut bytes = vec![command_type as u8];
        bytes.extend_from_slice(body.as_bytes());
        bytes
    }

    for i in 0..RECORDS {
        let cases = [
            (
                command_bytes(CommandType::Verdict, &verdict(i)),
                Command::Verdict(verdict(i)),
            ),
            (
                command_bytes(CommandType::UpdateV4, &command_update_v4(i)),
                Command::UpdateV4(command_update_v4(i)),
            ),
            (
                command_bytes(CommandType::UpdateV6, &command_update_v6(i)),
                Command::UpdateV6(command_update_v6(i)),
            ),
            (
                command_bytes(CommandType::GetConnectionsUpdate, &connections_update(i)),
                Command::GetConnectionsUpdate(connections_update(i)),
            ),
        ];
        for (bytes, expected) in cases {
            assert_eq!(parse(&bytes), Ok(expected), "message {i}");
        }
    }

    assert_all(vec![
        check("Verdict", |i| {
            command_bytes(CommandType::Verdict, &verdict(i))
        }),
        check("UpdateV4", |i| {
            command_bytes(CommandType::UpdateV4, &command_update_v4(i))
        }),
        check("UpdateV6", |i| {
            command_bytes(CommandType::UpdateV6, &command_update_v6(i))
        }),
        check("GetConnectionsUpdate", |i| {
            command_bytes(CommandType::GetConnectionsUpdate, &connections_update(i))
        }),
    ]);
}
