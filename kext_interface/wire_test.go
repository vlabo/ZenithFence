package kext_interface

// Rust and Go agree on the wire format, without exchanging files.
//
// Both languages build the same messages from the same seeded generator (mix), serialize them
// and hash the bytes (FNV-1a, 64 bit). The expected hashes in wireExpected are written in both
// tests (protocol/src/wire_test.rs), so both sides must produce the same bytes:
//
//   - Events (driver -> user space): the Rust test writes them with the real serializer. Here
//     the same bytes are built from the structs RecvInfo reads, and RecvInfo parses them back.
//   - Commands (user space -> driver): here the real Send*Command writes them. The Rust test
//     builds the bytes from the structs its parser reads, and parses them back.
//
// KEEP mix, THE GENERATORS AND wireExpected IN SYNC WITH protocol/src/wire_test.rs. A protocol
// change on purpose changes the hashes: the failing test prints the new ones.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"hash/fnv"
	"io"
	"reflect"
	"testing"
)

// Messages of each type that are hashed.
const wireRecords = 1000

// The FNV-1a hash of the wireRecords messages of each type, serialized one after another.
var wireExpected = map[string]uint64{
	"ConnectionInfoV4":     0x788c70f6c30b3074,
	"ConnectionInfoV6":     0xb59be040c6e4f2a2,
	"ConnectionEndV4":      0xd6808443f4643df0,
	"ConnectionEndV6":      0x1ab46f45dae2c288,
	"ConnectionUpdateV4":   0xc84f5a2d46d0785e,
	"ConnectionUpdateV6":   0xd0c0ee01f62f356d,
	"ConnectionUpdateEnd":  0x9473d620b7db076f,
	"Verdict":              0xb2a4c40aa51ef3e9,
	"UpdateV4":             0x80ee82b089c8badd,
	"UpdateV6":             0x21bf65a53ca55f76,
	"GetConnectionsUpdate": 0x8bead1367a14ce5f,
}

// ---- The generator: the same in Rust ----------------------------------------------------------

// mix is the value of field `field` of message `index`: splitmix64 of both. Go's uint64
// arithmetic wraps, like Rust's wrapping_mul.
func mix(index, field uint32) uint64 {
	x := uint64(index)*0x9E3779B97F4A7C15 ^ uint64(field)*0xC2B2AE3D27D4EB4F
	x ^= x >> 29
	x *= 0xBF58476D1CE4E5B9
	x ^= x >> 32
	return x
}

// ip4 is an IPv4 address: the low 4 bytes of mix, little-endian.
func ip4(index, field uint32) (out [4]byte) {
	binary.LittleEndian.PutUint32(out[:], uint32(mix(index, field)))
	return
}

// ip6 is an IPv6 address: mix of field then of field + 0x1000, little-endian.
func ip6(index, field uint32) (out [16]byte) {
	binary.LittleEndian.PutUint64(out[:8], mix(index, field))
	binary.LittleEndian.PutUint64(out[8:], mix(index, field+0x1000))
	return
}

// payload is a connection event's payload: 0 to 16 bytes.
func payload(index uint32) []byte {
	out := make([]byte, mix(index, 9)%17)
	for j := range out {
		out[j] = byte(mix(index, 100+uint32(j)))
	}
	return out
}

func connectionV4(i uint32) *ConnectionV4 {
	return &ConnectionV4{connectionV4Internal{
		Id:             mix(i, 0),
		ProcessId:      mix(i, 1),
		Direction:      uint8(mix(i, 2)),
		Protocol:       uint8(mix(i, 3)),
		LocalIp:        ip4(i, 4),
		RemoteIp:       ip4(i, 5),
		LocalPort:      uint16(mix(i, 6)),
		RemotePort:     uint16(mix(i, 7)),
		InterfaceIndex: uint32(mix(i, 10)),
		PayloadLayer:   uint8(mix(i, 8)),
	}, payload(i)}
}

func connectionV6(i uint32) *ConnectionV6 {
	return &ConnectionV6{connectionV6Internal{
		Id:             mix(i, 0),
		ProcessId:      mix(i, 1),
		Direction:      uint8(mix(i, 2)),
		Protocol:       uint8(mix(i, 3)),
		LocalIp:        ip6(i, 4),
		RemoteIp:       ip6(i, 5),
		LocalPort:      uint16(mix(i, 6)),
		RemotePort:     uint16(mix(i, 7)),
		InterfaceIndex: uint32(mix(i, 10)),
		PayloadLayer:   uint8(mix(i, 8)),
	}, payload(i)}
}

func endV4(i uint32) *ConnectionEndV4 {
	return &ConnectionEndV4{
		ProcessId: mix(i, 0), Direction: uint8(mix(i, 1)), Protocol: uint8(mix(i, 2)),
		LocalIp: ip4(i, 3), RemoteIp: ip4(i, 4), LocalPort: uint16(mix(i, 5)), RemotePort: uint16(mix(i, 6)),
		RxBytes: mix(i, 7), RxPackets: mix(i, 8), TxBytes: mix(i, 9), TxPackets: mix(i, 10),
	}
}

func endV6(i uint32) *ConnectionEndV6 {
	return &ConnectionEndV6{
		ProcessId: mix(i, 0), Direction: uint8(mix(i, 1)), Protocol: uint8(mix(i, 2)),
		LocalIp: ip6(i, 3), RemoteIp: ip6(i, 4), LocalPort: uint16(mix(i, 5)), RemotePort: uint16(mix(i, 6)),
		RxBytes: mix(i, 7), RxPackets: mix(i, 8), TxBytes: mix(i, 9), TxPackets: mix(i, 10),
	}
}

func updateV4(i uint32) *ConnectionUpdateV4 {
	return &ConnectionUpdateV4{
		Protocol: uint8(mix(i, 0)), LocalIp: ip4(i, 1), RemoteIp: ip4(i, 2),
		LocalPort: uint16(mix(i, 3)), RemotePort: uint16(mix(i, 4)),
		RxBytes: mix(i, 5), RxPackets: mix(i, 6), TxBytes: mix(i, 7), TxPackets: mix(i, 8),
	}
}

func updateV6(i uint32) *ConnectionUpdateV6 {
	return &ConnectionUpdateV6{
		Protocol: uint8(mix(i, 0)), LocalIp: ip6(i, 1), RemoteIp: ip6(i, 2),
		LocalPort: uint16(mix(i, 3)), RemotePort: uint16(mix(i, 4)),
		RxBytes: mix(i, 5), RxPackets: mix(i, 6), TxBytes: mix(i, 7), TxPackets: mix(i, 8),
	}
}

func updateEnd(i uint32) *ConnectionUpdateEnd {
	return &ConnectionUpdateEnd{Timestamp: mix(i, 0)}
}

func verdict(i uint32) Verdict {
	return Verdict{Id: mix(i, 0), Verdict: uint8(mix(i, 1))}
}

func commandUpdateV4(i uint32) UpdateV4 {
	return UpdateV4{
		Protocol: uint8(mix(i, 0)), LocalAddress: ip4(i, 1), LocalPort: uint16(mix(i, 2)),
		RemoteAddress: ip4(i, 3), RemotePort: uint16(mix(i, 4)), Verdict: uint8(mix(i, 5)),
	}
}

func commandUpdateV6(i uint32) UpdateV6 {
	return UpdateV6{
		Protocol: uint8(mix(i, 0)), LocalAddress: ip6(i, 1), LocalPort: uint16(mix(i, 2)),
		RemoteAddress: ip6(i, 3), RemotePort: uint16(mix(i, 4)), Verdict: uint8(mix(i, 5)),
	}
}

// ---- The checks -------------------------------------------------------------------------------

// eventFrame is an event as the driver writes it: [info type][data size u32 LE][data], the data being
// the given values one after another, as binary.Read reads them back.
func eventFrame(infoType byte, values ...any) []byte {
	var data bytes.Buffer
	for _, value := range values {
		if err := binary.Write(&data, binary.LittleEndian, value); err != nil {
			panic(err)
		}
	}
	out := []byte{infoType, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(out[1:], uint32(data.Len()))
	return append(out, data.Bytes()...)
}

// checkHash checks that message(0..wireRecords) hash to name's entry in wireExpected. On a
// mismatch it prints the new entry and the first message, to compare with what the Rust test
// prints for it.
func checkHash(t *testing.T, name string, message func(i uint32) []byte) {
	t.Helper()
	hash := fnv.New64a()
	for i := uint32(0); i < wireRecords; i++ {
		_, _ = hash.Write(message(i))
	}
	if got := hash.Sum64(); got != wireExpected[name] {
		t.Errorf("the bytes differ from the expected hash (shared with protocol/src/wire_test.rs). "+
			"If the protocol changed on purpose, this is the new entry:\n\t%q: 0x%016x, // first message: %s",
			name, got, hex.EncodeToString(message(0)))
	}
}

// The events Rust serializes (by their hashes) are the bytes RecvInfo reads, and it reads every
// field back.
func TestWireEvents(t *testing.T) {
	events := []struct {
		name  string
		event func(i uint32) (frame []byte, want Info)
	}{
		{"ConnectionInfoV4", func(i uint32) ([]byte, Info) {
			c := connectionV4(i)
			return eventFrame(infoConnectionIpv4, c.connectionV4Internal, uint32(len(c.Payload)), c.Payload), c
		}},
		{"ConnectionInfoV6", func(i uint32) ([]byte, Info) {
			c := connectionV6(i)
			return eventFrame(infoConnectionIpv6, c.connectionV6Internal, uint32(len(c.Payload)), c.Payload), c
		}},
		{"ConnectionEndV4", func(i uint32) ([]byte, Info) { e := endV4(i); return eventFrame(infoConnectionEndEventV4, e), e }},
		{"ConnectionEndV6", func(i uint32) ([]byte, Info) { e := endV6(i); return eventFrame(infoConnectionEndEventV6, e), e }},
		{"ConnectionUpdateV4", func(i uint32) ([]byte, Info) { e := updateV4(i); return eventFrame(infoConnectionUpdateEventV4, e), e }},
		{"ConnectionUpdateV6", func(i uint32) ([]byte, Info) { e := updateV6(i); return eventFrame(infoConnectionUpdateEventV6, e), e }},
		{"ConnectionUpdateEnd", func(i uint32) ([]byte, Info) { e := updateEnd(i); return eventFrame(infoConnectionUpdateEnd, e), e }},
	}
	for _, e := range events {
		t.Run(e.name, func(t *testing.T) {
			for i := uint32(0); i < wireRecords; i++ {
				bytesOf, want := e.event(i)
				got, err := RecvInfo(bytes.NewReader(bytesOf))
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("message %d: RecvInfo = %+v, %v; want %+v", i, got, err, want)
				}
			}
			checkHash(t, e.name, func(i uint32) []byte { bytesOf, _ := e.event(i); return bytesOf })
		})
	}
}

// The commands Send*Command writes are the bytes the Rust parser reads (by their hashes).
func TestWireCommands(t *testing.T) {
	commands := []struct {
		name string
		send func(w io.Writer, i uint32) error
	}{
		{"Verdict", func(w io.Writer, i uint32) error { return SendVerdictCommand(w, verdict(i)) }},
		{"UpdateV4", func(w io.Writer, i uint32) error { return SendUpdateV4Command(w, commandUpdateV4(i)) }},
		{"UpdateV6", func(w io.Writer, i uint32) error { return SendUpdateV6Command(w, commandUpdateV6(i)) }},
		{"GetConnectionsUpdate", func(w io.Writer, i uint32) error { return SendGetConnectionsUpdateCommand(w, mix(i, 0)) }},
	}
	for _, c := range commands {
		t.Run(c.name, func(t *testing.T) {
			checkHash(t, c.name, func(i uint32) []byte {
				var out bytes.Buffer
				if err := c.send(&out, i); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				return out.Bytes()
			})
		})
	}
}
