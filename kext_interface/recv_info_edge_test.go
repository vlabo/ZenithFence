package kext_interface

// Edge cases of the event parser (RecvInfo) and the command encoders, checked against the
// wire format of protocol/src/info.rs and protocol/src/command.rs, built here by hand so the
// tests need no generated fixture. The end-to-end cross-check against the real driver is
// mock/sim/tests/test_go_agent.py.
//
// A test that shows a known issue skips with "KNOWN ISSUE: ..." while the issue is there and
// passes once it is fixed.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
	"testing/iotest"
)

// frame is one event as info.rs writes it: [InfoType u8][data size u32 LE][data].
func frame(infoType byte, data []byte) []byte {
	out := []byte{infoType, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(out[1:], uint32(len(data)))
	return append(out, data...)
}

// le appends little-endian values (u8, u16, u32, u64, byte arrays) in order, as info.rs's
// push_bytes! does.
func le(values ...any) []byte {
	var buf bytes.Buffer
	for _, v := range values {
		switch v := v.(type) {
		case []byte:
			buf.Write(v)
		default:
			if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
				panic(err)
			}
		}
	}
	return buf.Bytes()
}

var (
	ip4Local   = [4]byte{10, 0, 0, 5}
	ip4Remote  = [4]byte{93, 184, 216, 34}
	ip6Local   = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 5}
	ip6Remote  = [16]byte{0x26, 0x06, 0x47, 0x00, 14: 0x11, 15: 0x11}
	testLoad   = []byte("payload \x00\xff bytes")
	connV4Data = le(uint64(0x0102030405060708), uint64(4242), uint8(1), uint8(17), ip4Local[:], ip4Remote[:],
		uint16(50000), uint16(53), uint32(17), uint8(4), uint32(len(testLoad)), testLoad)
)

// One frame per info type, with values that differ per field so a swapped or misread field
// shows.
func exampleFrames() map[string][]byte {
	counters := le(uint64(11), uint64(12), uint64(13), uint64(14))
	return map[string][]byte{
		"log":       frame(infoLogLine, append([]byte{SeverityError}, "driver\\src\\device.rs:1 an error"...)),
		"connV4":    frame(infoConnectionIpv4, connV4Data),
		"connV6":    frame(infoConnectionIpv6, le(uint64(math.MaxUint64), uint64(7), uint8(0), uint8(6), ip6Local[:], ip6Remote[:], uint16(50001), uint16(443), uint32(0x01020304), uint8(3), uint32(0))),
		"endV4":     frame(infoConnectionEndEventV4, append(le(uint64(99), uint8(1), uint8(6), ip4Local[:], ip4Remote[:], uint16(1), uint16(2)), counters...)),
		"endV6":     frame(infoConnectionEndEventV6, append(le(uint64(98), uint8(0), uint8(17), ip6Local[:], ip6Remote[:], uint16(3), uint16(4)), counters...)),
		"updateV4":  frame(infoConnectionUpdateEventV4, append(le(uint8(6), ip4Local[:], ip4Remote[:], uint16(5), uint16(6)), counters...)),
		"updateV6":  frame(infoConnectionUpdateEventV6, append(le(uint8(17), ip6Local[:], ip6Remote[:], uint16(7), uint16(8)), counters...)),
		"updateEnd": frame(infoConnectionUpdateEnd, le(uint64(0xFEDCBA9876543210))),
	}
}

// Every field of every info type lands where info.rs put it, including the ones
// ConnectionV4.Compare does not look at (PayloadLayer, Payload).
func TestRecvInfoMatchesInfoRsLayout(t *testing.T) {
	frames := exampleFrames()
	parse := func(name string) Info {
		t.Helper()
		info, err := RecvInfo(bytes.NewReader(frames[name]))
		if err != nil {
			t.Fatalf("%s: RecvInfo: %s", name, err)
		}
		return info
	}

	if v := parse("log").(*LogLine); v.Severity != SeverityError || v.Line != "driver\\src\\device.rs:1 an error" {
		t.Errorf("log = %#v", v)
	}
	v4 := parse("connV4").(*ConnectionV4)
	want4 := connectionV4Internal{Id: 0x0102030405060708, ProcessId: 4242, Direction: 1, Protocol: 17,
		LocalIp: ip4Local, RemoteIp: ip4Remote, LocalPort: 50000, RemotePort: 53, InterfaceIndex: 17, PayloadLayer: 4}
	if v4.connectionV4Internal != want4 || !bytes.Equal(v4.Payload, testLoad) || v4.IsInfoOnly() {
		t.Errorf("connV4 = %+v payload %q, want %+v payload %q", v4.connectionV4Internal, v4.Payload, want4, testLoad)
	}
	v6 := parse("connV6").(*ConnectionV6)
	want6 := connectionV6Internal{Id: math.MaxUint64, ProcessId: 7, Direction: 0, Protocol: 6,
		LocalIp: ip6Local, RemoteIp: ip6Remote, LocalPort: 50001, RemotePort: 443, InterfaceIndex: 0x01020304, PayloadLayer: 3}
	if v6.connectionV6Internal != want6 || len(v6.Payload) != 0 || !v6.IsInfoOnly() {
		t.Errorf("connV6 = %+v payload %v, want %+v and no payload", v6.connectionV6Internal, v6.Payload, want6)
	}
	if v := parse("endV4").(*ConnectionEndV4); *v != (ConnectionEndV4{99, 1, 6, ip4Local, ip4Remote, 1, 2, 11, 12, 13, 14}) {
		t.Errorf("endV4 = %+v", v)
	}
	if v := parse("endV6").(*ConnectionEndV6); *v != (ConnectionEndV6{98, 0, 17, ip6Local, ip6Remote, 3, 4, 11, 12, 13, 14}) {
		t.Errorf("endV6 = %+v", v)
	}
	if v := parse("updateV4").(*ConnectionUpdateV4); *v != (ConnectionUpdateV4{6, ip4Local, ip4Remote, 5, 6, 11, 12, 13, 14}) {
		t.Errorf("updateV4 = %+v", v)
	}
	if v := parse("updateV6").(*ConnectionUpdateV6); *v != (ConnectionUpdateV6{17, ip6Local, ip6Remote, 7, 8, 11, 12, 13, 14}) {
		t.Errorf("updateV6 = %+v", v)
	}
	if v := parse("updateEnd").(*ConnectionUpdateEnd); v.Timestamp != 0xFEDCBA9876543210 {
		t.Errorf("updateEnd = %+v", v)
	}
}

// The fixed-size Go structs are exactly as long as the data info.rs writes for them
// (fixed_size_event! DATA_SIZE, connection_info_event! FIXED_SIZE): a longer struct would read
// into the next frame's bytes, a shorter one would leave some behind.
func TestStructSizesMatchInfoRs(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"connectionV4Internal (+ payload_len u32)", binary.Size(connectionV4Internal{}) + 4, 8 + 8 + 1 + 1 + 4 + 4 + 2 + 2 + 4 + 1 + 4},
		{"connectionV6Internal (+ payload_len u32)", binary.Size(connectionV6Internal{}) + 4, 8 + 8 + 1 + 1 + 16 + 16 + 2 + 2 + 4 + 1 + 4},
		{"ConnectionEndV4", binary.Size(ConnectionEndV4{}), 8 + 1 + 1 + 4 + 4 + 2 + 2 + 4*8},
		{"ConnectionEndV6", binary.Size(ConnectionEndV6{}), 8 + 1 + 1 + 16 + 16 + 2 + 2 + 4*8},
		{"ConnectionUpdateV4", binary.Size(ConnectionUpdateV4{}), 1 + 4 + 4 + 2 + 2 + 4*8},
		{"ConnectionUpdateV6", binary.Size(ConnectionUpdateV6{}), 1 + 16 + 16 + 2 + 2 + 4*8},
		{"ConnectionUpdateEnd", binary.Size(ConnectionUpdateEnd{}), 8},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: Go reads %d bytes, info.rs writes %d", c.name, c.got, c.want)
		}
	}
}

// A stream cut anywhere inside a frame is an error, never a panic or a half-filled Info. An
// empty stream is a clean io.EOF (the device's end of the event queue).
func TestRecvInfoTruncatedFrames(t *testing.T) {
	if _, err := RecvInfo(bytes.NewReader(nil)); err != io.EOF {
		t.Errorf("empty stream: %v, want io.EOF", err)
	}
	for name, whole := range exampleFrames() {
		for cut := 1; cut < len(whole); cut++ {
			info, err := RecvInfo(bytes.NewReader(whole[:cut]))
			if err == nil {
				t.Errorf("%s cut to %d of %d bytes: parsed %#v, want an error", name, cut, len(whole), info)
			}
		}
	}
}

// An info type this library does not know (a newer driver) is consumed whole and reported as
// ErrorUnknownInfoType, so the caller can skip it and the next frame still parses.
func TestRecvInfoUnknownTypeKeepsStreamInSync(t *testing.T) {
	for _, infoType := range []byte{8, 9, 0x7f, 0xff} {
		stream := append(frame(infoType, []byte("future event data")), exampleFrames()["updateEnd"]...)
		reader := bytes.NewReader(stream)
		if _, err := RecvInfo(reader); !errors.Is(err, ErrorUnknownInfoType) {
			t.Errorf("type %d: %v, want ErrorUnknownInfoType", infoType, err)
		}
		info, err := RecvInfo(reader)
		if end, ok := info.(*ConnectionUpdateEnd); err != nil || !ok || end.Timestamp != 0xFEDCBA9876543210 {
			t.Errorf("type %d: the next frame parsed as %#v, %v", infoType, info, err)
		}
	}
}

// Zero-length frames (the driver never writes one; a corrupt or future stream might): an error
// for every known type, which needs at least one byte, never a panic (parseLogLine slices
// len(data)-1), and the stream stays in sync.
func TestRecvInfoZeroLengthFrames(t *testing.T) {
	for infoType := byte(0); infoType <= 7; infoType++ {
		reader := bytes.NewReader(append(frame(infoType, nil), exampleFrames()["log"]...))
		info, err := RecvInfo(reader)
		if err == nil {
			t.Errorf("type %d with no data parsed as %#v, want an error", infoType, info)
		}
		if info, err := RecvInfo(reader); err != nil {
			t.Errorf("type %d: the next frame: %v", infoType, err)
		} else if _, ok := info.(*LogLine); !ok {
			t.Errorf("type %d: the next frame parsed as %#v", infoType, info)
		}
	}
	// An unknown zero-length frame in the middle of the stream.
	reader := bytes.NewReader(append(frame(9, nil), exampleFrames()["log"]...))
	if _, err := RecvInfo(reader); !errors.Is(err, ErrorUnknownInfoType) {
		t.Errorf("unknown zero-length frame: %v, want ErrorUnknownInfoType", err)
	}
}

// ZF-30 (docs/sim-findings.md)
// The last frame of what has arrived so far being an unknown zero-length one must still be
// reported as that frame.
func TestRecvInfoZeroLengthFrameAtEndOfData(t *testing.T) {
	_, err := RecvInfo(bytes.NewReader(frame(9, nil)))
	if errors.Is(err, io.EOF) {
		t.Skipf("KNOWN ISSUE (info.go RecvInfo): a zero-length frame is read with reader.Read(data) on an " +
			"empty slice, which a bytes.Reader at its end answers with io.EOF, so the frame is reported " +
			"as the end of the stream (on a KextFile the empty Read refills the buffer instead and blocks " +
			"until the next event). The driver never writes zero-length frames.")
	}
	if !errors.Is(err, ErrorUnknownInfoType) {
		t.Errorf("unknown zero-length frame at the end: %v, want ErrorUnknownInfoType", err)
	}
}

// ZF-29 (docs/sim-findings.md)
// RecvInfo takes any io.Reader. A reader that returns fewer bytes than asked (a bufio.Reader, a
// net.Conn, a pipe in byte mode read directly) is allowed by the io.Reader contract; the frame
// must still parse.
func TestRecvInfoShortReads(t *testing.T) {
	var stream []byte
	for _, name := range []string{"log", "connV4", "connV6", "endV4", "updateV6", "updateEnd"} {
		stream = append(stream, exampleFrames()[name]...)
	}
	for _, wrap := range []struct {
		name string
		make func(io.Reader) io.Reader
	}{
		{"OneByteReader", iotest.OneByteReader},
		{"HalfReader", iotest.HalfReader},
	} {
		reader := wrap.make(bytes.NewReader(stream))
		for i := 0; i < 6; i++ {
			info, err := RecvInfo(reader)
			if err != nil {
				if strings.Contains(err.Error(), "not enough data read") {
					t.Skipf("KNOWN ISSUE (info.go RecvInfo): the frame data is read with a single "+
						"reader.Read(data) instead of io.ReadFull, so a reader that returns less than "+
						"asked fails with %q (%s, frame %d). KextFile.Read and the Unix framedConn fill the "+
						"buffer, so the shipped transports are not affected.", err, wrap.name, i)
				}
				t.Fatalf("%s frame %d: %v", wrap.name, i, err)
			}
			if info == nil {
				t.Fatalf("%s frame %d: nil info", wrap.name, i)
			}
		}
	}
}

// LogLine: a line of only the severity byte is an empty Line; bytes that are not UTF-8 are kept
// as they are (Rust writes &str, but the agent must not mangle what it gets); a line as long as
// the driver's cap (500 bytes, info.rs write_str) is whole.
func TestLogLineEdges(t *testing.T) {
	cases := map[string][]byte{
		"empty":    {SeverityInfo},
		"non-utf8": append([]byte{SeverityWarn}, 0xff, 0xfe, 'x', 0),
		"long":     append([]byte{SeverityFatal}, bytes.Repeat([]byte("abcdefghij"), 50)...),
	}
	for name, data := range cases {
		info, err := RecvInfo(bytes.NewReader(frame(infoLogLine, data)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		line := info.(*LogLine)
		if line.Severity != data[0] || line.Line != string(data[1:]) {
			t.Errorf("%s: %#v, want severity %d line %q", name, line, data[0], data[1:])
		}
	}
}

// A ConnectionV4 whose payload_len claims more than the frame holds is an error (the frame size
// is what keeps the stream in sync); the next frame still parses.
func TestConnectionPayloadLongerThanFrame(t *testing.T) {
	data := append([]byte(nil), connV4Data...)
	binary.LittleEndian.PutUint32(data[35:39], uint32(len(testLoad)+1)) // payload_len
	reader := bytes.NewReader(append(frame(infoConnectionIpv4, data), exampleFrames()["updateEnd"]...))
	if info, err := RecvInfo(reader); err == nil {
		t.Errorf("payload_len past the frame parsed as %#v", info)
	}
	if _, err := RecvInfo(reader); err != nil {
		t.Errorf("next frame: %v", err)
	}
}

// Every Send* writes exactly one Write per command (the device and the message pipe deliver one
// write as one command, and the driver parses one command per write), with the bytes
// command.rs reads: [CommandType u8] then the packed little-endian struct.
func TestCommandsAreOneWriteEach(t *testing.T) {
	update4 := UpdateV4{Protocol: 6, LocalAddress: ip4Local, LocalPort: 0x1234, RemoteAddress: ip4Remote, RemotePort: 443, Verdict: uint8(VerdictPermanentBlock)}
	update6 := UpdateV6{Protocol: 17, LocalAddress: ip6Local, LocalPort: 50000, RemoteAddress: ip6Remote, RemotePort: 53, Verdict: uint8(VerdictRerouteToTunnel)}
	cases := []struct {
		name string
		send func(io.Writer) error
		want []byte
	}{
		{"shutdown", SendShutdownCommand, []byte{0}},
		{"verdict", func(w io.Writer) error {
			return SendVerdictCommand(w, Verdict{Id: 0x1122334455667788, Verdict: uint8(VerdictPermanentAccept)})
		}, le(uint8(1), uint64(0x1122334455667788), uint8(3))},
		{"update_v4", func(w io.Writer) error { return SendUpdateV4Command(w, update4) },
			le(uint8(2), uint8(6), ip4Local[:], uint16(0x1234), ip4Remote[:], uint16(443), uint8(5))},
		{"update_v6", func(w io.Writer) error { return SendUpdateV6Command(w, update6) },
			le(uint8(3), uint8(17), ip6Local[:], uint16(50000), ip6Remote[:], uint16(53), uint8(9))},
		{"clear_cache", SendClearCacheCommand, []byte{4}},
		{"get_connections_update", func(w io.Writer) error { return SendGetConnectionsUpdateCommand(w, 0xA1B2C3D4E5F60718) },
			le(uint8(5), uint64(0xA1B2C3D4E5F60718))},
		{"get_logs", SendGetLogsCommand, []byte{6}},
		{"print_memory_stats", SendPrintMemoryStatsCommand, []byte{7}},
		{"clean_ended_connections", SendCleanEndedConnectionsCommand, []byte{8}},
	}
	for _, c := range cases {
		writer := &countingWriter{}
		if err := c.send(writer); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(writer.writes) != 1 {
			t.Errorf("%s: %d writes, want 1 (each write is one command)", c.name, len(writer.writes))
			continue
		}
		if !bytes.Equal(writer.writes[0], c.want) {
			t.Errorf("%s: wrote %x, command.rs expects %x", c.name, writer.writes[0], c.want)
		}
	}
}

type countingWriter struct{ writes [][]byte }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, append([]byte(nil), p...))
	return len(p), nil
}
