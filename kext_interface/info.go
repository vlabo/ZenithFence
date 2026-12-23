package kext_interface

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
)

const (
	infoLogLine                 byte = 0
	infoConnectionIpv4          byte = 1
	infoConnectionIpv6          byte = 2
	infoConnectionEndEventV4    byte = 3
	infoConnectionEndEventV6    byte = 4
	infoConnectionUpdateEventV4 byte = 5
	infoConnectionUpdateEventV6 byte = 6
	infoConnectionUpdateEnd     byte = 7
)

const (
	SeverityTrace byte = 1
	SeverityDebug byte = 2
	SeverityInfo  byte = 3
	SeverityWarn  byte = 4
	SeverityError byte = 5
	SeverityFatal byte = 6
)

var ErrorUnknownInfoType = errors.New("unknown info type")

const INFO_ONLY_PACKET_ID = math.MaxUint64

type LogLine struct {
	Severity byte
	Line     string
}

type connectionV4Internal struct {
	Id         uint64
	ProcessId  uint64
	Direction  byte
	Protocol   byte
	LocalIp    [4]byte
	RemoteIp   [4]byte
	LocalPort  uint16
	RemotePort uint16
	// InterfaceIndex is the index (IF_INDEX) of the network interface the
	// packet goes out of (outbound) or came in on (inbound): the Index of
	// net.InterfaceByIndex. 0 if the kext does not know it.
	InterfaceIndex uint32
	PayloadLayer   uint8
}

type ConnectionV4 struct {
	connectionV4Internal
	Payload []byte
}

func (c *ConnectionV4) Compare(other *ConnectionV4) bool {
	return c.Id == other.Id &&
		c.ProcessId == other.ProcessId &&
		c.Direction == other.Direction &&
		c.Protocol == other.Protocol &&
		c.LocalIp == other.LocalIp &&
		c.RemoteIp == other.RemoteIp &&
		c.LocalPort == other.LocalPort &&
		c.RemotePort == other.RemotePort &&
		c.InterfaceIndex == other.InterfaceIndex
}

func (c *ConnectionV4) IsInfoOnly() bool {
	return c.Id == INFO_ONLY_PACKET_ID
}

type connectionV6Internal struct {
	Id         uint64
	ProcessId  uint64
	Direction  byte
	Protocol   byte
	LocalIp    [16]byte
	RemoteIp   [16]byte
	LocalPort  uint16
	RemotePort uint16
	// InterfaceIndex is the index (IF_INDEX) of the network interface the
	// packet goes out of (outbound) or came in on (inbound): the Index of
	// net.InterfaceByIndex. 0 if the kext does not know it.
	InterfaceIndex uint32
	PayloadLayer   uint8
}

type ConnectionV6 struct {
	connectionV6Internal
	Payload []byte
}

func (c ConnectionV6) Compare(other *ConnectionV6) bool {
	return c.Id == other.Id &&
		c.ProcessId == other.ProcessId &&
		c.Direction == other.Direction &&
		c.Protocol == other.Protocol &&
		c.LocalIp == other.LocalIp &&
		c.RemoteIp == other.RemoteIp &&
		c.LocalPort == other.LocalPort &&
		c.RemotePort == other.RemotePort &&
		c.InterfaceIndex == other.InterfaceIndex
}

func (c *ConnectionV6) IsInfoOnly() bool {
	return c.Id == INFO_ONLY_PACKET_ID
}

type ConnectionEndV4 struct {
	ProcessId  uint64
	Direction  byte
	Protocol   byte
	LocalIp    [4]byte
	RemoteIp   [4]byte
	LocalPort  uint16
	RemotePort uint16
	RxBytes    uint64
	RxPackets  uint64
	TxBytes    uint64
	TxPackets  uint64
}

type ConnectionEndV6 struct {
	ProcessId  uint64
	Direction  byte
	Protocol   byte
	LocalIp    [16]byte
	RemoteIp   [16]byte
	LocalPort  uint16
	RemotePort uint16
	RxBytes    uint64
	RxPackets  uint64
	TxBytes    uint64
	TxPackets  uint64
}

type ConnectionUpdateV4 struct {
	Protocol   byte
	LocalIp    [4]byte
	RemoteIp   [4]byte
	LocalPort  uint16
	RemotePort uint16
	RxBytes    uint64
	RxPackets  uint64
	TxBytes    uint64
	TxPackets  uint64
}

type ConnectionUpdateV6 struct {
	Protocol   byte
	LocalIp    [16]byte
	RemoteIp   [16]byte
	LocalPort  uint16
	RemotePort uint16
	RxBytes    uint64
	RxPackets  uint64
	TxBytes    uint64
	TxPackets  uint64
}

// ConnectionUpdateEnd closes the events of one GetConnectionsUpdate request.
// Timestamp is opaque (the kext's clock): pass it to the next
// SendGetConnectionsUpdateCommand.
type ConnectionUpdateEnd struct {
	Timestamp uint64
}

func parseGenericInfo[T any](data []byte) (Info, error) {
	info := new(T)
	if _, err := binary.Decode(data, binary.LittleEndian, info); err != nil {
		return nil, err
	}
	return info, nil
}

func parseConnectionV4(data []byte) (Info, error) {
	conn := &ConnectionV4{}

	// Read fixed size values
	n, err := binary.Decode(data, binary.LittleEndian, &conn.connectionV4Internal)
	if err != nil {
		return nil, err
	}

	conn.Payload, err = parsePayload(data[n:])
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func parseConnectionV6(data []byte) (Info, error) {
	conn := &ConnectionV6{}

	// Read fixed size values
	n, err := binary.Decode(data, binary.LittleEndian, &conn.connectionV6Internal)
	if err != nil {
		return nil, err
	}

	conn.Payload, err = parsePayload(data[n:])
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// parsePayload returns the payload of a connection event: its size (u32), then its bytes. The
// payload is a part of data, not a copy.
func parsePayload(data []byte) ([]byte, error) {
	if len(data) < 4 {
		return nil, io.ErrUnexpectedEOF
	}
	size := binary.LittleEndian.Uint32(data)
	data = data[4:]
	if uint64(size) > uint64(len(data)) {
		return nil, io.ErrUnexpectedEOF
	}
	return data[:size:size], nil
}

func parseLogLine(data []byte) (Info, error) {
	if len(data) < 1 {
		return nil, io.ErrUnexpectedEOF
	}
	return &LogLine{Severity: data[0], Line: string(data[1:])}, nil
}

type Info any

// RecvInfo reads the next event. It allocates the event and one buffer for its data, which the
// payload of a connection event keeps using.
func RecvInfo(reader io.Reader) (Info, error) {
	// Read the type and the size of the data
	var header [5]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}

	data := make([]byte, binary.LittleEndian.Uint32(header[1:]))
	if _, err := io.ReadFull(reader, data); err != nil {
		return nil, err
	}

	switch header[0] {
	case infoLogLine:
		return parseLogLine(data)
	case infoConnectionIpv4:
		return parseConnectionV4(data)
	case infoConnectionIpv6:
		return parseConnectionV6(data)
	case infoConnectionEndEventV4:
		return parseGenericInfo[ConnectionEndV4](data)
	case infoConnectionEndEventV6:
		return parseGenericInfo[ConnectionEndV6](data)
	case infoConnectionUpdateEventV4:
		return parseGenericInfo[ConnectionUpdateV4](data)
	case infoConnectionUpdateEventV6:
		return parseGenericInfo[ConnectionUpdateV6](data)
	case infoConnectionUpdateEnd:
		return parseGenericInfo[ConnectionUpdateEnd](data)
	default:
		return nil, ErrorUnknownInfoType
	}
}
