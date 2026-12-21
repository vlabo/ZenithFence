package main

// Test modes of the simulation agent, switched on by the environment only. With
// none of these set, runSimulation behaves exactly as before (sim.go).
//
//	ZF_EVENT_LOG=<file>   structured output: one JSON object per line for every
//	                      event Go parsed (all fields as Go decoded them, and the
//	                      exact frame bytes RecvInfo consumed) and every command
//	                      Go wrote (its bytes, one record per Write).
//	ZF_POLICY=<file>      scriptable policy (JSON, see Policy) instead of the
//	                      production one in handleInfo: verdict per event, delays,
//	                      and extra commands, encoded by kext_interface's Send*.
//	ZF_READ_BUFFER=<n>    the read buffer handed to OpenSimConn (default 1024),
//	                      to make frames span more or fewer reads.
//
// The tests in mock/sim/tests/test_go_agent.py drive these.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vlabo/zenithfence/kext_interface"
)

// ---- Structured output ------------------------------------------------------

// eventLog writes JSON lines. Safe for concurrent use. A nil *eventLog writes
// nothing.
type eventLog struct {
	mutex sync.Mutex
	file  *os.File
}

func openEventLog(path string) (*eventLog, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	return &eventLog{file: file}, nil
}

func (l *eventLog) write(record map[string]any) {
	if l == nil {
		return
	}
	line, err := json.Marshal(record)
	if err != nil {
		line, _ = json.Marshal(map[string]any{"rec": "log_error", "error": err.Error()})
	}
	l.mutex.Lock()
	defer l.mutex.Unlock()
	_, _ = l.file.Write(append(line, '\n'))
}

func (l *eventLog) close() {
	if l != nil {
		_ = l.file.Close()
	}
}

func hexIP4(ip [4]byte) string   { return hex.EncodeToString(ip[:]) }
func hexIP16(ip [16]byte) string { return hex.EncodeToString(ip[:]) }

// infoFields is every field of a parsed Info, as Go decoded it. Addresses are
// hex (network order, as on the wire) plus their text form.
func infoFields(info kext_interface.Info) (string, map[string]any) {
	switch v := info.(type) {
	case *kext_interface.ConnectionV4:
		return "ConnectionV4", map[string]any{
			"id": v.Id, "process_id": v.ProcessId, "direction": v.Direction, "protocol": v.Protocol,
			"local_ip": hexIP4(v.LocalIp), "remote_ip": hexIP4(v.RemoteIp),
			"local_ip_text": net.IP(v.LocalIp[:]).String(), "remote_ip_text": net.IP(v.RemoteIp[:]).String(),
			"local_port": v.LocalPort, "remote_port": v.RemotePort, "interface_index": v.InterfaceIndex,
			"payload_layer": v.PayloadLayer,
			"payload_len":   len(v.Payload), "payload": hex.EncodeToString(v.Payload), "info_only": v.IsInfoOnly(),
		}
	case *kext_interface.ConnectionV6:
		return "ConnectionV6", map[string]any{
			"id": v.Id, "process_id": v.ProcessId, "direction": v.Direction, "protocol": v.Protocol,
			"local_ip": hexIP16(v.LocalIp), "remote_ip": hexIP16(v.RemoteIp),
			"local_ip_text": net.IP(v.LocalIp[:]).String(), "remote_ip_text": net.IP(v.RemoteIp[:]).String(),
			"local_port": v.LocalPort, "remote_port": v.RemotePort, "interface_index": v.InterfaceIndex,
			"payload_layer": v.PayloadLayer,
			"payload_len":   len(v.Payload), "payload": hex.EncodeToString(v.Payload), "info_only": v.IsInfoOnly(),
		}
	case *kext_interface.ConnectionEndV4:
		return "ConnectionEndV4", map[string]any{
			"process_id": v.ProcessId, "direction": v.Direction, "protocol": v.Protocol,
			"local_ip": hexIP4(v.LocalIp), "remote_ip": hexIP4(v.RemoteIp),
			"local_port": v.LocalPort, "remote_port": v.RemotePort,
			"rx_bytes": v.RxBytes, "rx_packets": v.RxPackets, "tx_bytes": v.TxBytes, "tx_packets": v.TxPackets,
		}
	case *kext_interface.ConnectionEndV6:
		return "ConnectionEndV6", map[string]any{
			"process_id": v.ProcessId, "direction": v.Direction, "protocol": v.Protocol,
			"local_ip": hexIP16(v.LocalIp), "remote_ip": hexIP16(v.RemoteIp),
			"local_port": v.LocalPort, "remote_port": v.RemotePort,
			"rx_bytes": v.RxBytes, "rx_packets": v.RxPackets, "tx_bytes": v.TxBytes, "tx_packets": v.TxPackets,
		}
	case *kext_interface.ConnectionUpdateV4:
		return "ConnectionUpdateV4", map[string]any{
			"protocol": v.Protocol, "local_ip": hexIP4(v.LocalIp), "remote_ip": hexIP4(v.RemoteIp),
			"local_port": v.LocalPort, "remote_port": v.RemotePort,
			"rx_bytes": v.RxBytes, "rx_packets": v.RxPackets, "tx_bytes": v.TxBytes, "tx_packets": v.TxPackets,
		}
	case *kext_interface.ConnectionUpdateV6:
		return "ConnectionUpdateV6", map[string]any{
			"protocol": v.Protocol, "local_ip": hexIP16(v.LocalIp), "remote_ip": hexIP16(v.RemoteIp),
			"local_port": v.LocalPort, "remote_port": v.RemotePort,
			"rx_bytes": v.RxBytes, "rx_packets": v.RxPackets, "tx_bytes": v.TxBytes, "tx_packets": v.TxPackets,
		}
	case *kext_interface.ConnectionUpdateEnd:
		return "ConnectionUpdateEnd", map[string]any{"timestamp": v.Timestamp}
	case *kext_interface.LogLine:
		return "LogLine", map[string]any{
			"severity": v.Severity, "line": v.Line, "line_hex": hex.EncodeToString([]byte(v.Line)),
		}
	default:
		return fmt.Sprintf("%T", info), map[string]any{}
	}
}

// recordingReader keeps every byte read through it, so the frame RecvInfo
// consumed can be logged next to what it parsed from it.
type recordingReader struct {
	reader io.Reader
	taken  []byte
}

func (r *recordingReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	if n > 0 {
		r.taken = append(r.taken, buffer[:n]...)
	}
	return n, err
}

func (r *recordingReader) take() []byte {
	taken := r.taken
	r.taken = nil
	return taken
}

// commandWriter is the agent's write side: every Write is one command message
// (the device and the message pipe both work that way), logged with its bytes
// and, for a scripted command, the spec it was encoded from. Writes are
// serialized so the log's order is the order the commands went out.
type commandWriter struct {
	mutex  *sync.Mutex
	writer io.Writer
	log    *eventLog
	seq    *atomic.Int64
	source string
	spec   map[string]any
}

func (w commandWriter) Write(buffer []byte) (int, error) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	n, err := w.writer.Write(buffer)
	record := map[string]any{
		"rec": "command", "seq": w.seq.Add(1) - 1, "source": w.source,
		"bytes": hex.EncodeToString(buffer), "written": n,
	}
	if len(buffer) > 0 {
		record["type"] = buffer[0]
	}
	if w.spec != nil {
		record["spec"] = w.spec
	}
	if err != nil {
		record["error"] = err.Error()
	}
	w.log.write(record)
	return n, err
}

// readWriter pairs the recorded read side with a command writer, the shape
// handleInfo takes.
type readWriter struct {
	io.Reader
	io.Writer
}

// ---- Scripted policy ----------------------------------------------------------

// Policy is ZF_POLICY's JSON.
//
//	{
//	  "default_verdict": 3,        // pended packets no rule matches; null: hold (no answer)
//	  "answer_info_only": false,   // also "answer" info-only events (a buggy agent)
//	  "rules": [{
//	    "match": {"seq": 0, "kind": "ConnectionV4", "remote_ip": "1.1.1.1", "remote_port": 443,
//	              "local_port": 5, "protocol": 6, "direction": 0, "info_only": false,
//	              "payload_layer": 4, "line_contains": "..."},
//	    "verdict": 5,              // absent: default_verdict; null: hold
//	    "delay_ms": 20,            // before the verdict
//	    "commands": [...],         // after the verdict, see runCommand
//	    "once": true               // the rule fires for the first match only
//	  }],
//	  "on_start": [...],           // commands sent right after attaching
//	  "stdin": true                // also run commands read from stdin, one JSON per line
//	}
type Policy struct {
	DefaultVerdict *uint8           `json:"default_verdict"`
	AnswerInfoOnly bool             `json:"answer_info_only"`
	Rules          []*Rule          `json:"rules"`
	OnStart        []map[string]any `json:"on_start"`
	Stdin          bool             `json:"stdin"`
}

type Rule struct {
	Match    map[string]any   `json:"match"`
	Verdict  json.RawMessage  `json:"verdict"`
	DelayMs  int              `json:"delay_ms"`
	Commands []map[string]any `json:"commands"`
	Once     bool             `json:"once"`
	fired    bool
}

func loadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	policy := &Policy{}
	if err := decodeJSON(data, policy); err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	return policy, nil
}

// decodeJSON keeps numbers exact (json.Number): ids and cursors are u64, past float64's
// precision.
func decodeJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(value)
}

// scripted is the state of one scripted session.
type scripted struct {
	policy *Policy
	file   io.ReadWriteCloser
	log    *eventLog
	// writeMutex and commandSeq are shared by every commandWriter.
	writeMutex sync.Mutex
	commandSeq atomic.Int64
	// lastCursor is the Timestamp of the last ConnectionUpdateEnd seen (0 before
	// the first), for {"cmd": "get_connections_update", "cursor": "last"}.
	lastCursor atomic.Uint64
	closed     atomic.Bool
	// stdinBusy is held while a stdin command runs and is logged, so a read
	// loop that ends because of that command (a "close") lets it finish and log
	// stdin_done before the process exits.
	stdinBusy sync.Mutex
}

func (s *scripted) writer(source string, spec map[string]any) io.Writer {
	return commandWriter{mutex: &s.writeMutex, writer: s.file, log: s.log, seq: &s.commandSeq, source: source, spec: spec}
}

// fieldValue is the value a match key compares against, for this event.
func fieldValue(kind string, fields map[string]any, key string, seq int64) (any, bool) {
	switch key {
	case "seq":
		return seq, true
	case "kind":
		return kind, true
	case "remote_ip", "local_ip":
		text, ok := fields[key+"_text"]
		if !ok {
			hexIP, ok := fields[key].(string)
			if !ok {
				return nil, false
			}
			raw, _ := hex.DecodeString(hexIP)
			return net.IP(raw).String(), true
		}
		return text, true
	case "line_contains":
		return fields["line"], true
	}
	value, ok := fields[key]
	return value, ok
}

func matches(rule *Rule, kind string, fields map[string]any, seq int64) bool {
	if rule.Once && rule.fired {
		return false
	}
	for key, want := range rule.Match {
		got, ok := fieldValue(kind, fields, key, seq)
		if !ok {
			return false
		}
		if key == "line_contains" {
			line, _ := got.(string)
			needle, _ := want.(string)
			if !strings.Contains(line, needle) {
				return false
			}
			continue
		}
		if key == "remote_ip" || key == "local_ip" {
			wantIP := net.ParseIP(fmt.Sprint(want))
			gotIP := net.ParseIP(fmt.Sprint(got))
			if wantIP == nil || gotIP == nil || !wantIP.Equal(gotIP) {
				return false
			}
			continue
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			return false
		}
	}
	return true
}

// handle applies the scripted policy to one parsed event.
func (s *scripted) handle(info kext_interface.Info, kind string, fields map[string]any, seq int64) {
	if end, ok := info.(*kext_interface.ConnectionUpdateEnd); ok {
		s.lastCursor.Store(end.Timestamp)
	}

	var rule *Rule
	for _, candidate := range s.policy.Rules {
		if matches(candidate, kind, fields, seq) {
			rule = candidate
			break
		}
	}
	if rule != nil {
		rule.fired = true
		if rule.DelayMs > 0 {
			time.Sleep(time.Duration(rule.DelayMs) * time.Millisecond)
		}
	}

	// The verdict, for a pended packet (a ConnectionV4/V6 that is not info-only).
	var id uint64
	var pended bool
	switch v := info.(type) {
	case *kext_interface.ConnectionV4:
		id, pended = v.Id, !v.IsInfoOnly() || s.policy.AnswerInfoOnly
	case *kext_interface.ConnectionV6:
		id, pended = v.Id, !v.IsInfoOnly() || s.policy.AnswerInfoOnly
	}
	if pended {
		verdict := s.policy.DefaultVerdict
		if rule != nil && len(rule.Verdict) > 0 {
			if string(rule.Verdict) == "null" {
				verdict = nil
			} else {
				var value uint8
				if err := json.Unmarshal(rule.Verdict, &value); err != nil {
					s.log.write(map[string]any{"rec": "policy_error", "error": err.Error()})
				} else {
					verdict = &value
				}
			}
		}
		if verdict != nil {
			spec := map[string]any{"cmd": "verdict", "id": id, "verdict": *verdict}
			_ = kext_interface.SendVerdictCommand(s.writer("verdict", spec), kext_interface.Verdict{Id: id, Verdict: *verdict})
		}
	}

	if rule != nil {
		for _, command := range rule.Commands {
			s.runCommand(command, fields, "rule")
		}
	}
}

func specUint(spec map[string]any, key string) uint64 {
	switch v := spec[key].(type) {
	case float64:
		return uint64(v)
	case json.Number:
		n, _ := strconv.ParseUint(string(v), 10, 64)
		return n
	case string:
		n, _ := strconv.ParseUint(v, 10, 64)
		return n
	case uint64:
		return v
	case uint8:
		return uint64(v)
	case uint16:
		return uint64(v)
	}
	return 0
}

// tupleFrom fills the update fields a spec leaves out from the current event
// ({"from_event": true}), so a rule can update the connection it just saw.
func tupleFrom(spec map[string]any, event map[string]any) map[string]any {
	merged := map[string]any{}
	if from, _ := spec["from_event"].(bool); from && event != nil {
		for _, key := range []string{"protocol", "local_port", "remote_port"} {
			merged[key] = event[key]
		}
		for _, key := range []string{"local_ip", "remote_ip"} {
			raw, _ := hex.DecodeString(fmt.Sprint(event[key]))
			merged[key] = net.IP(raw).String()
		}
	}
	for key, value := range spec {
		merged[key] = value
	}
	return merged
}

func ipBytes(text string, size int) ([]byte, error) {
	ip := net.ParseIP(text)
	if ip == nil {
		return nil, fmt.Errorf("bad address %q", text)
	}
	if size == 4 {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("%q is not IPv4", text)
	}
	return ip.To16(), nil
}

// runCommand encodes one command with kext_interface and writes it.
//
//	{"cmd": "verdict", "id": N, "verdict": V}
//	{"cmd": "update_v4" | "update_v6", "protocol": 6, "local_ip": "...", "local_port": 1,
//	 "remote_ip": "...", "remote_port": 2, "verdict": V}     ("from_event": true fills the tuple)
//	{"cmd": "clear_cache" | "get_logs" | "print_memory_stats" | "clean_ended_connections" | "shutdown"}
//	{"cmd": "get_connections_update", "cursor": "last" | N}
//	{"cmd": "sleep", "ms": N}
//	{"cmd": "mark", "label": "..."}   a log record only (a sync point for the test)
//	{"cmd": "close"}                  hang up, as an agent that exits would
func (s *scripted) runCommand(spec map[string]any, event map[string]any, source string) {
	var err error
	name, _ := spec["cmd"].(string)
	switch name {
	case "verdict":
		err = kext_interface.SendVerdictCommand(s.writer(source, spec), kext_interface.Verdict{
			Id: specUint(spec, "id"), Verdict: uint8(specUint(spec, "verdict")),
		})
	case "update_v4":
		spec = tupleFrom(spec, event)
		update := kext_interface.UpdateV4{
			Protocol: uint8(specUint(spec, "protocol")), LocalPort: uint16(specUint(spec, "local_port")),
			RemotePort: uint16(specUint(spec, "remote_port")), Verdict: uint8(specUint(spec, "verdict")),
		}
		var local, remote []byte
		if local, err = ipBytes(fmt.Sprint(spec["local_ip"]), 4); err == nil {
			if remote, err = ipBytes(fmt.Sprint(spec["remote_ip"]), 4); err == nil {
				copy(update.LocalAddress[:], local)
				copy(update.RemoteAddress[:], remote)
				err = kext_interface.SendUpdateV4Command(s.writer(source, spec), update)
			}
		}
	case "update_v6":
		spec = tupleFrom(spec, event)
		update := kext_interface.UpdateV6{
			Protocol: uint8(specUint(spec, "protocol")), LocalPort: uint16(specUint(spec, "local_port")),
			RemotePort: uint16(specUint(spec, "remote_port")), Verdict: uint8(specUint(spec, "verdict")),
		}
		var local, remote []byte
		if local, err = ipBytes(fmt.Sprint(spec["local_ip"]), 16); err == nil {
			if remote, err = ipBytes(fmt.Sprint(spec["remote_ip"]), 16); err == nil {
				copy(update.LocalAddress[:], local)
				copy(update.RemoteAddress[:], remote)
				err = kext_interface.SendUpdateV6Command(s.writer(source, spec), update)
			}
		}
	case "clear_cache":
		err = kext_interface.SendClearCacheCommand(s.writer(source, spec))
	case "get_connections_update":
		var cursor uint64
		if spec["cursor"] == "last" {
			cursor = s.lastCursor.Load()
		} else {
			cursor = specUint(spec, "cursor")
		}
		resolved := map[string]any{}
		for key, value := range spec {
			resolved[key] = value
		}
		resolved["cursor_sent"] = cursor
		err = kext_interface.SendGetConnectionsUpdateCommand(s.writer(source, resolved), cursor)
	case "get_logs":
		err = kext_interface.SendGetLogsCommand(s.writer(source, spec))
	case "print_memory_stats":
		err = kext_interface.SendPrintMemoryStatsCommand(s.writer(source, spec))
	case "clean_ended_connections":
		err = kext_interface.SendCleanEndedConnectionsCommand(s.writer(source, spec))
	case "shutdown":
		err = kext_interface.SendShutdownCommand(s.writer(source, spec))
	case "sleep":
		time.Sleep(time.Duration(specUint(spec, "ms")) * time.Millisecond)
	case "mark":
		s.log.write(map[string]any{"rec": "mark", "label": spec["label"], "source": source})
	case "close":
		s.closed.Store(true)
		s.log.write(map[string]any{"rec": "close", "source": source})
		err = s.file.Close()
	default:
		err = fmt.Errorf("unknown command %q", name)
	}
	if err != nil {
		s.log.write(map[string]any{"rec": "command_error", "spec": spec, "source": source, "error": err.Error()})
	}
}

// readStdin runs the commands the test writes to stdin, one JSON object per line.
func (s *scripted) readStdin() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	count := 0
	for scanner.Scan() {
		var spec map[string]any
		if err := decodeJSON(scanner.Bytes(), &spec); err != nil {
			s.log.write(map[string]any{"rec": "command_error", "source": "stdin", "error": err.Error()})
			continue
		}
		s.stdinBusy.Lock()
		s.runCommand(spec, nil, "stdin")
		count++
		s.log.write(map[string]any{"rec": "stdin_done", "count": count})
		s.stdinBusy.Unlock()
	}
}

// interfaceConstants are the protocol constants kext_interface defines, for the
// test to compare with the driver's (protocol/src, driver/src/connection.rs).
func interfaceConstants() map[string]any {
	return map[string]any{
		"verdicts": map[string]any{
			"VerdictUndecided": kext_interface.VerdictUndecided, "VerdictUndeterminable": kext_interface.VerdictUndeterminable,
			"VerdictAccept": kext_interface.VerdictAccept, "VerdictPermanentAccept": kext_interface.VerdictPermanentAccept,
			"VerdictBlock": kext_interface.VerdictBlock, "VerdictPermanentBlock": kext_interface.VerdictPermanentBlock,
			"VerdictDrop": kext_interface.VerdictDrop, "VerdictPermanentDrop": kext_interface.VerdictPermanentDrop,
			"VerdictRerouteToNameserver": kext_interface.VerdictRerouteToNameserver,
			"VerdictRerouteToTunnel":     kext_interface.VerdictRerouteToTunnel, "VerdictFailed": kext_interface.VerdictFailed,
		},
		"severities": map[string]any{
			"SeverityTrace": kext_interface.SeverityTrace, "SeverityDebug": kext_interface.SeverityDebug,
			"SeverityInfo": kext_interface.SeverityInfo, "SeverityWarn": kext_interface.SeverityWarn,
			"SeverityError": kext_interface.SeverityError, "SeverityFatal": kext_interface.SeverityFatal,
		},
		"commands": map[string]any{
			"CommandShutdown": kext_interface.CommandShutdown, "CommandVerdict": kext_interface.CommandVerdict,
			"CommandUpdateV4": kext_interface.CommandUpdateV4, "CommandUpdateV6": kext_interface.CommandUpdateV6,
			"CommandClearCache": kext_interface.CommandClearCache, "CommandGetConnectionsUpdate": kext_interface.CommandGetConnectionsUpdate,
			"CommandGetLogs": kext_interface.CommandGetLogs, "CommandPrintMemoryStats": kext_interface.CommandPrintMemoryStats,
			"CommandCleanEndedConnections": kext_interface.CommandCleanEndedConnections,
		},
		"info_only_packet_id": uint64(kext_interface.INFO_ONLY_PACKET_ID),
		"interface_version":   kext_interface.InterfaceVersion,
	}
}

// ---- The session ----------------------------------------------------------------

// testModesRequested says whether any test mode is switched on.
func testModesRequested() bool {
	return os.Getenv("ZF_EVENT_LOG") != "" || os.Getenv("ZF_POLICY") != "" || os.Getenv("ZF_READ_BUFFER") != ""
}

// runTestModes is runSimulation with the test modes. Returns the exit code.
func runTestModes(pipePath string) int {
	readBufferSize := 1024
	if text := os.Getenv("ZF_READ_BUFFER"); text != "" {
		size, err := strconv.Atoi(text)
		if err != nil || size <= 0 {
			log.Printf("sim: bad ZF_READ_BUFFER %q", text)
			return 2
		}
		readBufferSize = size
	}

	var events *eventLog
	if path := os.Getenv("ZF_EVENT_LOG"); path != "" {
		var err error
		if events, err = openEventLog(path); err != nil {
			log.Printf("sim: cannot open ZF_EVENT_LOG: %s", err)
			return 2
		}
		defer events.close()
	}

	var policy *Policy
	if path := os.Getenv("ZF_POLICY"); path != "" {
		var err error
		if policy, err = loadPolicy(path); err != nil {
			log.Printf("sim: %s", err)
			return 2
		}
	}

	log.Printf("sim: attaching to mock driver %s (test modes, read buffer %d)", pipePath, readBufferSize)
	file, err := kext_interface.OpenSimConn(pipePath, readBufferSize)
	if err != nil {
		events.write(map[string]any{"rec": "exit", "error": err.Error(), "phase": "open"})
		log.Printf("sim: failed to open driver endpoint: %s", err)
		return 1
	}
	defer file.Close()
	events.write(map[string]any{"rec": "attached", "read_buffer": readBufferSize, "constants": interfaceConstants()})
	logInterfaceVersion()

	session := &scripted{policy: policy, file: file, log: events}
	reader := &recordingReader{reader: file}

	if policy != nil {
		for _, command := range policy.OnStart {
			session.runCommand(command, nil, "on_start")
		}
		if policy.Stdin {
			go session.readStdin()
		}
	}

	var seq int64
	for {
		info, err := kext_interface.RecvInfo(reader)
		frame := reader.take()
		if err != nil {
			if session.closed.Load() {
				// The agent hung up itself: let the close finish and be logged.
				session.stdinBusy.Lock()
				session.stdinBusy.Unlock()
			}
			record := map[string]any{
				"rec": "recv_error", "seq": seq, "error": err.Error(), "frame": hex.EncodeToString(frame),
				"unknown_info_type": errors.Is(err, kext_interface.ErrorUnknownInfoType),
				"eof":               errors.Is(err, io.EOF) || isHandleEOF(err),
				"closed_by_agent":   session.closed.Load(),
			}
			events.write(record)
			log.Printf("sim: connection closed: %s", err)
			events.write(map[string]any{"rec": "exit", "error": err.Error(), "events": seq})
			return 0
		}
		kind, fields := infoFields(info)
		record := map[string]any{"rec": "event", "seq": seq, "kind": kind, "fields": fields, "frame": hex.EncodeToString(frame)}
		if len(frame) > 0 {
			record["info_type"] = frame[0]
		}
		events.write(record)

		if policy != nil {
			session.handle(info, kind, fields, seq)
		} else {
			handleInfo(readWriter{reader, session.writer("policy", nil)}, info)
		}
		seq++
	}
}
