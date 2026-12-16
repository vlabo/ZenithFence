//go:build windows

package kext_interface

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// x/sys/windows has no wrapper for it.
var procDisconnectNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("DisconnectNamedPipe")

// testPipeName is a pipe path no other test (or test run) uses.
func testPipeName() string {
	return fmt.Sprintf(`\\.\pipe\zf-go-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

// newPipeServer creates the server end the way zfsim does (mock/sim/src/pipe/windows.rs): a
// message-mode pipe, so each client write arrives as one message. It is synchronous here; the
// test drives it from one goroutine.
func newPipeServer(t *testing.T, path string) windows.Handle {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateNamedPipe(
		name,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_WAIT,
		1, 64*1024, 64*1024, 0, nil)
	if err != nil {
		t.Fatalf("CreateNamedPipe: %s", err)
	}
	t.Cleanup(func() { windows.CloseHandle(handle) })
	return handle
}

func acceptClient(t *testing.T, server windows.Handle) {
	t.Helper()
	err := windows.ConnectNamedPipe(server, nil)
	if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		t.Fatalf("ConnectNamedPipe: %s", err)
	}
}

func logFrame(line string) []byte {
	frame := []byte{infoLogLine, 0, 0, 0, 0, 3}
	binary.LittleEndian.PutUint32(frame[1:5], uint32(1+len(line)))
	return append(frame, line...)
}

// OpenPipe may run before the script has created the pipe: it retries until the server is up.
func TestOpenPipeWaitsForTheServer(t *testing.T) {
	path := testPipeName()
	opened := make(chan error, 1)
	go func() {
		file, err := OpenPipe(path, 1024)
		if err == nil {
			file.Close()
		}
		opened <- err
	}()

	time.Sleep(300 * time.Millisecond)
	server := newPipeServer(t, path)
	acceptClient(t, server)

	select {
	case err := <-opened:
		if err != nil {
			t.Fatalf("OpenPipe: %s", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("OpenPipe did not return once the pipe existed")
	}
}

// Each command is one message (the driver parses one command per write), events are a byte
// stream however the server splits its writes, and the server hanging up reads as the
// device's end of file.
func TestOpenPipeRoundTrip(t *testing.T) {
	path := testPipeName()
	server := newPipeServer(t, path)
	accepted := make(chan struct{})
	go func() {
		acceptClient(t, server)
		close(accepted)
	}()

	file, err := OpenPipe(path, 1024)
	if err != nil {
		t.Fatalf("OpenPipe: %s", err)
	}
	defer file.Close()
	<-accepted

	// Commands.
	if err := SendVerdictCommand(file, Verdict{Id: 7, Verdict: uint8(VerdictPermanentAccept)}); err != nil {
		t.Fatal(err)
	}
	if err := SendShutdownCommand(file); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	var messages [][]byte
	for i := 0; i < 2; i++ {
		var n uint32
		if err := windows.ReadFile(server, buf, &n, nil); err != nil {
			t.Fatalf("server ReadFile: %s", err)
		}
		messages = append(messages, append([]byte(nil), buf[:n]...))
	}
	wantVerdict := []byte{CommandVerdict, 7, 0, 0, 0, 0, 0, 0, 0, byte(VerdictPermanentAccept)}
	if string(messages[0]) != string(wantVerdict) {
		t.Errorf("verdict message = %v, want %v", messages[0], wantVerdict)
	}
	if string(messages[1]) != string([]byte{CommandShutdown}) {
		t.Errorf("shutdown message = %v, want [%d]", messages[1], CommandShutdown)
	}

	// Events: the first frame split inside its header, the second whole.
	first, second := logFrame("first line"), logFrame("second line")
	for _, chunk := range [][]byte{first[:3], append(first[3:], second...)} {
		var n uint32
		if err := windows.WriteFile(server, chunk, &n, nil); err != nil {
			t.Fatalf("server WriteFile: %s", err)
		}
	}
	for _, want := range []string{"first line", "second line"} {
		info, err := RecvInfo(file)
		if err != nil {
			t.Fatalf("RecvInfo: %s", err)
		}
		line, ok := info.(*LogLine)
		if !ok || line.Line != want || line.Severity != 3 {
			t.Fatalf("RecvInfo = %#v, want log line %q", info, want)
		}
	}

	// The server hangs up: the next read ends like the device's run-down event queue.
	if ok, _, err := procDisconnectNamedPipe.Call(uintptr(server)); ok == 0 {
		t.Fatalf("DisconnectNamedPipe: %s", err)
	}
	if _, err := RecvInfo(file); !errors.Is(err, windows.ERROR_HANDLE_EOF) {
		t.Fatalf("RecvInfo after hang-up: %v, want ERROR_HANDLE_EOF", err)
	}
}
