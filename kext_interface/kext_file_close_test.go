//go:build windows

package kext_interface

// KextFile with a read pending, as an agent's listener always has one: writes from other
// goroutines and Close. Uses the message pipe from pipe_connection_test.go, which behaves like
// the device for these (overlapped handle, one write is one message).

import (
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// openPendingRead connects a client to a fresh pipe and starts a RecvInfo that blocks (the
// server writes nothing). Returns the file and a channel with the read's result.
func openPendingRead(t *testing.T) (*KextFile, windows.Handle, chan error) {
	t.Helper()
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
	<-accepted
	read := make(chan error, 1)
	go func() {
		_, err := RecvInfo(file)
		read <- err
	}()
	time.Sleep(200 * time.Millisecond) // let the read get pending
	select {
	case err := <-read:
		t.Fatalf("the read returned early: %v", err)
	default:
	}
	return file, server, read
}

// nexufend's command worker writes while its listener's read is pending: the write must not
// wait for the read.
func TestWriteWhileReadIsPending(t *testing.T) {
	file, server, read := openPendingRead(t)
	defer file.Close()

	wrote := make(chan error, 1)
	go func() { wrote <- SendGetLogsCommand(file) }()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatalf("write: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a write waited for the pending read")
	}
	buf := make([]byte, 16)
	var n uint32
	if err := windows.ReadFile(server, buf, &n, nil); err != nil || n != 1 || buf[0] != CommandGetLogs {
		t.Fatalf("server got %x, %v", buf[:n], err)
	}
	// Unblock the reader: the server hangs up.
	procDisconnectNamedPipe.Call(uintptr(server))
	<-read
}

// ZF-28 (docs/sim-findings.md)
// Close must cancel the pending read and return ("Cancel anything still pending so the kernel
// releases our buffers", kext_file.go), and the read must end with an error.
func TestCloseCancelsPendingRead(t *testing.T) {
	file, server, read := openPendingRead(t)

	closed := make(chan error, 1)
	go func() { closed <- file.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		// Unblock everything before failing: the server hanging up completes the read.
		procDisconnectNamedPipe.Call(uintptr(server))
		<-read
		<-closed
		t.Fatal("Close waited for the pending read")
	}
	// A write after Close fails at once instead of waiting.
	wrote := make(chan error, 1)
	go func() { wrote <- SendGetLogsCommand(file) }()
	select {
	case err := <-wrote:
		if err == nil {
			t.Error("a write after Close succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Error("a write after Close waited")
	}
	select {
	case err := <-read:
		if err == nil {
			t.Error("the cancelled read returned an Info")
		}
	case <-time.After(2 * time.Second):
		t.Error("the pending read did not end after Close")
	}
}

// ZF-28 (docs/sim-findings.md)
// Cancel aborts the pending read without closing the file.
func TestCancelAbortsPendingRead(t *testing.T) {
	file, server, read := openPendingRead(t)
	defer file.Close()

	cancelled := make(chan error, 1)
	go func() { cancelled <- file.Cancel() }()
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		procDisconnectNamedPipe.Call(uintptr(server))
		<-read
		<-cancelled
		t.Fatal("Cancel waited for the pending read")
	}
	select {
	case err := <-read:
		if err == nil {
			t.Error("the cancelled read returned an Info")
		}
	case <-time.After(2 * time.Second):
		t.Error("the pending read did not end after Cancel")
	}
}
