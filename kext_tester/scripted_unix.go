//go:build !windows

package main

// isHandleEOF: off Windows the socket reports a hang-up as io.EOF, which the
// caller checks.
func isHandleEOF(err error) bool {
	return false
}
