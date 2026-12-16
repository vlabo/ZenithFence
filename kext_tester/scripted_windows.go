//go:build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isHandleEOF: KextFile reports the mock driver hanging up (and the device's
// event queue running down) as ERROR_HANDLE_EOF.
func isHandleEOF(err error) bool {
	return errors.Is(err, windows.ERROR_HANDLE_EOF)
}
