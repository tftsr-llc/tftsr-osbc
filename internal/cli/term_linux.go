// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

// IsTerminal says whether f is a terminal.
func IsTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t))) //nolint:gosec // the ioctl fills one struct
	return e == 0
}

// echoOff switches the echo of f off and returns the function that puts the terminal back.
func echoOff(f *os.File) (restore func(), err error) {
	var old syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&old))); e != 0 { //nolint:gosec // the ioctl fills one struct
		return nil, e
	}
	t := old
	t.Lflag &^= syscall.ECHO
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&t))); e != 0 { //nolint:gosec // the ioctl reads one struct
		return nil, e
	}
	return func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&old))) //nolint:gosec // the ioctl reads one struct
	}, nil
}
