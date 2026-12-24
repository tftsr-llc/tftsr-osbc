// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	tcGet = 0x40487413 // TIOCGETA
	tcSet = 0x80487414 // TIOCSETA
)

// IsTerminal says whether f is a terminal.
func IsTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tcGet, uintptr(unsafe.Pointer(&t))) //nolint:gosec // the ioctl fills one struct
	return e == 0
}

// echoOff switches the echo of f off and returns the function that puts the terminal back.
func echoOff(f *os.File) (restore func(), err error) {
	var old syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tcGet, uintptr(unsafe.Pointer(&old))); e != 0 { //nolint:gosec // the ioctl fills one struct
		return nil, e
	}
	t := old
	t.Lflag &^= syscall.ECHO
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tcSet, uintptr(unsafe.Pointer(&t))); e != 0 { //nolint:gosec // the ioctl reads one struct
		return nil, e
	}
	return func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tcSet, uintptr(unsafe.Pointer(&old))) //nolint:gosec // the ioctl reads one struct
	}, nil
}

// EchoOff switches the echo of f off and returns the function that puts the terminal back.
func EchoOff(f *os.File) (restore func(), err error) { return echoOff(f) }

// RawMode makes the terminal give every key as it is typed, without echo (the editor draws the line itself) and without the terminal's own
// signal keys (Ctrl-C, Ctrl-\\ and Ctrl-Z are keys of the editor while a line is edited), and returns what puts the settings back. The output
// still turns a line feed into a line break. A command runs after the settings were put back, so Ctrl-C interrupts it as usual.
func RawMode(f *os.File) (restore func(), err error) {
	var old syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tcGet, uintptr(unsafe.Pointer(&old))); e != 0 { //nolint:gosec // the ioctl fills one struct
		return nil, e
	}
	t := old
	t.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG | syscall.IEXTEN // the signal keys and the extended ones (Ctrl-V, Ctrl-O) are keys of the editor
	t.Iflag &^= syscall.IXON | syscall.INLCR | syscall.IGNCR | syscall.ISTRIP // no flow control (Ctrl-S would stop the restore), and the bytes are the bytes; ICRNL stays: Enter is a line feed
	t.Cc[syscall.VMIN], t.Cc[syscall.VTIME] = 1, 0
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tcSet, uintptr(unsafe.Pointer(&t))); e != 0 { //nolint:gosec // the ioctl reads one struct
		return nil, e
	}
	return func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tcSet, uintptr(unsafe.Pointer(&old))) //nolint:gosec // the ioctl reads one struct
	}, nil
}

type winsize struct{ Row, Col, X, Y uint16 }

const tiocGWINSZ = 0x40087468

// TerminalWidth is the number of columns of the terminal f, or 0 when it is not known.
func TerminalWidth(f *os.File) int {
	var w winsize
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tiocGWINSZ, uintptr(unsafe.Pointer(&w))); e != 0 { //nolint:gosec // the ioctl fills one struct
		return 0
	}
	return int(w.Col)
}

// FlushInput throws away what the terminal f has received and nobody has read.
func FlushInput(f *os.File) {
	const tiocFlush = 0x80047410 // TIOCFLUSH, with FREAD (1): the input queue
	what := 1
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tiocFlush, uintptr(unsafe.Pointer(&what))) //nolint:gosec // the ioctl reads one int
}

// PendingInput gives the number of bytes the terminal f has received and nobody has read, and -1 when it cannot say: something may be there.
func PendingInput(f *os.File) int {
	const fionread = 0x4004667f // FIONREAD
	var n int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), fionread, uintptr(unsafe.Pointer(&n))); e != 0 { //nolint:gosec // the ioctl writes one int
		return -1
	}
	return int(n)
}
