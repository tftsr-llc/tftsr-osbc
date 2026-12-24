// SPDX-License-Identifier: AGPL-3.0-only

package ptytest

import (
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

func open() (keys, tty *os.File, err error) {
	keys, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var locked, number int32
	for _, c := range []struct {
		call uintptr
		at   *int32
	}{{syscall.TIOCSPTLCK, &locked}, {syscall.TIOCGPTN, &number}} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, keys.Fd(), c.call, uintptr(unsafe.Pointer(c.at))); e != 0 { //nolint:gosec // the ioctl reads or fills one int
			_ = keys.Close()
			return nil, nil, e
		}
	}
	tty, err = os.OpenFile("/dev/pts/"+strconv.Itoa(int(number)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = keys.Close()
		return nil, nil, err
	}
	return keys, tty, nil
}

func lflag(f *os.File) (uint64, error) {
	var t syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t))); e != 0 { //nolint:gosec // the ioctl fills one struct
		return 0, e
	}
	return uint64(t.Lflag), nil
}
