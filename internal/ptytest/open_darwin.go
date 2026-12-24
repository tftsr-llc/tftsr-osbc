// SPDX-License-Identifier: AGPL-3.0-only

package ptytest

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

func open() (keys, tty *os.File, err error) {
	keys, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	name := make([]byte, 128)
	for _, call := range []uintptr{syscall.TIOCPTYGRANT, syscall.TIOCPTYUNLK, syscall.TIOCPTYGNAME} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, keys.Fd(), call, uintptr(unsafe.Pointer(&name[0]))); e != 0 { //nolint:gosec // the last ioctl fills 128 bytes
			_ = keys.Close()
			return nil, nil, e
		}
	}
	tty, err = os.OpenFile(string(name[:bytes.IndexByte(name, 0)]), os.O_RDWR|syscall.O_NOCTTY, 0) //nolint:gosec // the name the kernel gave
	if err != nil {
		_ = keys.Close()
		return nil, nil, err
	}
	return keys, tty, nil
}

func lflag(f *os.File) (uint64, error) {
	var t syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGETA, uintptr(unsafe.Pointer(&t))); e != 0 { //nolint:gosec // the ioctl fills one struct
		return 0, e
	}
	return t.Lflag, nil
}
