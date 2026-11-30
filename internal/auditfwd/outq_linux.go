// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package auditfwd

import (
	"crypto/tls"
	"net"
	"syscall"
	"unsafe"
)

// unsent returns how many bytes the kernel still holds for the connection: not yet sent, or sent and not yet acknowledged by the peer's
// TCP. ok is false when it cannot be asked. A connection to a host that has vanished takes the data into its buffer and keeps it
// there for minutes: a write that returned says nothing about delivery, an empty queue does.
func unsent(c net.Conn) (n int, ok bool) {
	if t, isTLS := c.(*tls.Conn); isTLS {
		c = t.NetConn()
	}
	tcp, isTCP := c.(*net.TCPConn)
	if !isTCP {
		return 0, false
	}
	sc, err := tcp.SyscallConn()
	if err != nil {
		return 0, false
	}
	var errno syscall.Errno
	var queued int32
	if err := sc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCOUTQ, uintptr(unsafe.Pointer(&queued))) //nolint:gosec // an ioctl that fills one int
	}); err != nil || errno != 0 {
		return 0, false
	}
	return int(queued), true
}
