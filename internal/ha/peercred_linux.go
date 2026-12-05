// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package ha

import (
	"errors"
	"net"
	"syscall"
)

// peerUID is the user id of the process at the other end of a unix connection, as the kernel recorded it when the connection was made. A variable so that a test
// on another system can say who the peer is.
var peerUID = func(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) //nolint:gosec // a file descriptor fits an int
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	if cred == nil {
		return 0, errors.New("ha: no credentials of the peer")
	}
	return int(cred.Uid), nil
}
