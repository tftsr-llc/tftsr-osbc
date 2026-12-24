// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package nettool

import (
	"net"
	"syscall"
)

func bindLink(fd uintptr, link string) error {
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, link) //nolint:gosec // a file descriptor fits an int
}

func setHops(c *net.IPConn, v6 bool, hops int) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		if v6 {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, hops) //nolint:gosec // a file descriptor fits an int
		} else {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, hops) //nolint:gosec // a file descriptor fits an int
		}
	}); err != nil {
		return err
	}
	return serr
}
