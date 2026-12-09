// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux || darwin

package main

import (
	"net/netip"
	"syscall"
)

// maxQueued bounds the draining of a socket that audio is still arriving on.
const maxQueued = 4096

// drain judges what is still queued on the socket, without waiting. A read deadline cannot do this: past it, Go returns
// the timeout without looking, so a reader that ran late would leave audio that had arrived to be counted as lost.
func (s *stream) drain(buf []byte) {
	raw, err := s.conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		for range maxQueued {
			n, from, err := syscall.Recvfrom(int(fd), buf, syscall.MSG_DONTWAIT) //nolint:gosec // a descriptor fits
			if err == syscall.EINTR {
				continue
			}
			if err != nil {
				return
			}
			switch a := from.(type) {
			case *syscall.SockaddrInet4:
				s.arrived(netip.AddrFrom4(a.Addr), buf[:n])
			case *syscall.SockaddrInet6:
				s.arrived(netip.AddrFrom16(a.Addr).Unmap(), buf[:n])
			}
		}
	})
}
