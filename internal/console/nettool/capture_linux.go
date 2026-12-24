// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package nettool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"
)

func swap16(n uint16) uint16 { return n<<8 | n>>8 }

// packets gives every packet of a link to f until ctx ends, and says how many the kernel threw away. The room for waiting packets is small: when this program is too slow
// the packets are lost to it, and never to the calls.
func packets(ctx context.Context, link string, filter []instr, f func(b []byte, wire int)) (lost int, err error) {
	i, err := net.InterfaceByName(link)
	if err != nil {
		return 0, fmt.Errorf("there is no link %s: see show links", link)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0) // no protocol: nothing comes before the bind
	if err != nil {
		return 0, fmt.Errorf("the packets cannot be read: %w", err)
	}
	defer func() { _ = syscall.Close(fd) }()
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2<<20)
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return 0, err
	}
	// before the bind, so that no packet comes that the filter has not seen
	prog := make([]syscall.SockFilter, len(filter))
	for i, x := range filter {
		prog[i] = syscall.SockFilter{Code: x.code, Jt: x.jt, Jf: x.jf, K: x.k}
	}
	fprog := syscall.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}                                                                                                                  //nolint:gosec // at most 4096, as a test counts
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER, uintptr(unsafe.Pointer(&fprog)), unsafe.Sizeof(fprog), 0); e != 0 { //nolint:gosec // the kernel reads the program
		return 0, fmt.Errorf("the filter of the capture was not taken: %w", e)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: swap16(syscall.ETH_P_ALL), Ifindex: i.Index}); err != nil {
		return 0, fmt.Errorf("the link cannot be read: %w", err)
	}
	b := make([]byte, 1<<16)
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, b, syscall.MSG_TRUNC)
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.ENETDOWN) {
			return 0, errors.New("the link went down")
		}
		if err != nil {
			return 0, err
		}
		f(b[:min(n, len(b))], n)
	}
	var st struct{ packets, drops uint32 }
	size := uint32(unsafe.Sizeof(st))
	const packetStatistics = 6
	if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_PACKET, packetStatistics, uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(&size)), 0); e == 0 { //nolint:gosec // the kernel fills the two numbers
		lost = int(st.drops)
	}
	return lost, nil
}
