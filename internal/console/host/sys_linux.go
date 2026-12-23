// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package host

import (
	"errors"
	"net"
	"syscall"
	"time"
)

const capNetRaw = 13

// attributes puts the program in a process group of its own, and gives it the user that was asked for.
func attributes(p Proc) (*syscall.SysProcAttr, error) {
	a := &syscall.SysProcAttr{Setpgid: true}
	if p.User == "" {
		if p.NetRaw {
			return nil, errors.New("the right for raw packets is not for root")
		}
		return a, nil
	}
	uid, gid, err := lookup(p.User)
	if err != nil {
		return nil, err
	}
	if uid <= 0 || gid <= 0 {
		return nil, errors.New("this user has more rights than it should have")
	}
	a.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}} //nolint:gosec // ids of this system
	a.Pdeathsig = syscall.SIGKILL
	if p.NetRaw {
		a.AmbientCaps = []uintptr{capNetRaw}
	}
	return a, nil
}

// PeerUID is the user at the other end of a unix connection, as the kernel recorded it.
func PeerUID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	uid, cerr := -1, error(nil)
	if err := raw.Control(func(fd uintptr) {
		var u *syscall.Ucred
		if u, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); cerr == nil { //nolint:gosec // a file descriptor fits an int
			uid = int(u.Uid)
		}
	}); err != nil {
		return -1, err
	}
	return uid, cerr
}

func setClock(t time.Time) error {
	tv := syscall.NsecToTimeval(t.UnixNano())
	return syscall.Settimeofday(&tv)
}
