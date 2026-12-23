// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package host

import (
	"errors"
	"net"
	"syscall"
	"time"
)

func attributes(p Proc) (*syscall.SysProcAttr, error) {
	if p.User != "" || p.NetRaw {
		return nil, errors.New("only on the SBC")
	}
	return &syscall.SysProcAttr{Setpgid: true}, nil
}

// Peer is for the SBC.
func Peer(*net.UnixConn) (uid int, session string, err error) {
	return -1, "", errors.New("only on the SBC")
}

func setClock(time.Time) error { return errors.New("only on the SBC") }
