// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package ha

import (
	"errors"
	"net"
)

// peerUID is known on Linux only: elsewhere no peer is trusted (tests replace it).
var peerUID = func(*net.UnixConn) (int, error) {
	return 0, errors.New("ha: the user of a unix peer is checked on Linux only")
}
