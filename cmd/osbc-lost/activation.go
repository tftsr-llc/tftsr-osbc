// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
)

// activationFD is the first descriptor systemd hands over (sd_listen_fds(3)); the tests change it.
var activationFD uintptr = 3

// routingListener is the listener of the routing port, with at most maxConns connections open. osbc-lost.socket holds the port, so that no other local
// user can bind it while the sidecar is not running: the descriptor it hands over is served, and must be the address -listen names. Run by hand, with no
// socket unit, the sidecar listens itself.
func routingListener(address string, maxConns int) (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return listenLoopback(address, maxConns)
	}
	if !loopback(address) {
		return nil, errNotLoopback
	}
	if os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("the socket unit must hand over exactly one socket, the routing port")
	}
	f := os.NewFile(activationFD, "osbc-lost.socket")
	if f == nil {
		return nil, errors.New("there is no descriptor of the socket unit")
	}
	defer func() { _ = f.Close() }() // FileListener has its own copy
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("the descriptor of the socket unit: %w", err)
	}
	if got := l.Addr().String(); got != address {
		_ = l.Close()
		return nil, fmt.Errorf("the socket unit listens on %s, not on %s", got, address)
	}
	return newCapped(l, maxConns), nil
}
