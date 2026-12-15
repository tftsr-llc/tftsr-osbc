// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
)

// activationFD is the first descriptor systemd hands over (sd_listen_fds(3)); the tests change it.
var activationFD uintptr = 3

// controlListener is the listener of the control port. osbc-msrp.socket holds the port, so that no other local user can bind it while the relay is not
// running and answer the signalling service in its place: the descriptor it hands over is served, and must be the address -control names. Run by hand, with
// no socket unit, the relay listens itself.
func controlListener(ctx context.Context, address string) (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	}
	if os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("the socket unit must hand over exactly one socket, the control port")
	}
	f := os.NewFile(activationFD, "osbc-msrp.socket")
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
	return l, nil
}
