// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
)

// activationFDs are the descriptors systemd hands over, n of them from 3 on (sd_listen_fds(3)); the tests change it.
var activationFDs = func(n int) []uintptr {
	out := make([]uintptr, n)
	for i := range out {
		out[i] = uintptr(3 + i)
	}
	return out
}

// listeners are the sockets the relay serves.
type listeners struct {
	control net.Listener
	data    []net.Listener
}

func closeAll(ls []net.Listener) {
	for _, l := range ls {
		_ = l.Close()
	}
}

func plain(addr string) (string, error) {
	ap, err := netip.ParseAddrPort(addr)
	return ap.String(), err
}

// openListeners opens the control port and the ports the peers connect to. osbc-msrp.socket holds all of them, so that no other local user can bind one
// while the relay is not running (and answer the signalling service, or take the messages of a session, in its place): the descriptors it hands over are
// served, and are exactly the addresses -control and -listen name, each once. Run by hand, with no socket unit, the relay listens itself.
func openListeners(ctx context.Context, control string, addrs []string) (*listeners, error) {
	var lc net.ListenConfig
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		var out listeners
		for _, a := range addrs {
			l, err := lc.Listen(ctx, "tcp", a)
			if err != nil {
				closeAll(out.data)
				return nil, err
			}
			out.data = append(out.data, l)
		}
		c, err := lc.Listen(ctx, "tcp", control)
		if err != nil {
			closeAll(out.data)
			return nil, err
		}
		out.control = c
		return &out, nil
	}
	want := map[string]bool{}
	for _, a := range append([]string{control}, addrs...) {
		p, err := plain(a)
		if err != nil {
			return nil, err
		}
		want[p] = true
	}
	n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || n != len(want) {
		return nil, fmt.Errorf("the socket unit must hand over exactly %d sockets (the control port and one for each service address)", len(want))
	}
	var out listeners
	fail := func(err error) (*listeners, error) {
		closeAll(out.data)
		if out.control != nil {
			_ = out.control.Close()
		}
		return nil, err
	}
	cp, _ := plain(control)
	for i, fd := range activationFDs(n) {
		f := os.NewFile(fd, "osbc-msrp.socket")
		if f == nil {
			return fail(errors.New("there is no descriptor of the socket unit"))
		}
		l, err := net.FileListener(f) // has its own copy
		_ = f.Close()
		if err != nil {
			return fail(fmt.Errorf("descriptor %d of the socket unit: %w", i, err))
		}
		got, _ := plain(l.Addr().String())
		if !want[got] {
			_ = l.Close()
			return fail(fmt.Errorf("the socket unit listens on %s, which is not an address of the configuration", got))
		}
		delete(want, got)
		if got == cp {
			out.control = l
		} else {
			out.data = append(out.data, l)
		}
	}
	return &out, nil
}
