// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"
)

// held is what osbc-msrp.socket does: it listens before the service runs, and hands the descriptor over.
func held(t *testing.T) (addr string, fd uintptr) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return l.Addr().String(), f.Fd()
}

func activate(t *testing.T, pid, fds string, fd uintptr) {
	t.Helper()
	t.Setenv("LISTEN_PID", pid)
	t.Setenv("LISTEN_FDS", fds)
	was := activationFD
	activationFD = fd
	t.Cleanup(func() { activationFD = was })
}

// The control port is held by a systemd socket unit, so that no other local user can bind it while the relay is not running: the relay serves the descriptor
// it is given and does not bind the port itself (which would fail, the port being taken).
func TestTheRelayServesTheControlSocketItIsHanded(t *testing.T) {
	addr, fd := held(t)
	activate(t, strconv.Itoa(os.Getpid()), "1", fd)
	data := freeAddr(t)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() { done <- realMain(ctx, []string{"-control", addr, "-listen", data}, &out, &errb) }()
	var code int
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+addr+"/v1/stats", nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			code = resp.StatusCode
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code != 200 {
		t.Fatalf("stats %d (%s)", code, errb.String())
	}
	stop()
	if rc := <-done; rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
}

// A descriptor that is not the one the relay is meant to serve is refused: another address, more than one, or a number that is not one.
func TestAWrongHandedOverControlSocketIsRefused(t *testing.T) {
	_, fd := held(t)
	for name, c := range map[string]struct{ fds, control string }{
		"another address": {"1", "127.0.0.1:8097"},
		"two sockets":     {"2", "127.0.0.1:8097"},
		"not a number":    {"x", "127.0.0.1:8097"},
	} {
		activate(t, strconv.Itoa(os.Getpid()), c.fds, fd)
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		if rc := realMain(ctx, []string{"-control", c.control, "-listen", freeAddr(t)}, &out, &errb); rc != 1 {
			t.Errorf("%s: rc %d %q", name, rc, errb.String())
		}
		cancel()
	}
}

// LISTEN_PID names another process: the variables are not meant for this one, which listens itself.
func TestAHandOverForAnotherProcessIsIgnored(t *testing.T) {
	activate(t, "1", "1", 9999)
	l, err := controlListener(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}
