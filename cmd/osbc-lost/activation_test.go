// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// held is what osbc-lost.socket does: it listens before the service runs, and hands the descriptor over.
func held(t *testing.T) (addr string, fd uintptr) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test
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

// The routing port is held by a systemd socket unit, so that nobody else can bind it while the sidecar is not running: the sidecar serves the descriptor
// it is given and does not bind the port itself (which would fail, the port being taken).
func TestTheSidecarServesTheSocketItIsHanded(t *testing.T) {
	addr, fd := held(t)
	activate(t, strconv.Itoa(os.Getpid()), "1", fd)
	p := writeConfig(t, testConfig("http://192.0.2.50:9/lost"))
	var out, errs syncBuf
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() {
		done <- realMain(ctx, []string{"-listen", addr, "-status-listen", "127.0.0.1:0", "-config", p}, &out, &errs)
	}()
	defer func() {
		cancel()
		if rc := <-done; rc != 0 {
			t.Errorf("stopped with %d: %q", rc, errs.String())
		}
	}()
	for end := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), "listening on "+addr); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not listening: %q %q", out.String(), errs.String())
		}
	}
	if code, body := post(t, "http://"+addr, nil, ""); code != http.StatusOK || body != "reason=no-location" {
		t.Errorf("%d %q", code, body)
	}
}

// A descriptor that is not the one the sidecar is meant to serve is refused: another address, more than one, or none at all.
func TestAWrongHandedOverSocketIsRefused(t *testing.T) {
	_, fd := held(t)
	p := writeConfig(t, testConfig("http://192.0.2.50:9/lost"))
	for name, c := range map[string]struct {
		fds    string
		listen string
	}{
		"another address": {"1", "127.0.0.1:8095"},
		"two sockets":     {"2", "127.0.0.1:8095"},
		"not a number":    {"x", "127.0.0.1:8095"},
	} {
		activate(t, strconv.Itoa(os.Getpid()), c.fds, fd)
		var out, errs syncBuf
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		if rc := realMain(ctx, []string{"-listen", c.listen, "-status-listen", "127.0.0.1:0", "-config", p}, &out, &errs); rc != 1 || strings.Contains(out.String(), "listening on") {
			t.Errorf("%s: %d %q %q", name, rc, out.String(), errs.String())
		}
		cancel()
	}
}

// LISTEN_PID names another process: the variables are not meant for this one, which listens itself.
func TestAHandOverForAnotherProcessIsIgnored(t *testing.T) {
	activate(t, "1", "1", 9999)
	l, err := routingListener("127.0.0.1:0", 4)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}
