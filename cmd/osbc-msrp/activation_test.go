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

// held is what osbc-msrp.socket does: it listens before the service runs, and hands the descriptors over.
func held(t *testing.T, n int) (addrs []string, fds []uintptr) {
	t.Helper()
	for range n {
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
		addrs, fds = append(addrs, l.Addr().String()), append(fds, f.Fd())
	}
	return addrs, fds
}

func activate(t *testing.T, pid, count string, fds []uintptr) {
	t.Helper()
	t.Setenv("LISTEN_PID", pid)
	t.Setenv("LISTEN_FDS", count)
	was := activationFDs
	activationFDs = func(int) []uintptr { return fds }
	t.Cleanup(func() { activationFDs = was })
}

func status(ctx context.Context, addr string) int {
	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+addr+"/v1/stats", nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0
}

// The ports are held by a systemd socket unit, so that nobody else can bind them while the relay is not running: the relay serves the descriptors it is
// given (the control port and one for each service address) and does not bind anything itself.
func TestTheRelayServesTheSocketsItIsHanded(t *testing.T) {
	addrs, fds := held(t, 3)
	activate(t, strconv.Itoa(os.Getpid()), "3", fds)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- realMain(ctx, []string{"-control", addrs[0], "-listen", addrs[1] + "," + addrs[2]}, &out, &errb)
	}()
	if code := status(ctx, addrs[0]); code != 200 {
		t.Fatalf("stats %d (%s)", code, errb.String())
	}
	for _, a := range addrs[1:] {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", a)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	stop()
	if rc := <-done; rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
}

// Descriptors that are not the ones the relay is meant to serve are refused: another address, too few, too many, or a number that is not one.
func TestWrongHandedOverSocketsAreRefused(t *testing.T) {
	addrs, fds := held(t, 3)
	for name, c := range map[string]struct {
		count   string
		fds     []uintptr
		control string
		listen  string
	}{
		"another control address": {"3", fds, "127.0.0.1:8097", addrs[1] + "," + addrs[2]},
		"another listen address":  {"3", fds, addrs[0], addrs[1] + ",127.0.0.1:2855"},
		"too few":                 {"2", fds[:2], addrs[0], addrs[1] + "," + addrs[2]},
		"too many":                {"3", fds, addrs[0], addrs[1]},
		"not a number":            {"x", fds, addrs[0], addrs[1] + "," + addrs[2]},
		"the same one twice":      {"3", []uintptr{fds[0], fds[1], fds[1]}, addrs[0], addrs[1] + "," + addrs[2]},
	} {
		activate(t, strconv.Itoa(os.Getpid()), c.count, c.fds)
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		if rc := realMain(ctx, []string{"-control", c.control, "-listen", c.listen}, &out, &errb); rc != 1 {
			t.Errorf("%s: rc %d %q", name, rc, errb.String())
		}
		cancel()
	}
}

// LISTEN_PID names another process: the variables are not meant for this one, which listens itself.
func TestAHandOverForAnotherProcessIsIgnored(t *testing.T) {
	activate(t, "1", "1", []uintptr{9999})
	ls, err := openListeners(t.Context(), "127.0.0.1:0", []string{"127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range append(ls.data, ls.control) {
		_ = l.Close()
	}
}
