// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A relay on a loaded host can take a connection and drop it, or answer late. What the storm tests is the relay's close of each connection, so a
// connection that failed on the way is made again; only one that fails every time counts as failed, and the first reason is told.
func flaky(t *testing.T, drop int64) (addr string, accepted *atomic.Int64) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accepted = new(atomic.Int64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if accepted.Add(1) <= drop {
					return // hangs up without an answer
				}
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("5:storm d6:result4:ponge"))
			}()
		}
	}()
	return l.Addr().String(), accepted
}

func TestAConnectionThatFailedIsMadeAgain(t *testing.T) {
	addr, accepted := flaky(t, 2)
	r := run(addr, 1, 5, "answered", 3, time.Second)
	if r.sent != 5 || r.failed != 0 || r.first != "" {
		t.Errorf("got %+v, want 5 sent and none failed", r)
	}
	if accepted.Load() != 7 {
		t.Errorf("%d connections reached the server, want the 5 and 2 more", accepted.Load())
	}
}

func TestAConnectionThatFailsEveryTimeIsCountedAndSaid(t *testing.T) {
	addr, _ := flaky(t, 1<<40)
	r := run(addr, 2, 4, "answered", 2, time.Second)
	if r.sent != 0 || r.failed != 4 || r.first == "" {
		t.Errorf("got %+v, want 4 failed with a reason", r)
	}
	if got := r.String(); !strings.HasSuffix(got, "sent=0 failed=4") || !strings.Contains(got, "first error: ") {
		t.Errorf("the line a test reads: %q", got)
	}
}

func TestAnAnsweredStormHasNoFailure(t *testing.T) {
	addr, _ := flaky(t, 0)
	if got := run(addr, 8, 200, "mixed", 1, time.Second).String(); got != "sent=200 failed=0" {
		t.Errorf("got %q", got)
	}
}
