// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

// asked is a Logging Service that can be asked whether it is there.
type asked struct {
	down  atomic.Bool
	asked atomic.Int32
}

func (a *asked) Send(context.Context, *i3log.Event) i3log.Result {
	return i3log.Result{Disposition: i3log.Delivered}
}

func (a *asked) Versions(context.Context) (i3log.Policy, error) {
	a.asked.Add(1)
	if a.down.Load() {
		return i3log.Policy{}, errors.New("no answer")
	}
	return i3log.Policy{}, nil
}

// A server with nothing to take is still asked now and then: one that is gone is known before the first call's events wait for it.
func TestAnIdleSenderAsksItsServerWhetherItIsThere(t *testing.T) {
	a := &asked{}
	a.down.Store(true)
	sp, err := Open(Options{Dir: filepath.Join(t.TempDir(), "spool"), Servers: []string{"https://a.example.com"}, MaxBytes: 1 << 20, MaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sp.Close() }()
	s, err := NewSender(sp, []Target{{Name: "a", Poster: a}}, SenderOptions{ReloadEvery: 5 * time.Millisecond, ProbeEvery: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	defer func() { cancel(); <-done }()
	until := func(what string, ok func(ServerHealth) bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); !ok(s.Health()[0]); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %+v after %d questions", what, s.Health()[0], a.asked.Load())
			}
		}
	}
	until("down", func(h ServerHealth) bool { return !h.Up && h.ConsecutiveFailures >= 3 && h.LastError != "" })
	a.down.Store(false)
	until("back", func(h ServerHealth) bool { return h.Up && h.ConsecutiveFailures == 0 && h.LastError == "" })
}
