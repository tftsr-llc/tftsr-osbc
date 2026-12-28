// SPDX-License-Identifier: AGPL-3.0-only

package applyspool

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

type ringingHelper struct {
	fakeApplier
	cut int
}

func (r *ringingHelper) ApplyCutting(c config.Config) error {
	r.mu.Lock()
	r.cut++
	r.mu.Unlock()
	return nil
}

// The refusal for a ringing 911 call, and the phrase that goes over it, cross the spool.
func TestARingingCallGoesThroughTheSpool(t *testing.T) {
	dir := newSpool(t)
	ap := &ringingHelper{}
	ap.err = &keepcalls.RingingError{Calls: 2}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runHelper(ctx, t, dir, ap)
	c := &Client{Dir: dir, Timeout: 10 * time.Second, Poll: 5 * time.Millisecond}
	var r *keepcalls.RingingError
	if err := c.Apply(cfg(5060)); !errors.As(err, &r) || r.Calls != 2 || ap.cut != 0 {
		t.Fatalf("%v", err)
	}
	ap.err = &keepcalls.RingingError{Calls: 1, Late: true}
	if err := c.Apply(cfg(5060)); !errors.As(err, &r) || !r.Late {
		t.Fatalf("that it was found after things were changed: %v", err)
	}
	ap.err = &keepcalls.StaleError{Err: errors.New("rtpengine did not start")}
	var stale *keepcalls.StaleError
	if err := c.Apply(cfg(5060)); !errors.As(err, &stale) || !strings.Contains(err.Error(), "rtpengine did not start") {
		t.Fatalf("that the services were left on other files: %v", err)
	}
	ap.err = &keepcalls.RingingError{Calls: -1}
	if err := c.Apply(cfg(5060)); !errors.As(err, &r) || r.Calls != -1 {
		t.Fatalf("not known: %v", err)
	}
	ap.err = errors.New("the check refused")
	if err := c.Apply(cfg(5060)); errors.As(err, &r) {
		t.Fatalf("an ordinary refusal: %v", err)
	}
	if err := c.ApplyCutting(cfg(5060)); err != nil {
		t.Fatal(err)
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ap.cut != 1 {
		t.Errorf("cut %d", ap.cut)
	}
}
