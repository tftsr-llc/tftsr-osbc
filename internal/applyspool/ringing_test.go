// SPDX-License-Identifier: AGPL-3.0-only

package applyspool

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

type ringingHelper struct {
	fakeApplier
	cut  int
	left []bool
}

func (r *ringingHelper) ApplyLeftOver(_ config.Config, cut bool) error {
	r.mu.Lock()
	r.left = append(r.left, cut)
	r.mu.Unlock()
	return nil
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
	for _, cuts := range []bool{false, true} {
		if err := c.ApplyLeftOver(cfg(5060), cuts); err != nil {
			t.Fatal(err)
		}
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ap.cut != 1 || !slices.Equal(ap.left, []bool{false, true}) {
		t.Errorf("cut %d, left over %v", ap.cut, ap.left)
	}
}
