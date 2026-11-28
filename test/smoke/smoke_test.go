// SPDX-License-Identifier: AGPL-3.0-only

// Package smoke holds end-to-end tests that drive a deployed SBC with callgen.
//
// They skip when unconfigured so `make test` stays hermetic. In CI set
// OSBC_SMOKE_REQUIRED=true so a missing variable fails instead of skipping.
//
//	OSBC_SMOKE_CALLER_URL      callgen API that places the call (e.g. http://callgen-a:3100)
//	OSBC_SMOKE_REQUEST_URI     SIP URI the caller dials, normally via the SBC (e.g. sip:5550101@sbc:5060)
//	OSBC_SMOKE_CALLING         calling number (default 5550100)
//	OSBC_SMOKE_UNROUTABLE_URI  URI with no route; required by TestUnroutableCallFails (skipped when unset
//	                           unless OSBC_SMOKE_REQUIRED is true)
//	OSBC_SMOKE_REQUIRED        a true strconv.ParseBool value turns skips into failures; a non-boolean value is an error
//
// The callee side (another callgen with CALLGEN_AUTO_ANSWER=true, reachable from the SBC) must already exist.
package smoke

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"gogs.tftsr.com/sarman/tftsr-osbc/internal/callgen"
)

// requireConfigured is OSBC_SMOKE_REQUIRED, parsed exactly once in TestMain so
// a malformed value fails the whole run even when everything else is configured.
var requireConfigured bool

func TestMain(m *testing.M) {
	if v := os.Getenv("OSBC_SMOKE_REQUIRED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			fmt.Fprintf(os.Stderr, "OSBC_SMOKE_REQUIRED=%q is not a boolean\n", v)
			os.Exit(2)
		}
		requireConfigured = b
	}
	os.Exit(m.Run())
}

func skipOrFail(t *testing.T, msg string) {
	t.Helper()
	if requireConfigured {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// hangup is best-effort cleanup with its own deadline.
func hangup(c *callgen.Client, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = c.Hangup(ctx, id)
}

func env(t *testing.T) (*callgen.Client, callgen.MakeCallRequest) {
	t.Helper()
	base := os.Getenv("OSBC_SMOKE_CALLER_URL")
	uri := os.Getenv("OSBC_SMOKE_REQUEST_URI")
	if (base == "") != (uri == "") {
		t.Fatal("set both OSBC_SMOKE_CALLER_URL and OSBC_SMOKE_REQUEST_URI, or neither")
	}
	if base == "" {
		skipOrFail(t, "OSBC_SMOKE_CALLER_URL and OSBC_SMOKE_REQUEST_URI not set")
	}
	calling := os.Getenv("OSBC_SMOKE_CALLING")
	if calling == "" {
		calling = "5550100"
	}
	c, err := callgen.New(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, callgen.MakeCallRequest{
		RequestURI: uri, CallingNumber: calling,
		Media: &callgen.Media{Enabled: true, Loop: true},
	}
}

// TestBasicCall: INVITE through the SBC is answered, RTP flows both ways, BYE tears it down.
func TestBasicCall(t *testing.T) {
	c, req := env(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	placed, err := c.PlaceCall(ctx, req)
	id := placed.ID // captured once: cleanup must never use a reassigned value
	if id != "" {   // never leak a call, whatever the error
		t.Cleanup(func() { hangup(c, id) })
	}
	if err != nil {
		t.Fatalf("place call: %v", err)
	}

	ci, err := c.WaitState(ctx, id, callgen.StateConnected, 250*time.Millisecond, 15*time.Second)
	if err != nil {
		t.Fatalf("not answered: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for !ci.MediaFlowing() && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
		if ci, err = c.GetCall(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if !ci.MediaFlowing() {
		t.Fatalf("no two-way RTP: %+v", ci.RTP)
	}

	if _, err = c.Hangup(ctx, id); err != nil {
		t.Fatalf("hangup: %v", err)
	}
	if _, err = c.WaitState(ctx, id, callgen.StateEnded, 250*time.Millisecond, 10*time.Second); err != nil {
		t.Fatalf("call did not end cleanly: %v", err)
	}
}

// TestUnroutableCallFails: a number with no route must be rejected by the SBC, not hang.
// Only a failed call counts; an unreachable callgen or a timeout does not.
func TestUnroutableCallFails(t *testing.T) {
	c, req := env(t)
	uri := os.Getenv("OSBC_SMOKE_UNROUTABLE_URI")
	if uri == "" {
		skipOrFail(t, "OSBC_SMOKE_UNROUTABLE_URI not set")
	}
	req.RequestURI = uri
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ci, err := c.PlaceCall(ctx, req)
	id := ci.ID
	if id != "" { // never leak a call, whatever the error
		t.Cleanup(func() { hangup(c, id) })
	}
	if err == nil {
		// callgen may report the call as ringing first and fail later. This loop
		// is deliberately not WaitState(StateFailed): that would keep polling
		// when the SBC wrongly answers the call (connected ranks below failed),
		// and the test must fail fast on that and on any unknown state.
		var lastErr error
		for {
			cur, gerr := c.GetCall(ctx, id)
			switch {
			case gerr != nil:
				if ctx.Err() != nil { // our own deadline, possibly mid-request
					t.Fatalf("call never rejected: %v (last poll error: %v)", ctx.Err(), gerr)
				}
				if !callgen.Retryable(gerr) {
					t.Fatalf("poll: %v", gerr)
				}
				lastErr = gerr // transient (5xx, 408, 429, network): poll again
			case cur.State == callgen.StateFailed:
				return
			case cur.State == callgen.StateNew || cur.State == callgen.StateRinging:
				lastErr = nil // a good poll clears any earlier transient error
			default: // connected, ended, or a state this client does not know
				t.Fatalf("expected the SBC to reject the call, state %q", cur.State)
			}
			select {
			case <-ctx.Done():
				t.Fatalf("call never rejected: %v (last poll error: %v)", ctx.Err(), lastErr)
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	var cf *callgen.CallFailedError
	if !errors.As(err, &cf) {
		t.Fatalf("infrastructure error, not a SIP rejection: %v", err)
	}
}
