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
//	OSBC_SMOKE_CALLEE_URL      callgen API of the answering side; enables TestCalleeHangupEndsTheCallersCall
//	OSBC_SMOKE_CONCURRENT      calls placed at once by TestConcurrentCalls (1 to 100, default 10)
//	OSBC_SMOKE_REQUIRED        a true strconv.ParseBool value turns skips into failures; a non-boolean value is an error
//
// The callee side (another callgen with CALLGEN_AUTO_ANSWER=true, reachable from the SBC) must already exist.
package smoke

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/callgen"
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
				if !notFound.MatchString(cur.Error) {
					t.Fatalf("the call failed, but not with the SBC's 404 for a number with no route: %q", cur.Error)
				}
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
	if !notFound.MatchString(cf.Info.Error) {
		t.Fatalf("the call failed, but not with the SBC's 404 for a number with no route: %q", cf.Info.Error)
	}
}

// notFound is the SIP status of a number no route covers, as a whole word.
var notFound = regexp.MustCompile(`\b404\b`)

// minPackets is how many RTP packets each way count as media (half a second at 20 ms).
const minPackets = 25

// TestConcurrentCalls: several calls at once, each answered and with media both ways, all ended afterwards.
// OSBC_SMOKE_CONCURRENT is how many (default 10, at most 100).
func TestConcurrentCalls(t *testing.T) {
	c, req := env(t)
	n := 10
	if v := os.Getenv("OSBC_SMOKE_CONCURRENT"); v != "" {
		k, err := strconv.Atoi(v)
		if err != nil || k < 1 || k > 100 {
			t.Fatalf("OSBC_SMOKE_CONCURRENT=%q is not a number from 1 to 100", v)
		}
		n = k
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ci, err := c.PlaceCall(ctx, req)
			ids[i] = ci.ID
			if err != nil {
				errs[i] = err
			}
		}()
	}
	wg.Wait()
	t.Cleanup(func() {
		var cw sync.WaitGroup
		for _, id := range ids {
			if id != "" {
				cw.Add(1)
				go func() { defer cw.Done(); hangup(c, id) }()
			}
		}
		cw.Wait()
	})
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	for i, id := range ids {
		if _, err := c.WaitState(ctx, id, callgen.StateConnected, 250*time.Millisecond, 20*time.Second); err != nil {
			t.Fatalf("call %d not answered: %v", i, err)
		}
	}
	for i, id := range ids {
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(500 * time.Millisecond) {
			ci, err := c.GetCall(ctx, id)
			if err != nil {
				t.Fatalf("call %d: %v", i, err)
			}
			if ci.State == callgen.StateConnected && ci.MediaFlowing() && ci.RTP.TxPackets >= minPackets && ci.RTP.RxPackets >= minPackets {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("call %d has no two-way media: %+v", i, ci.RTP)
			}
		}
	}
	// all of them were up together: every call is still connected after the last one was checked
	for i, id := range ids {
		ci, err := c.GetCall(ctx, id)
		if err != nil || ci.State != callgen.StateConnected {
			t.Fatalf("call %d did not stay up while the others were checked: %+v %v", i, ci, err)
		}
	}
	for i, id := range ids {
		if _, err := c.Hangup(ctx, id); err != nil {
			t.Fatalf("hangup %d: %v", i, err)
		}
		if _, err := c.WaitState(ctx, id, callgen.StateEnded, 250*time.Millisecond, 10*time.Second); err != nil {
			t.Fatalf("call %d did not end: %v", i, err)
		}
	}
}

// TestCalleeHangupEndsTheCallersCall: the BYE of the answering side crosses the SBC and ends the caller's call.
// OSBC_SMOKE_CALLEE_URL is the callgen API of the callee (the one that answers).
func TestCalleeHangupEndsTheCallersCall(t *testing.T) {
	c, req := env(t)
	base := os.Getenv("OSBC_SMOKE_CALLEE_URL")
	if base == "" {
		skipOrFail(t, "OSBC_SMOKE_CALLEE_URL not set")
	}
	callee, err := callgen.New(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// what the callee held before: a call left from an earlier run is not this test's
	before := map[string]bool{}
	old, err := callee.ListCalls(ctx)
	if err != nil {
		t.Fatalf("callee calls: %v", err)
	}
	for _, ci := range old {
		before[ci.ID] = true
	}
	placed, err := c.PlaceCall(ctx, req)
	if placed.ID != "" {
		id := placed.ID
		t.Cleanup(func() { hangup(c, id) })
	}
	if err != nil {
		t.Fatalf("place call: %v", err)
	}
	if _, err := c.WaitState(ctx, placed.ID, callgen.StateConnected, 250*time.Millisecond, 15*time.Second); err != nil {
		t.Fatalf("not answered: %v", err)
	}
	// the callee's own record of this call: the one with the caller's SIP Call-ID is not told (the SBC makes its own), so the call
	// that is connected and incoming on the callee, newest first, is taken; the test must be the only user of the callee
	var mine string
	for deadline := time.Now().Add(10 * time.Second); mine == ""; time.Sleep(500 * time.Millisecond) {
		calls, err := callee.ListCalls(ctx)
		if err != nil {
			t.Fatalf("callee calls: %v", err)
		}
		for _, ci := range calls {
			if ci.Direction == "incoming" && ci.State == callgen.StateConnected && !before[ci.ID] {
				if mine != "" {
					t.Fatal("the callee holds more than one new connected call: another user of the callee")
				}
				mine = ci.ID
			}
		}
		if mine == "" && time.Now().After(deadline) {
			t.Fatal("the callee never held the call")
		}
	}
	if ci, err := c.GetCall(ctx, placed.ID); err != nil || ci.State != callgen.StateConnected {
		t.Fatalf("the caller's call was no longer up before the callee hung up: %+v %v", ci, err)
	}
	if _, err := callee.Hangup(ctx, mine); err != nil {
		t.Fatalf("callee hangup: %v", err)
	}
	if _, err := c.WaitState(ctx, placed.ID, callgen.StateEnded, 250*time.Millisecond, 15*time.Second); err != nil {
		t.Fatalf("the callee's BYE did not end the caller's call: %v", err)
	}
}
