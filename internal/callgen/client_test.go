// SPDX-License-Identifier: AGPL-3.0-only

package callgen

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fake(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewRejectsBadURL(t *testing.T) {
	for _, u := range []string{"", "not a url", "ftp://x", "http://"} {
		if _, err := New(u, nil); err == nil {
			t.Errorf("New(%q) should fail", u)
		}
	}
}

func TestPlaceCall(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/calls" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		var req MakeCallRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RequestURI != "sip:911@sbc" {
			t.Errorf("bad body %+v %v", req, err)
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"id":"c1","state":"ringing"}`))
	})
	ci, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "sip:911@sbc", CallingNumber: "5550100"})
	if err != nil || ci.ID != "c1" || ci.State != StateRinging {
		t.Fatalf("got %+v, %v", ci, err)
	}
}

func TestPlaceCallFailedStateIsError(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"id":"c1","state":"failed","error":"503 Service Unavailable"}`))
	})
	_, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "sip:x@y"})
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("want error carrying SIP failure, got %v", err)
	}
}

func TestHTTPErrorsAreReported(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "nope", 404) })
	if _, err := c.GetCall(context.Background(), "x"); err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestWaitState(t *testing.T) {
	var n atomic.Int32
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		st := StateRinging
		if n.Add(1) >= 3 {
			st = StateConnected
		}
		_, _ = w.Write([]byte(`{"id":"c1","state":"` + st + `"}`))
	})
	ci, err := c.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, time.Second)
	if err != nil || ci.State != StateConnected {
		t.Fatalf("got %+v, %v", ci, err)
	}
}

func TestWaitStateTimeoutAndTerminal(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"id":"c1","state":"ringing"}`)) })
	if _, err := c.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, 30*time.Millisecond); err == nil {
		t.Fatal("expected timeout")
	}
	d := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"c1","state":"failed","error":"486 Busy"}`))
	})
	_, err := d.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, time.Second)
	if err == nil || !strings.Contains(err.Error(), "486") {
		t.Fatalf("terminal state must fail fast with reason, got %v", err)
	}
}

func TestHangupAndMediaFlowing(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "DELETE" {
			_, _ = w.Write([]byte(`{"id":"c1","state":"ended"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"c1","state":"connected","rtp":{"txPackets":100,"rxPackets":98}}`))
	})
	ci, err := c.GetCall(context.Background(), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if !ci.MediaFlowing() {
		t.Fatal("tx and rx packets > 0 means media flows")
	}
	if (CallInfo{RTP: &MediaStats{TxPackets: 5}}).MediaFlowing() {
		t.Fatal("one-way media is not flowing")
	}
	if (CallInfo{}).MediaFlowing() {
		t.Fatal("no stats is not flowing")
	}
	if _, err := c.Hangup(context.Background(), "c1"); err != nil {
		t.Fatal(err)
	}
}

func TestBadIDsRejectedWithoutRequest(t *testing.T) {
	var hits atomic.Int32
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); _, _ = w.Write([]byte(`{}`)) })
	for _, id := range []string{"", ".", "..", "../x", "a/b", "a b", strings.Repeat("a", 200)} {
		if _, err := c.GetCall(context.Background(), id); err == nil {
			t.Errorf("GetCall(%q) should fail", id)
		}
		if _, err := c.Hangup(context.Background(), id); err == nil {
			t.Errorf("Hangup(%q) should fail", id)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the server", hits.Load())
	}
}

func TestSuccessBodyProblemsAreErrors(t *testing.T) {
	for name, body := range map[string]string{
		"garbage":  "<html>",
		"empty id": `{"state":"ringing"}`,
		"huge":     `{"id":"a","error":"` + strings.Repeat("x", maxBody) + `"}`,
	} {
		c := fake(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(201); _, _ = w.Write([]byte(body)) })
		if _, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "sip:x@y"}); err == nil {
			t.Errorf("%s: PlaceCall should fail", name)
		}
	}
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) })
	if _, err := c.GetCall(context.Background(), "c1"); err == nil {
		t.Error("GetCall with garbage 200 body should fail")
	}
}

func TestNon2xxWithoutFailedStateIsError(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"bad"}`))
	})
	_, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "x"})
	var cf *CallFailedError
	if err == nil || errors.As(err, &cf) {
		t.Fatalf("want plain HTTP error, got %v", err)
	}
}

func TestCallFailedErrorIsTyped(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"id":"c1","state":"failed","error":"404 Not Found"}`))
	})
	_, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "x"})
	var cf *CallFailedError
	if !errors.As(err, &cf) || cf.Info.Error != "404 Not Found" {
		t.Fatalf("want *CallFailedError, got %v", err)
	}
}

func TestNewRejectsRiskyBases(t *testing.T) {
	for _, u := range []string{"http://u:p@h", "http://h?x=1", "http://h#f"} {
		_, err := New(u, nil)
		if err == nil {
			t.Errorf("New(%q) should fail", u)
		} else if strings.Contains(err.Error(), "u:p") {
			t.Errorf("error leaks credentials: %v", err)
		}
	}
}

func TestBasePathPrefixKeptAndIDsEscaped(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.URL.Path
		_, _ = w.Write([]byte(`{"id":"c-1_a.b","state":"ringing"}`))
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/callgen", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.GetCall(context.Background(), "c-1_a.b"); err != nil {
		t.Fatal(err)
	}
	if p := <-got; p != "/callgen/api/v1/calls/c-1_a.b" {
		t.Fatalf("path = %q", p)
	}
}

func TestRedirectsNotFollowed(t *testing.T) {
	var other atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
	t.Cleanup(evil.Close)
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusTemporaryRedirect)
	})
	if _, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "x"}); err == nil {
		t.Fatal("redirect should be an error")
	}
	if other.Load() != 0 {
		t.Fatal("redirect was followed")
	}
}

func TestWaitStateValidatesIntervalsAndReportsLastError(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "gone", 404) })
	if _, err := c.WaitState(context.Background(), "c1", StateConnected, 0, time.Second); err == nil {
		t.Fatal("every <= 0 must be an error, not a panic")
	}
	_, err := c.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, 30*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("timeout error should carry last HTTP error, got %v", err)
	}
}

func TestNewErrorNeverLeaksUserinfo(t *testing.T) {
	_, err := New("http://alice:s3cret@h", nil)
	if err == nil {
		t.Fatal("userinfo must be rejected")
	}
	for _, leak := range []string{"alice", "s3cret", "xxxxx", "@"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error leaks %q: %v", leak, err)
		}
	}
	for _, u := range []string{"http://:80", "http:opaque", "http:///x"} {
		if _, err := New(u, nil); err == nil {
			t.Errorf("New(%q) should fail", u)
		}
	}
}

func TestWaitStateRejectsBadArguments(t *testing.T) {
	var hits atomic.Int32
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); _, _ = w.Write([]byte(`{}`)) })
	ctx := context.Background()
	for name, f := range map[string]func() error{
		"bad id":       func() error { _, e := c.WaitState(ctx, "..", StateConnected, time.Millisecond, time.Second); return e },
		"empty want":   func() error { _, e := c.WaitState(ctx, "c1", "", time.Millisecond, time.Second); return e },
		"unknown want": func() error { _, e := c.WaitState(ctx, "c1", "bogus", time.Millisecond, time.Second); return e },
		"zero timeout": func() error { _, e := c.WaitState(ctx, "c1", StateConnected, time.Millisecond, 0); return e },
		"neg timeout":  func() error { _, e := c.WaitState(ctx, "c1", StateConnected, time.Millisecond, -time.Second); return e },
	} {
		if f() == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests sent for invalid arguments", hits.Load())
	}
}

func TestWaitStateReportsCancellation(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"id":"c1","state":"ringing"}`)) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.WaitState(ctx, "c1", StateConnected, time.Millisecond, time.Second)
	if err == nil || !strings.Contains(err.Error(), "cancel") {
		t.Fatalf("want cancellation message, got %v", err)
	}
}

func TestEmptyOrMismatchedBodyIsNotSuccess(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "obj": `{}`, "other id": `{"id":"zzz","state":"ended"}`} {
		c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
		if _, err := c.GetCall(context.Background(), "c1"); err == nil {
			t.Errorf("GetCall %s should fail", name)
		}
		if _, err := c.Hangup(context.Background(), "c1"); err == nil {
			t.Errorf("Hangup %s should fail", name)
		}
	}
}

func TestPlaceCallRejectsInvalidReturnedID(t *testing.T) {
	for _, id := range []string{"a/b", "..", "has space"} {
		c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"` + id + `","state":"ringing"}`))
		})
		if _, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "x"}); err == nil {
			t.Errorf("PlaceCall accepted returned id %q", id)
		}
	}
}

func TestWaitStateTerminalStates(t *testing.T) {
	serve := func(state string) *Client {
		return fake(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"id":"c1","state":"` + state + `"}`))
		})
	}
	ctx := context.Background()
	// ended before connected: fail fast (well before the timeout), reason text has no dangling colon
	start := time.Now()
	_, err := serve(StateEnded).WaitState(ctx, "c1", StateConnected, time.Millisecond, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "ended") || strings.HasSuffix(err.Error(), ": ") ||
		time.Since(start) > time.Second {
		t.Fatalf("want fast failure mentioning ended, got %v after %v", err, time.Since(start))
	}
	// waiting for a terminal state succeeds when reached
	for _, st := range []string{StateEnded, StateFailed} {
		if ci, err := serve(st).WaitState(ctx, "c1", st, time.Millisecond, time.Second); err != nil || ci.State != st {
			t.Errorf("want %s reached, got %+v, %v", st, ci, err)
		}
	}
}

func TestNewRejectsForcedEmptyQuery(t *testing.T) {
	for _, u := range []string{"http://h/x?", "http://h#"} {
		if _, err := New(u, nil); err == nil {
			t.Errorf("New(%q) should fail", u)
		}
	}
}

func TestWaitStateFailsFastWhenPastTarget(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"c1","state":"connected"}`))
	})
	start := time.Now()
	_, err := c.WaitState(context.Background(), "c1", StateRinging, time.Millisecond, 5*time.Second)
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("want fast failure, got %v after %v", err, time.Since(start))
	}
}

func TestServerErrorTextIsSanitised(t *testing.T) {
	evil := "486 Busy\r\nFAKE LOG LINE\x1b[31m" + strings.Repeat("x", 5000)
	body, _ := json.Marshal(map[string]string{"id": "c1", "state": StateFailed, "error": evil})
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500); _, _ = w.Write(body) })
	_, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "x"})
	if err == nil {
		t.Fatal("want error")
	}
	m := err.Error()
	if strings.ContainsAny(m, "\r\n\x1b") || len(m) > 600 || !strings.Contains(m, "486") {
		t.Fatalf("unsanitised or oversized error (%d bytes): %q", len(m), m)
	}
	if e := (&CallFailedError{}).Error(); strings.HasSuffix(e, ": ") {
		t.Fatalf("dangling colon: %q", e)
	}
}

func TestWaitStateTerminalErrorIsSanitised(t *testing.T) {
	evil := "486 Busy\r\nFAKE\x1b[31m" + strings.Repeat("y", 5000)
	body, _ := json.Marshal(map[string]string{"id": "c1", "state": StateFailed, "error": evil})
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	_, err := c.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, time.Second)
	if err == nil {
		t.Fatal("want error")
	}
	m := err.Error()
	if strings.ContainsAny(m, "\r\n\x1b") || len(m) > 600 || !strings.Contains(m, "486") {
		t.Fatalf("unsanitised or oversized error (%d bytes): %q", len(m), m)
	}
}

func TestWaitStateFailsFastOnPermanentProblems(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"404": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "gone", 404) },
		"id mismatch": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"id":"other","state":"ringing"}`))
		},
		"unknown state": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"id":"c1","state":"weird"}`)) },
	} {
		c := fake(t, h)
		start := time.Now()
		_, err := c.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, 5*time.Second)
		if err == nil || time.Since(start) > time.Second {
			t.Errorf("%s: want fast failure, got %v after %v", name, err, time.Since(start))
		}
	}
	// 5xx is transient: keep polling until it recovers.
	var n atomic.Int32
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) < 3 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"id":"c1","state":"connected"}`))
	})
	if _, err := c.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, 5*time.Second); err != nil {
		t.Fatalf("503 should be retried: %v", err)
	}
}

func TestWaitStateFailedIsTyped(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"c1","state":"failed","error":"486 Busy"}`))
	})
	_, err := c.WaitState(context.Background(), "c1", StateConnected, time.Millisecond, time.Second)
	var cf *CallFailedError
	if !errors.As(err, &cf) {
		t.Fatalf("want *CallFailedError, got %v", err)
	}
}

var classification = []struct {
	err  error
	want bool // permanent
}{
	{&HTTPError{Code: 301}, true},
	{&HTTPError{Code: 307}, true},
	{&HTTPError{Code: 400}, true},
	{&HTTPError{Code: 404}, true},
	{&HTTPError{Code: 408}, false},
	{&HTTPError{Code: 429}, false},
	{&HTTPError{Code: 500}, false},
	{&HTTPError{Code: 502}, false},
	{&HTTPError{Code: 503}, false},
	{ErrMismatch, true},
	{fmt.Errorf("wrapped: %w", ErrMismatch), true},
	{errors.New("network down"), false},
}

func TestPermanentClassification(t *testing.T) {
	for _, tc := range classification {
		if got := permanent(tc.err); got != tc.want {
			t.Errorf("permanent(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestPlaceCallNon2xxIsHTTPError(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"bad"}`))
	})
	_, err := c.PlaceCall(context.Background(), MakeCallRequest{RequestURI: "x"})
	var he *HTTPError
	if !errors.As(err, &he) || he.Code != 400 {
		t.Fatalf("want *HTTPError 400, got %v", err)
	}
}

func TestMismatchIsExportedSentinel(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"id":"zzz","state":"ended"}`)) })
	if _, err := c.GetCall(context.Background(), "c1"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("want ErrMismatch, got %v", err)
	}
}

func TestRetryableIsInverseOfPermanent(t *testing.T) {
	if Retryable(nil) {
		t.Error("nil is not retryable")
	}
	for _, tc := range classification {
		if got := Retryable(tc.err); got != !tc.want {
			t.Errorf("Retryable(%v) = %v, want %v", tc.err, got, !tc.want)
		}
	}
}

// A per-request http.Client timeout satisfies errors.Is(err, context.DeadlineExceeded)
// even though the caller's context is still live, so Retryable must not treat
// context errors as permanent. Callers check their own ctx.Err() first.
func TestRetryableAllowsPerRequestClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"id":"c1","state":"ringing"}`))
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, &http.Client{Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, err = c.GetCall(ctx, "c1")
	if err == nil {
		t.Fatal("want a timeout error")
	}
	if ctx.Err() != nil || !Retryable(err) {
		t.Fatalf("per-request timeout with a live context must be retryable, got %v", err)
	}
}

func TestListCallsReturnsTheCallsInTheOrderGiven(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/calls" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"calls":[{"id":"a","direction":"incoming","state":"connected"},{"id":"b","direction":"outgoing","state":"ended"}]}`))
	})
	got, err := c.ListCalls(context.Background())
	if err != nil || len(got) != 2 || got[0].ID != "a" || got[0].Direction != "incoming" || got[1].ID != "b" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestListCallsRefusesAnErrorStatus(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
	if _, err := c.ListCalls(context.Background()); err == nil {
		t.Fatal("a 500 must be an error")
	}
}
