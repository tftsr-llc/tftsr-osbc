// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// traceService runs the trace service against the signalling service of the test, as osbc-trace does.
func traceService(t *testing.T, s *sbc) *trace.Client {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "tr") // short enough for a unix socket
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	path := filepath.Join(dir, "t.sock")
	go func() { defer close(done); _ = trace.NewService(s.rpc).Run(ctx, path) }()
	t.Cleanup(func() { cancel(); <-done; _ = os.RemoveAll(dir) })
	c := trace.NewClient(path)
	for range 100 {
		if _, err = c.State(ctx); err == nil {
			return c
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(err)
	return nil
}

// caught is the trace once it has n messages or five seconds have passed, and its calls with their ladders.
func caught(t *testing.T, c *trace.Client, n int) (trace.State, []trace.Call) {
	t.Helper()
	var st trace.State
	for range 50 {
		var err error
		if st, err = c.State(t.Context()); err != nil {
			t.Fatal(err)
		}
		if st.Stats.Messages >= n {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var out []trace.Call
	for _, i := range st.Calls {
		x, err := c.Call(t.Context(), i.ID)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return st, out
}

func ladder(c trace.Call) []string {
	var out []string
	for _, m := range c.Ladder {
		d := "in "
		if m.Out {
			d = "out "
		}
		out = append(out, d+m.Summary)
	}
	return out
}

func TestATraceShowsTheWholeCallAndNothingElse(t *testing.T) {
	s := startSBC(t, nil)
	c := traceService(t, s)
	start := func(f trace.Filter) {
		t.Helper()
		if err := c.Clear(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.Minutes = 5
		if err := c.Start(t.Context(), f); err != nil {
			t.Fatal(err)
		}
	}
	first := true
	call := func() {
		t.Helper()
		if !first { // the caller of the test uses the same identifiers each time: a call that follows too soon is taken for a retransmission
			time.Sleep(6 * time.Second)
		}
		first = false
		if got := s.probe("normal-call"); got != "OK" {
			t.Fatalf("the call: %s", got)
		}
	}
	start(trace.Filter{Kind: trace.KindNumber, Value: "+5551234567"})
	call()
	_, calls := caught(t, c, 12)
	if len(calls) != 1 || calls[0].Called != "15551234567" {
		t.Fatalf("%+v", calls)
	}
	got := ladder(calls[0])
	for _, w := range []string{"in INVITE", "out INVITE", "in 200 OK (INVITE)", "out 200 OK (INVITE)", "in ACK", "out ACK", "in BYE", "out BYE", "in 200 OK (BYE)", "out 200 OK (BYE)"} {
		if !slices.Contains(got, w) {
			t.Errorf("no %q in %q", w, got)
		}
	}
	for i, m := range calls[0].Ladder {
		if time.Since(m.Time) > time.Minute || time.Until(m.Time) > time.Minute || (i > 0 && m.Time.Before(calls[0].Ladder[i-1].Time.Add(-time.Second))) {
			t.Errorf("message %d: %s", i, m.Time)
		}
		if strings.Contains(m.Text, "INVITE sip:") && strings.HasPrefix(m.Text, "INVITE") && !strings.Contains(m.Text, "m=audio") {
			t.Errorf("an INVITE without its SDP:\n%s", m.Text)
		}
	}
	id := calls[0].CallID

	start(trace.Filter{Kind: trace.KindNumber, Value: "5559999"})
	call()
	time.Sleep(time.Second)
	if st, _ := caught(t, c, 0); st.Stats.Messages != 0 {
		t.Errorf("a call of another number: %+v", st)
	}
	start(trace.Filter{Kind: trace.KindTrunk, Value: "carrier-a"})
	call()
	if _, calls = caught(t, c, 8); len(calls) != 1 {
		t.Errorf("by trunk: %+v", calls)
	}
	start(trace.Filter{Kind: trace.KindCallID, Value: id})
	call()
	st, calls := caught(t, c, 0)
	for _, x := range calls {
		if x.CallID != id {
			t.Errorf("by Call-ID %q: %q", id, x.CallID)
		}
	}
	if !st.Running {
		t.Errorf("%+v", st)
	}
	// ended: nothing more is copied, and the queue is empty
	if err := c.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	call()
	if out := s.kamcmd("mqueue.get_size", trace.Queue); !strings.Contains(out, "size: 0") {
		t.Errorf("copies are made with no trace: %s", out)
	}
	for _, l := range strings.Split(s.read("kamailio.log"), "\n") {
		if strings.Contains(l, "ERROR") {
			t.Errorf("the script: %s", l)
		}
	}
}

// A trace for 911 finds a call whose number has parameters, which hold a digit of their own; a trace for the digits of both does not.
func TestATraceForANumberDoesNotReadItsParameters(t *testing.T) {
	s := startSBCConfig(t, fromOwn(), nil)
	c := traceService(t, s)
	for value, want := range map[string]int{"911": 1, "9111": 0} {
		if err := c.Clear(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := c.Start(t.Context(), trace.Filter{Kind: trace.KindNumber, Value: value, Minutes: 5}); err != nil {
			t.Fatal(err)
		}
		if got := s.probe("sos-from:911;phone-context=+1"); got != "seen=one,two,own final=500" {
			t.Fatalf("the call: %s", got)
		}
		if _, calls := caught(t, c, 8*want); len(calls) != want {
			t.Errorf("a trace for %s caught %d calls, want %d", value, len(calls), want)
		}
	}
}

// An emergency call beside i3 logging: the location of the caller is in the messages, and not in the trace.
func TestATraceOfAnEmergencyCallHasNoLocation(t *testing.T) {
	s := startI3(t)
	c := traceService(t, s)
	if err := c.Start(t.Context(), trace.Filter{Kind: trace.KindTrunk, Value: "carrier-a", Minutes: 5}); err != nil {
		t.Fatal(err)
	}
	r := i3Call(t, s, "emergency")
	located := 0
	for _, x := range r.Copies {
		if strings.Contains(x.SIP, "gml:pos") || strings.Contains(x.SIP, "Geolocation:") {
			located++
		}
	}
	if located == 0 {
		t.Fatal("the call has no location: the test says nothing")
	}
	_, calls := caught(t, c, 8)
	n := 0
	for _, x := range calls {
		n += len(x.Ladder)
		for _, m := range x.Ladder {
			if strings.Contains(m.Text, "gml") || strings.Contains(m.Text, "<presence") {
				t.Errorf("the location is in the trace:\n%s", m.Text)
			}
		}
	}
	if n < 8 {
		t.Errorf("%d messages", n)
	}
}

// A call the SBC refuses by itself is the one an operator looks for: its answer is in the trace, although the script does not see it on its way out.
func TestATraceShowsTheAnswerOfARefusedCall(t *testing.T) {
	s := startSBC(t, nil)
	c := traceService(t, s)
	if err := c.Start(t.Context(), trace.Filter{Kind: trace.KindTrunk, Value: "carrier-a", Minutes: 5}); err != nil {
		t.Fatal(err)
	}
	if got := s.probe("no-route"); !strings.HasPrefix(got, "SIP/2.0 404") {
		t.Fatalf("the call: %s", got)
	}
	_, calls := caught(t, c, 2)
	if len(calls) != 1 || calls[0].LastStatus != 404 {
		t.Fatalf("%+v", calls)
	}
	l := calls[0].Ladder
	if len(l) < 2 || !l[1].Out || l[1].From != l[0].To || l[1].To != l[0].From || !strings.HasPrefix(l[1].Text, "SIP/2.0 404 ") {
		t.Errorf("%+v", l)
	}
	for _, x := range strings.Split(s.read("kamailio.log"), "\n") {
		if strings.Contains(x, "ERROR") {
			t.Errorf("the script: %s", x)
		}
	}
}
