// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

type fakeTracer struct {
	started []trace.Filter
	cleared int
	err     error
}

func (f *fakeTracer) Start(_ context.Context, x trace.Filter) error {
	if f.err != nil {
		return f.err
	}
	f.started = append(f.started, x)
	return nil
}

func (f *fakeTracer) State(context.Context) (trace.State, error) {
	return trace.State{Running: true, Calls: []trace.CallInfo{{ID: "0123456789abcdef01234567", CallID: "a@b"}}}, f.err
}
func (f *fakeTracer) Clear(context.Context) error { f.cleared++; return f.err }
func (f *fakeTracer) Call(_ context.Context, id string) (trace.Call, error) {
	if id != "0123456789abcdef01234567" {
		return trace.Call{}, trace.ErrNoCall
	}
	return trace.Call{CallInfo: trace.CallInfo{ID: id, CallID: "a@b"}}, f.err
}

func newTraceRig(t *testing.T) (*harness, *fakeTracer) {
	t.Helper()
	f := &fakeTracer{}
	return newHarnessWith(t, func(d *Deps) { d.Trace, d.IsTrunk = f, func(n string) bool { return n == "carrier-a" } }), f
}

func TestOperatorsAndAdministratorsTraceAndNobodyElse(t *testing.T) {
	h, f := newTraceRig(t)
	body := map[string]any{"filter": "number", "value": "911", "minutes": 5}
	for who, want := range map[string]int{"alice": 200, "oscar": 200, "vera": 403, "ada": 403, "": 401} {
		token := ""
		if who != "" {
			token = h.login(who)
		}
		for _, r := range [][2]string{{"GET", "/v1/trace"}, {"GET", "/v1/trace/calls/0123456789abcdef01234567"}, {"POST", "/v1/trace"}, {"DELETE", "/v1/trace"}} {
			var b any
			if r[0] == "POST" {
				b = body
			}
			w := want
			if r[0] == "DELETE" && w == 200 {
				w = 204
			}
			if got := h.do(r[0], r[1], token, b); got.status != w {
				t.Errorf("%q %s %s: %d %s", who, r[0], r[1], got.status, got.body)
			}
		}
	}
	if len(f.started) != 2 || f.cleared != 2 || f.started[0].Minutes != 5 {
		t.Errorf("%+v, cleared %d", f.started, f.cleared)
	}
}

func TestATraceIsAuditedWithoutTheNumber(t *testing.T) {
	h, _ := newTraceRig(t)
	op := h.login("oscar")
	h.do("POST", "/v1/trace", op, map[string]any{"filter": "number", "value": "+13145551234", "minutes": 7})
	h.do("GET", "/v1/trace", op, nil)
	h.do("GET", "/v1/trace/calls/0123456789abcdef01234567", op, nil)
	h.do("DELETE", "/v1/trace", op, nil)
	var got []string
	for _, e := range h.records(50) {
		if !strings.HasPrefix(e.Action, "trace.") {
			continue
		}
		got = append(got, e.Action+" "+e.Actor+" "+e.Target+" "+e.Detail["filter"]+" "+e.Detail["minutes"])
	}
	all := strings.Join(got, "\n")
	if len(got) != 3 || strings.Contains(all, "314555") || !strings.Contains(all, "trace.start oscar ending-1234 number 7") || !strings.Contains(all, "trace.call oscar a@b") || !strings.Contains(all, "trace.clear oscar") {
		t.Errorf("the audit log:\n%s", all)
	}
}

// Each call that is opened is a record that is never left out: without a limit, one account could fill the audit log.
func TestTheCallsOfATraceAreOpenedAtAPace(t *testing.T) {
	h, _ := newTraceRig(t)
	op, other := h.login("oscar"), h.login("alice")
	const call = "/v1/trace/calls/0123456789abcdef01234567"
	for i := range writeBurst {
		if r := h.do("GET", call, op, nil); r.status != 200 {
			t.Fatalf("call %d: %d %s", i+1, r.status, r.body)
		}
	}
	r := h.do("GET", call, op, nil)
	if r.status != 429 || r.errCode(t) != "rate_limited" || r.header.Get("Retry-After") == "" || strings.Contains(string(r.body), "ladder") {
		t.Fatalf("after the burst: %d %s", r.status, r.body)
	}
	if r := h.do("GET", "/v1/trace", op, nil); r.status != 200 {
		t.Errorf("the state is not limited: %d", r.status)
	}
	if r := h.do("DELETE", "/v1/trace", op, nil); r.status != 204 {
		t.Errorf("the trace can still be ended: %d %s", r.status, r.body)
	}
	if r := h.do("GET", call, other, nil); r.status != 200 {
		t.Errorf("another account: %d", r.status)
	}
	h.clk.advance(writeRefill)
	if r := h.do("GET", call, op, nil); r.status != 200 {
		t.Errorf("after a pause: %d", r.status)
	}
}

func TestTheRefusalsOfATrace(t *testing.T) {
	h, f := newTraceRig(t)
	op := h.login("oscar")
	for _, b := range []map[string]any{{"filter": "number", "value": "1", "minutes": 5}, {"filter": "number", "value": "911", "minutes": 61}, {"filter": "trunk", "value": "nobody", "minutes": 5}} {
		if got := h.do("POST", "/v1/trace", op, b); got.status != 422 {
			t.Errorf("%v: %d", b, got.status)
		}
	}
	if got := h.do("GET", "/v1/trace/calls/none", op, nil); got.status != 404 {
		t.Errorf("no such call: %d", got.status)
	}
	good := map[string]any{"filter": "trunk", "value": "carrier-a", "minutes": 5}
	f.err = trace.ErrRunning
	if got := h.do("POST", "/v1/trace", op, good); got.status != 409 {
		t.Errorf("a second one: %d", got.status)
	}
	f.err = errors.New("dial unix: secret detail")
	if got := h.do("POST", "/v1/trace", op, good); got.status != 503 || strings.Contains(string(got.body), "secret detail") {
		t.Errorf("no service: %d %s", got.status, got.body)
	}
	none := newHarnessWith(t, func(*Deps) {})
	if got := none.do("GET", "/v1/trace", none.login("alice"), nil); got.status != 404 {
		t.Errorf("no trace service: %d", got.status)
	}
}
