// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

type fakeRecorder struct {
	started, stopped []string
	err              error
	list             []siprec.Status
	st               siprec.Status
}

func (f *fakeRecorder) Start(_ context.Context, id string) (siprec.Status, error) {
	f.started = append(f.started, id)
	if f.err != nil {
		return siprec.Status{}, f.err
	}
	st := f.st
	st.CallID = id
	return st, nil
}

func (f *fakeRecorder) Stop(_ context.Context, id string) error {
	f.stopped = append(f.stopped, id)
	return f.err
}

func (f *fakeRecorder) List(context.Context) ([]siprec.Status, error) { return f.list, f.err }

func newRecRig(t *testing.T) (*harness, *fakeRecorder) {
	t.Helper()
	f := &fakeRecorder{st: siprec.Status{Recording: true, Servers: []string{"rec1.example.com:5060"}}}
	return newHarnessWith(t, func(d *Deps) { d.Recorder = func() Recorder { return f } }), f
}

func TestOnlyAnAdministratorStartsARecordingAndAnOperatorSeesThem(t *testing.T) {
	h, f := newRecRig(t)
	for who, want := range map[string]struct{ read, write int }{
		"alice": {200, 200}, "oscar": {200, 403}, "vera": {403, 403}, "ada": {403, 403},
	} {
		token := h.login(who)
		if got := h.do("GET", "/v1/recordings", token, nil); got.status != want.read {
			t.Errorf("%s reads: %d", who, got.status)
		}
		got := h.do("POST", "/v1/recordings", token, map[string]any{"call_id": "c-" + who})
		if got.status != want.write {
			t.Errorf("%s starts: %d %s", who, got.status, got.body)
		}
		if who != "alice" {
			if d := h.do("DELETE", "/v1/recordings/c-"+who, token, nil); d.status != 403 {
				t.Errorf("%s stops: %d", who, d.status)
			}
		}
	}
	if len(f.started) != 1 || f.started[0] != "c-alice" || len(f.stopped) != 0 {
		t.Fatalf("started %v stopped %v", f.started, f.stopped)
	}
	if got := h.do("POST", "/v1/recordings", "", map[string]any{"call_id": "x"}); got.status != 401 {
		t.Errorf("no token: %d", got.status)
	}
}

func TestStartAndStopAreAuditedWithTheCall(t *testing.T) {
	h, f := newRecRig(t)
	admin := h.login("alice")
	res := h.do("POST", "/v1/recordings", admin, map[string]any{"call_id": "abc@192.0.2.9"})
	if res.status != 200 || res.json(t)["recording"] != true {
		t.Fatalf("%d %s", res.status, res.body)
	}
	if res := h.do("DELETE", "/v1/recordings/abc@192.0.2.9", admin, nil); res.status != 204 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	log := h.auditText()
	for _, want := range []string{"recordings.start", "recordings.stop", "abc@192.0.2.9"} {
		if !strings.Contains(log, want) {
			t.Errorf("the audit log lacks %q:\n%s", want, log)
		}
	}
	if len(f.stopped) != 1 || f.stopped[0] != "abc@192.0.2.9" {
		t.Fatalf("%v", f.stopped)
	}
}

func TestEachKindOfFailureHasItsOwnAnswer(t *testing.T) {
	h, f := newRecRig(t)
	admin := h.login("alice")
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{siprec.ErrNoCall, 404, "no_call"},
		{siprec.ErrNoServer, 502, "no_server"},
		{siprec.ErrLimit, 429, "limit"},
		{siprec.ErrUnavailable, 503, "unavailable"},
		{errors.New("something else"), 500, "failed"},
	} {
		f.err = tc.err
		res := h.do("POST", "/v1/recordings", admin, map[string]any{"call_id": "c-1"})
		if res.status != tc.status || res.errCode(t) != tc.code {
			t.Errorf("%v: %d %s", tc.err, res.status, res.body)
		}
	}
	f.err = siprec.ErrNotRecorded
	if res := h.do("DELETE", "/v1/recordings/c-1", admin, nil); res.status != 404 || res.errCode(t) != "not_recorded" {
		t.Errorf("%d %s", res.status, res.body)
	}
}

func TestACallIDThatIsNotUsableNeverReachesTheService(t *testing.T) {
	h, f := newRecRig(t)
	admin := h.login("alice")
	for _, id := range []string{"", "a b", "a\r\nb", strings.Repeat("a", 300)} {
		if res := h.do("POST", "/v1/recordings", admin, map[string]any{"call_id": id}); res.status != http.StatusUnprocessableEntity {
			t.Errorf("%q: %d %s", id, res.status, res.body)
		}
	}
	if res := h.do("POST", "/v1/recordings", admin, `{"call_id":"x","emergency":true}`); res.status != 400 {
		t.Errorf("an unknown field: %d %s", res.status, res.body)
	}
	if len(f.started) != 0 {
		t.Fatalf("the service was asked %v", f.started)
	}
}

func TestWithoutARecordingServiceTheRoutesSayTheyAreNotAvailable(t *testing.T) {
	h := newHarnessWith(t, func(*Deps) {})
	admin := h.login("alice")
	for _, rq := range [][2]string{{"GET", "/v1/recordings"}, {"POST", "/v1/recordings"}, {"DELETE", "/v1/recordings/x"}} {
		body := any(nil)
		if rq[0] == "POST" {
			body = map[string]any{"call_id": "x"}
		}
		if res := h.do(rq[0], rq[1], admin, body); res.status != 404 || res.errCode(t) != "not_available" {
			t.Errorf("%v: %d %s", rq, res.status, res.body)
		}
	}
}

func TestTheRecordingClientIsAskedForEachRequest(t *testing.T) {
	f := &fakeRecorder{}
	var present Recorder = f
	h := newHarnessWith(t, func(d *Deps) { d.Recorder = func() Recorder { return present } })
	admin := h.login("alice")
	if res := h.do("GET", "/v1/recordings", admin, nil); res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	present = nil // the section was taken out of the running configuration
	if res := h.do("GET", "/v1/recordings", admin, nil); res.status != 404 || res.errCode(t) != "not_available" {
		t.Fatalf("%d %s", res.status, res.body)
	}
}
