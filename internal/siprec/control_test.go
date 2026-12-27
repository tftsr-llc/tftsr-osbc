// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func controlFor(f *fake) (*Control, *[]string) {
	var alarms []string
	svc := newService(f, &alarms)
	return &Control{Svc: svc, Find: func(id string) (Request, error) {
		if id != "call-1" {
			return Request{}, ErrNoCall
		}
		return req(), nil
	}}, &alarms
}

func do(c *Control, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	return w
}

func TestControlStartListStop(t *testing.T) {
	f := &fake{}
	c, _ := controlFor(f)
	w := do(c, http.MethodPost, "/v1/recordings", `{"call_id":"call-1"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var st Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || !st.Recording || st.Servers[0] != "a" {
		t.Fatalf("%+v %v", st, err)
	}
	w = do(c, http.MethodGet, "/v1/recordings", "")
	var list []Status
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if w.Code != 200 || len(list) != 1 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	if w = do(c, http.MethodDelete, "/v1/recordings/call-1", ""); w.Code != http.StatusNoContent {
		t.Fatalf("stop: %d %s", w.Code, w.Body)
	}
	if w = do(c, http.MethodDelete, "/v1/recordings/call-1", ""); w.Code != http.StatusNotFound {
		t.Fatalf("stopping twice: %d", w.Code)
	}
}

func TestControlErrorsSayWhatWentWrong(t *testing.T) {
	f := &fake{failed: map[string]bool{"a": true, "b": true}}
	c, _ := controlFor(f)
	for name, tc := range map[string]struct {
		method, path, body string
		want               int
	}{
		"unknown call":       {"POST", "/v1/recordings", `{"call_id":"nope"}`, 404},
		"no body":            {"POST", "/v1/recordings", ``, 400},
		"unknown field":      {"POST", "/v1/recordings", `{"call_id":"call-1","emergency":true}`, 400},
		"two documents":      {"POST", "/v1/recordings", `{"call_id":"call-1"}{"call_id":"call-1"}`, 400},
		"too large":          {"POST", "/v1/recordings", `{"call_id":"` + strings.Repeat("a", 20000) + `"}`, 413},
		"servers all refuse": {"POST", "/v1/recordings", `{"call_id":"call-1"}`, 502},
		"wrong method":       {"PUT", "/v1/recordings", ``, 405},
		"unknown path":       {"GET", "/v1/other", ``, 404},
	} {
		if w := do(c, tc.method, tc.path, tc.body); w.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, strings.TrimSpace(w.Body.String()), tc.want)
		}
	}
}

func TestControlNeverReadsTheEmergencyMarkFromTheRequest(t *testing.T) {
	// The call decides whether it is an emergency call (from its dialog), never the caller of the interface.
	f := &fake{failed: map[string]bool{"a": true, "b": true}}
	c, _ := controlFor(f)
	if w := do(c, "POST", "/v1/recordings", `{"call_id":"call-1","emergency":true}`); w.Code == 200 {
		t.Fatal("an emergency mark in the request was taken")
	}
}

// A recording that this service does not have in its table is ended all the same: the copies of the node that was active before, or of an earlier run.
func TestControlEndsTheCopiesTheTableDoesNotKnow(t *testing.T) {
	for name, tc := range map[string]struct {
		recorded bool
		id       string
		copies   int
		err      error
		want     int
	}{
		"a copy of the other node":         {id: "call-1", copies: 1, want: 204},
		"none":                             {id: "call-1", want: 404},
		"the call has ended":               {id: "gone", copies: 1, want: 404},
		"recorded here too":                {id: "call-1", recorded: true, copies: 1, want: 204},
		"recorded here only":               {id: "call-1", recorded: true, want: 204},
		"the relay does not take it away":  {id: "call-1", copies: 1, err: errors.New("no"), want: 502},
		"recorded, and an old copy stands": {id: "call-1", recorded: true, copies: 1, err: errors.New("no"), want: 502},
	} {
		c, _ := controlFor(&fake{})
		var tags []string
		c.EndCopies = func(_ context.Context, _ string, t []string) (int, error) { tags = t; return tc.copies, tc.err }
		if tc.recorded {
			do(c, http.MethodPost, "/v1/recordings", `{"call_id":"call-1"}`)
		}
		if w := do(c, http.MethodDelete, "/v1/recordings/"+tc.id, ""); w.Code != tc.want || !c.Svc.Held(tc.id) {
			t.Errorf("%s: %d %s, held %v", name, w.Code, w.Body, c.Svc.Held(tc.id))
		}
		if tc.id == "call-1" && (len(tags) != 2 || tags[0] != req().FromTag || tags[1] != req().ToTag) {
			t.Errorf("%s: tags %v", name, tags)
		}
	}
}

// The longest Call-ID a caller may choose, with characters that JSON writes as six bytes each.
func TestControlTakesALongCallID(t *testing.T) {
	c, _ := controlFor(&fake{})
	body, _ := json.Marshal(startJSON{CallID: strings.Repeat("<", 1024)})
	if w := do(c, http.MethodPost, "/v1/recordings", string(body)); w.Code != http.StatusNotFound {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
