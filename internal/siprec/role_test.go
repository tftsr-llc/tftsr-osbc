// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// The standby holds the replicated list of marked calls but must not record them: the active node does. Not told (no word from the management service) is
// not "standby": a recording that is lost is worse than one that is doubled.
func TestTheRoleIsStandbyOnlyWhileItIsTold(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Role{Now: func() time.Time { return now }}
	if r.Standby() {
		t.Fatal("a node nobody has spoken of is not a standby")
	}
	r.Set(true)
	if !r.Standby() {
		t.Fatal("told standby, it is one")
	}
	now = now.Add(RoleTTL + time.Second)
	if r.Standby() {
		t.Fatal("a word that is old is no word: the node records")
	}
	r.Set(true)
	r.Set(false)
	if r.Standby() {
		t.Fatal("told active, it is active")
	}
}

// A standby starts nothing and ends what it holds (the media of those calls is on the other node now).
func TestAStandbyRecordsNothingAndEndsWhatItHolds(t *testing.T) {
	r := newWatchRig()
	standby := false
	r.w.Standby = func() bool { return standby }
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}}
	r.w.Tick(context.Background())
	if len(r.svc.Active()) != 1 {
		t.Fatal("the active node records")
	}
	standby = true
	r.pending = append(r.pending, Pending{CallID: "c2", FromTag: "ft"})
	r.w.Tick(context.Background())
	if len(r.svc.Active()) != 0 || len(r.f.calls) != 1 {
		t.Fatalf("standby: %d recordings, %d dials", len(r.svc.Active()), len(r.f.calls))
	}
	// the takeover: both marked calls are recorded, the one that was up and the one that came in meanwhile
	standby = false
	r.now = r.now.Add(time.Minute)
	r.w.Tick(context.Background())
	if len(r.svc.Active()) != 2 {
		t.Fatalf("after takeover: %d recordings", len(r.svc.Active()))
	}
}

// The management service tells the node its role over the control interface, with a strict body.
func TestTheRoleIsSetOverTheControlInterface(t *testing.T) {
	c, _ := controlFor(&fake{})
	c.Role = &Role{}
	if w := do(c, http.MethodPut, "/v1/role", `{"role":"standby"}`); w.Code != http.StatusNoContent || !c.Role.Standby() {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := do(c, http.MethodPut, "/v1/role", `{"role":"active"}`); w.Code != http.StatusNoContent || c.Role.Standby() {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, body := range []string{`{"role":"boss"}`, `{"role":"standby","x":1}`, `{}`, `[]`, `{"role":"standby"} {}`} {
		if w := do(c, http.MethodPut, "/v1/role", body); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, w.Code)
		}
	}
	if w := do(c, http.MethodPost, "/v1/role", `{"role":"standby"}`); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post: %d", w.Code)
	}
	var m map[string]string
	_ = json.Unmarshal(do(c, http.MethodPut, "/v1/role", `x`).Body.Bytes(), &m)
	if m["kind"] != "invalid" {
		t.Fatalf("%v", m)
	}
}

// A role that flips to standby while a round is dialling stops the dialling of the rest: no recording is started by a node that has just given the role up.
func TestARoleThatFlipsDuringARoundStopsTheDialling(t *testing.T) {
	r := newWatchRig()
	r.w.Workers = 1
	standby := false
	r.w.Standby = func() bool { return standby }
	r.f.onDial = func() { standby = true }
	r.pending = []Pending{{CallID: "c1", FromTag: "ft"}, {CallID: "c2", FromTag: "ft"}, {CallID: "c3", FromTag: "ft"}}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 1 {
		t.Fatalf("%d dials after the node became the standby, want the one that was under way", len(r.f.calls))
	}
}

// The tag the list holds must be the dialog's own caller tag: an entry that names another tag for the Call-ID (a copy that is wrong) records nothing.
func TestAListedTagThatIsNotTheDialogsIsNotRecorded(t *testing.T) {
	r := newWatchRig()
	r.tags["c1"] = "real"
	r.pending = []Pending{{CallID: "c1", FromTag: "other"}}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 0 {
		t.Fatal("an entry with the wrong tag was recorded")
	}
	r.pending = []Pending{{CallID: "c1", FromTag: "real"}}
	r.w.Tick(context.Background())
	if len(r.f.calls) != 1 {
		t.Fatal("the entry with the dialog's tag was not")
	}
}
