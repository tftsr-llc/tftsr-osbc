// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

type heldRig struct {
	*maintRig
	heldErr, callsErr error
}

func newHeldRig(t *testing.T) *heldRig {
	t.Helper()
	f := &fakeSBC{}
	r := &heldRig{}
	h := newHarnessWith(t, func(d *Deps) {
		f.now = d.Now
		d.Maintenance = &Maintenance{Helper: f}
		d.Maintenance.Record = recordOf(f)
		d.HeldSessions = func() (relay.HeldList, error) {
			at := d.Now()
			return relay.HeldList{Time: at, Total: 7, NotJudged: 1, Sessions: []relay.HeldSession{
				{CallID: "lost@h", Created: at.Add(-3 * time.Hour), LastPacket: at.Add(-90 * time.Second), Ports: []int{30000, 30001}},
				{CallID: "sos@h", Created: at.Add(-time.Hour), Emergency: true},
				{CallID: "held@h", Created: at.Add(-time.Hour)},
			}}, r.heldErr
		}
		d.Calls = func() (sigstatus.Dialogs, error) {
			return sigstatus.Dialogs{Time: d.Now(), CallIDs: []string{"held@h"}}, r.callsErr
		}
	})
	r.maintRig = &maintRig{harness: h, sbc: f}
	return r
}

func TestEveryRoleSeesTheSessionsThatStayWithWhatIsNeededToJudge(t *testing.T) {
	r := newHeldRig(t)
	for _, who := range []string{"alice", "oscar", "vera", "ada"} {
		res := r.do("GET", "/v1/media/sessions", r.login(who), nil)
		s := string(res.body)
		if res.status != 200 {
			t.Fatalf("%s: %d %s", who, res.status, s)
		}
		for _, want := range []string{`"lost@h"`, `"sos@h"`, `"emergency":true`, `"age_seconds":10800`, `"quiet_seconds":90`, `"ports":[30000,30001]`, `"last_packet_at"`, `"total":7`, `"not_judged":1`} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: %s is not there: %s", who, want, s)
			}
		}
		// a session whose call the SBC has a dialog of is not offered
		if strings.Contains(s, "held@h") {
			t.Errorf("%s: %s", who, s)
		}
	}
	if res := r.do("GET", "/v1/media/sessions", "", nil); res.status != 401 {
		t.Error(res.status)
	}
	admin := r.login("alice")
	r.callsErr = sigstatus.ErrStale
	if res := r.do("GET", "/v1/media/sessions", admin, nil); res.status != 503 {
		t.Error("a listing of the dialogs that is stale:", res.status)
	}
	r.callsErr, r.heldErr = nil, relay.ErrHeldStale
	if res := r.do("GET", "/v1/media/sessions", admin, nil); res.status != 503 {
		t.Error("a list that is stale:", res.status)
	}
}

func TestOnlyAnAdministratorReleasesASessionAfterThePhrase(t *testing.T) {
	r := newHeldRig(t)
	admin := r.login("alice")
	post := func(token, id, phrase string) resp {
		return r.do("POST", "/v1/media/sessions/release", token, map[string]any{"call_id": id, "confirm": phrase})
	}
	for _, who := range []string{"oscar", "vera", "ada"} {
		if res := post(r.login(who), "lost@h", relay.ConfirmRelease); res.status != 403 {
			t.Error(who, res.status)
		}
	}
	for _, c := range []struct {
		id, phrase string
		status     int
		says       string
	}{
		{"lost@h", "", 422, "audio"},
		{"lost@h", "yes", 422, relay.ConfirmRelease},
		{"lost@h", relay.ConfirmReleaseEmergency, 422, relay.ConfirmRelease},
		{"sos@h", relay.ConfirmRelease, 422, "EMERGENCY"},
		{"a b", relay.ConfirmRelease, 422, "call_id"},
		{"held@h", relay.ConfirmRelease, 409, "calls end"},
		{"nobody@h", relay.ConfirmRelease, 404, "not in the list"},
	} {
		if res := post(admin, c.id, c.phrase); res.status != c.status || !strings.Contains(string(res.body), c.says) {
			t.Errorf("%s %q: %d %s", c.id, c.phrase, res.status, res.body)
		}
	}
	r.callsErr = errors.New("unreadable")
	if res := post(admin, "lost@h", relay.ConfirmRelease); res.status != 503 {
		t.Error(res.status)
	}
	r.callsErr = nil
	if len(r.sbc.released) != 0 {
		t.Fatalf("%v", r.sbc.released)
	}
	if res := post(admin, "lost@h", relay.ConfirmRelease); res.status != 200 {
		t.Fatal(res.status, string(res.body))
	}
	if res := post(admin, "sos@h", relay.ConfirmReleaseEmergency); res.status != 200 {
		t.Fatal(res.status, string(res.body))
	}
	if len(r.sbc.released) != 2 || r.sbc.released[0] != "lost@h "+relay.ConfirmRelease {
		t.Errorf("%q", r.sbc.released)
	}
	text := r.auditText()
	for _, want := range []string{"media.sessions.release", "lost@h", "sos@h", `"emergency":"true"`, `"ports":"30000,30001"`, relay.ConfirmReleaseEmergency} {
		if !strings.Contains(text, want) {
			t.Errorf("the audit log lacks %q", want)
		}
	}
	// the helper refuses (the dialog came meanwhile): the person is told why
	r.sbc.releaseErr = refusedBy("the SBC holds a call with this Call-ID")
	if res := post(admin, "lost@h", relay.ConfirmRelease); res.status != 409 || !strings.Contains(string(res.body), "holds a call") {
		t.Error(res.status, string(res.body))
	}
}

type refusedBy string

func (e refusedBy) Error() string        { return string(e) }
func (e refusedBy) Is(target error) bool { return target == applyspool.ErrRefused }

func recordOf(f *fakeSBC) func() (maint.Record, error) {
	return func() (maint.Record, error) { return f.rec, f.recErr }
}
