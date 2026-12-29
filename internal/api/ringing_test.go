// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
)

type ringingApplier struct {
	recordingApplier
	ringing, cut int
}

func (r *ringingApplier) Apply(c config.Config) error {
	if r.ringing > 0 {
		return &keepcalls.RingingError{Calls: r.ringing}
	}
	return r.recordingApplier.Apply(c)
}

func (r *ringingApplier) ApplyCutting(c config.Config) error {
	r.cut++
	return r.recordingApplier.Apply(c)
}

func TestACommitAndARollbackUnderARinging911CallTakeThePhrase(t *testing.T) {
	ra := &ringingApplier{}
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), ra)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	h := newHarness(t, ConfigRoutes(cs)...)
	cs.SetClock(h.clk.now)
	admin, op := h.login("alice"), h.login("oscar")
	for i, port := range []int{5060, 5061} {
		h.putCandidate(op, i, port)
		if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: i + 1}); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	h.putCandidate(op, 2, 5062)
	ra.ringing = 1
	for _, said := range []string{"", "yes", "cut the ringing 911 call"} {
		r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 3, ConfirmRinging: said})
		if r.status != http.StatusConflict || r.errCode(t) != "ringing_911" || !strings.Contains(string(r.body), `confirm with \"`+keepcalls.CutRingingPhrase+`\"`) || !strings.Contains(string(r.body), "911 call is still ringing") {
			t.Fatalf("%q: %d %s", said, r.status, r.body)
		}
		if e := h.records(1)[0]; e.Detail["confirmed_911"] != "" {
			t.Fatalf("%q: %+v", said, e)
		}
		r = h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 1, ConfirmRinging: said})
		if r.status != http.StatusConflict || r.errCode(t) != "ringing_911" {
			t.Fatalf("rollback %q: %d %s", said, r.status, r.body)
		}
	}
	if len(cs.Versions()) != 2 || ra.cut != 0 {
		t.Fatalf("%d versions, %d cut", len(cs.Versions()), ra.cut)
	}
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 3, ConfirmRinging: keepcalls.CutRingingPhrase}); r.status != 200 || ra.cut != 1 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if e := h.records(1)[0]; e.Detail["confirmed_911"] != keepcalls.CutRingingPhrase {
		t.Fatalf("not in the record: %+v", e)
	}
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 1, ConfirmRinging: keepcalls.CutRingingPhrase}); r.status != 200 || ra.cut != 2 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if e := h.records(1)[0]; e.Detail["confirmed_911"] != keepcalls.CutRingingPhrase {
		t.Fatalf("not in the record: %+v", e)
	}
}

// The automatic way back that waits for a ringing call is an alarm, for as long as it waits.
func TestARevertThatWaitsIsAnAlarm(t *testing.T) {
	why := ""
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms, d.RevertWaiting = e, func() (string, bool) { return why, why != "" }
	})
	active := func() string {
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		for _, a := range e.Active() {
			if a.ID == "config.revert.waits" && a.Severity == alarm.Major {
				return a.Detail
			}
		}
		return ""
	}
	why = "the automatic way back waits: a 911 call is ringing, and the restart would cut it"
	if got := active(); got != why {
		t.Errorf("%q", got)
	}
	why = ""
	if got := active(); got != "" {
		t.Errorf("still active: %q", got)
	}
}

// Services that do not run the installed files are an alarm until a restart went through.
func TestServicesOnOtherFilesAreAnAlarm(t *testing.T) {
	stale := false
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms, d.ServicesStale = e, func() (bool, bool) { return stale, false } })
	for _, want := range []bool{true, false} {
		stale = want
		if err := h.srv.SyncAlarms(); err != nil {
			t.Fatal(err)
		}
		got := false
		for _, a := range e.Active() {
			if a.ID == "config.services.stale" && a.Severity == alarm.Major {
				got = strings.Contains(a.Detail, "config rollback")
			}
		}
		if got != want {
			t.Errorf("stale %v: the alarm %v", want, got)
		}
	}
}

type leftOverApplier struct {
	recordingApplier
	left int
}

func (a *leftOverApplier) ApplyLeftOver(c config.Config, _ bool) error {
	a.left++
	return a.Apply(c)
}

// A commit or a rollback restarts what an earlier one left on other files, the media relay too, although no file of it changes: that is asked about like any restart
// of the relay.
func TestARestartOfARelayThatWasLeftTakesTheAudioPhrase(t *testing.T) {
	const phrase = "3 CALLS LOSE THEIR AUDIO"
	la := &leftOverApplier{}
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), la)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	relay := false
	h := newHarnessWith(t, func(d *Deps) {
		d.AudioAtRisk = func() ha.AudioLoss { return ha.AudioLoss{Calls: 3, Emergency: -1} }
		d.ServicesStale = func() (bool, bool) { return true, relay }
	}, ConfigRoutes(cs)...)
	cs.SetClock(h.clk.now)
	admin, op := h.login("alice"), h.login("oscar")
	h.putCandidate(op, 0, 5060)
	if r := h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}); r.status != 200 || la.left != 1 {
		t.Fatalf("the signalling alone keeps the calls: %d %s", r.status, r.body)
	}
	relay = true
	h.putCandidate(op, 1, 5061)
	running := cs.Versions()[len(cs.Versions())-1].N
	for _, r := range []resp{h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2}), h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: running})} {
		if r.status != 409 || r.errCode(t) != "audio_at_risk" || !strings.Contains(string(r.body), phrase) || !strings.Contains(string(r.body), "does not run the installed") {
			t.Fatalf("%d %s", r.status, r.body)
		}
	}
	if la.left != 1 {
		t.Fatalf("applied all the same: %d", la.left)
	}
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: running, ConfirmAudio: phrase}); r.status != 200 || la.left != 2 {
		t.Fatalf("%d %s, %d", r.status, r.body, la.left)
	}
}
