// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

type reportingApplier struct{ recordingApplier }

func (*reportingApplier) TakeRestartReport() *keepcalls.Report {
	return &keepcalls.Report{Kept: 12, Cut: 1}
}

// Before a commit the person is told what it does to the calls and how many there are; it is never refused, and its answer says what happened.
func TestTheImpactOfACommitIsSaidBeforeIt(t *testing.T) {
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &reportingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	at := time.Date(2026, 12, 24, 1, 2, 3, 0, time.UTC)
	st, serr := sigstatus.Status{Calls: &keepcalls.Now{Time: at, Up: 12, OneWay: 3, SetUp: 2, Urgent: 1}}, error(nil)
	h := newHarnessWith(t, func(d *Deps) { d.Signalling = func() (sigstatus.Status, error) { return st, serr } }, ConfigRoutes(cs)...)
	cs.SetClock(h.clk.now)
	admin, viewer := h.login("alice"), h.login("oscar")
	impact := func(query string) (resp, string) {
		r := h.do("GET", "/v1/config/impact"+query, viewer, nil)
		return r, string(r.body)
	}
	if r, _ := impact(""); r.status != 404 {
		t.Errorf("no candidate: %d %s", r.status, r.body)
	}
	commit := func(rev int, c config.Config) resp {
		t.Helper()
		if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: rev, Config: c}); r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		return h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: rev + 1})
	}
	r := commit(0, testCfg(5060))
	if r.status != 200 || !strings.Contains(string(r.body), `"kept":12`) || !strings.Contains(string(r.body), "12 calls that were up go on") || !strings.Contains(string(r.body), "1 calls that were being set up were cut") {
		t.Fatalf("%d %s", r.status, r.body)
	}

	if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: 1, Config: testCfg(5061)}); r.status != 200 {
		t.Fatal(string(r.body))
	}
	if r, b := impact(""); r.status != 200 || !strings.Contains(b, `"restarts_signalling":true`) || !strings.Contains(b, `"ends_calls":false`) || !strings.Contains(b, "12 calls are up, 2 are being set up (1 of them emergency calls), as of 01:02:03Z") ||
		!strings.Contains(b, "3 of those that are up have a caller on TCP or TLS") {
		t.Errorf("%d %s", r.status, b)
	}
	serr = errors.New("no status")
	if r, b := impact(""); r.status != 200 || !strings.Contains(b, "is not known") || strings.Contains(b, `"calls"`) {
		t.Errorf("%d %s", r.status, b)
	}
	serr = nil
	harmless := testCfg(5060)
	harmless.Logging = &config.Logging{RetentionDays: 30}
	if r := h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: 2, Config: harmless}); r.status != 200 {
		t.Fatal(string(r.body))
	}
	if r, b := impact(""); r.status != 200 || !strings.Contains(b, `"restarts_signalling":false`) || !strings.Contains(b, "No service that carries calls is restarted") {
		t.Errorf("%d %s", r.status, b)
	}
	// a rollback
	if r := commit(3, testCfg(5061)); r.status != 200 {
		t.Fatal(string(r.body))
	}
	if r, b := impact("?version=1"); r.status != 200 || !strings.Contains(b, `"restarts_signalling":true`) {
		t.Errorf("%d %s", r.status, b)
	}
	for q, want := range map[string]int{"?version=99": 404, "?version=0": 400, "?version=x": 400} {
		if r, _ := impact(q); r.status != want {
			t.Errorf("%s: %d %s", q, r.status, r.body)
		}
	}
	if r := h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 1}); r.status != 200 || !strings.Contains(string(r.body), "12 calls that were up go on") {
		t.Errorf("%d %s", r.status, r.body)
	}
}
