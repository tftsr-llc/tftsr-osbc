// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// warnCfg sends a call to 911 that came in from the first trunk back to it; with a route for 911 to the second it does not.
func warnCfg(route bool) config.Config {
	c := testCfg(5060)
	c.Trunks = append(c.Trunks, config.Trunk{Name: "pbx", Host: "203.0.113.6", Port: 5060, Transport: "udp", MediaFromSIP: true})
	if route {
		c.Routes = append(c.Routes, config.Route{Name: "sos", Prefix: "911", Trunk: "pbx"})
	}
	return c
}

// warningCodes reads the list under key; it fails when the key is missing or no list (a page counts on one).
func warningCodes(t *testing.T, r resp, key string) []string {
	t.Helper()
	if r.status != 200 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	l, ok := r.json(t)[key].([]any)
	if !ok {
		t.Fatalf("no list %q in %s", key, r.body)
	}
	out := []string{}
	for _, e := range l {
		m, _ := e.(map[string]any)
		if m["text"] == "" || m["do"] == "" || m["level"] == "" {
			t.Errorf("half a warning: %v", m)
		}
		if s, _ := m["code"].(string); s != config.WarnMediaUnfiltered { // every configuration without interfaces has it
			out = append(out, s)
		}
	}
	return out
}

func TestTheWarningsAreInEveryAnswerAboutAConfigurationAndRefuseNothing(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	if got := warningCodes(t, h.do("GET", "/v1/config/candidate", admin, nil), "warnings"); len(got) != 0 {
		t.Errorf("no candidate: %v", got)
	}
	want := func(name string, r resp, n int) {
		t.Helper()
		got := warningCodes(t, r, "warnings")
		if len(got) != n || (n == 1 && got[0] != config.WarnEmergencyNoRoute) {
			t.Errorf("%s: %v, want %d", name, got, n)
		}
	}
	want("save", h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Config: warnCfg(false)}), 1)
	want("candidate", h.do("GET", "/v1/config/candidate", admin, nil), 1)
	want("diff", h.do("GET", "/v1/config/diff", admin, nil), 1)
	want("commit", h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}), 1)
	want("running", h.do("GET", "/v1/config", admin, nil), 1)
	want("save of a better one", h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: 1, Config: warnCfg(true)}), 0)
	want("diff of a better one", h.do("GET", "/v1/config/diff", admin, nil), 0)
	want("running is as it was", h.do("GET", "/v1/config", admin, nil), 1)
	want("commit of a better one", h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2}), 0)
	want("rollback", h.do("POST", "/v1/config/rollback", admin, RollbackRequest{Version: 1}), 1)
	doc := h.do("GET", "/v1/config/export", admin, nil)
	want("import", h.do("POST", "/v1/config/import", admin, ImportRequest{Document: json.RawMessage(doc.body), DryRun: true}), 1)
}

func TestTheOverviewAndTheStatusShowTheWarningsOfWhatRunsAndNotItsNotes(t *testing.T) {
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &recordingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	h := newHarnessWith(t, func(d *Deps) { d.ConfigWarnings = RunningWarnings(cs, nil, t.Logf) }, ConfigRoutes(cs)...)
	admin, viewer := h.login("alice"), h.login("vera")
	none := func(when string) {
		t.Helper()
		for _, p := range []string{"/v1/overview", "/v1/status"} {
			r := h.do("GET", p, viewer, nil)
			if _, has := r.json(t)["config_warnings"]; has && len(warningCodes(t, r, "config_warnings")) != 0 {
				t.Errorf("%s: %s has %s", when, p, r.body)
			}
		}
	}
	none("nothing runs")
	c := warnCfg(false)
	c.Trunks[1].AllowedCodecs = []string{"PCMU"} // a note too: no fallback
	h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Config: c})
	none("it is only the candidate")
	if got := warningCodes(t, h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}), "warnings"); len(got) != 2 {
		t.Errorf("%v", got)
	}
	for _, p := range []string{"/v1/overview", "/v1/status"} {
		if got := warningCodes(t, h.do("GET", p, viewer, nil), "config_warnings"); len(got) != 1 || got[0] != config.WarnEmergencyNoRoute {
			t.Errorf("%s: %v", p, got)
		}
	}
	h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Revision: 1, Config: warnCfg(true)})
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 2})
	none("it was put right")
}

// The warnings of a commit are worked out when it has happened and is not yet recorded: a fault in them must lose neither the answer nor the audit record.
func TestAFaultInTheWarningsBreaksNothing(t *testing.T) {
	was := warnings
	defer func() { warnings = was }()
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &recordingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	var mu sync.Mutex
	var logged []string
	logf := func(f string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, fmt.Sprintf(f, a...))
	}
	h := newHarnessWith(t, func(d *Deps) { d.ConfigWarnings, d.Logf = RunningWarnings(cs, nil, logf), logf }, ConfigRoutes(cs)...)
	admin := h.login("alice")
	warnings = func(config.Config) []config.Warning { panic("broken") }
	for _, r := range []resp{
		h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Config: warnCfg(false)}),
		h.do("GET", "/v1/config/candidate", admin, nil), h.do("GET", "/v1/config/diff", admin, nil),
		h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}), h.do("GET", "/v1/config", admin, nil),
	} {
		if got := warningCodes(t, r, "warnings"); len(got) != 0 {
			t.Errorf("%v", got)
		}
	}
	for range 3 {
		if r := h.do("GET", "/v1/overview", admin, nil); r.status != 200 {
			t.Errorf("%d %s", r.status, r.body)
		}
	}
	if r := h.do("GET", "/v1/audit", h.login("ada"), nil); r.status != 200 || !strings.Contains(string(r.body), "config.commit") {
		t.Errorf("the commit is not recorded: %d %s", r.status, r.body)
	}
	mu.Lock()
	defer mu.Unlock()
	n := 0
	for _, l := range logged {
		if strings.Contains(l, "warnings") && strings.Contains(l, "broken") {
			n++
		}
	}
	if n != 6 {
		t.Errorf("logged %d times, want once for each answer and once for the overview: %q", n, logged)
	}
}

// The license says how many calls may be up, and the configuration how many of them a restart brings back.
func TestTheLicenseDecidesWhetherTheMemoryIsEnough(t *testing.T) {
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &recordingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	lic := LicenseStatus{MaxSessions: 100}
	get := func() LicenseStatus { return lic }
	h := newHarnessWith(t, func(d *Deps) { d.License, d.ConfigWarnings = get, RunningWarnings(cs, get, t.Logf) }, ConfigRoutes(cs)...)
	admin := h.login("alice")
	h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Config: warnCfg(true)})
	h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1})
	for _, c := range []struct {
		lic  LicenseStatus
		want bool
	}{{lic, false}, {LicenseStatus{MaxSessions: 20000}, true}, {LicenseStatus{Unlimited: true}, false}} {
		lic = c.lic
		for path, field := range map[string]string{"/v1/overview": "config_warnings", "/v1/config": "warnings"} {
			j, got := h.do("GET", path, admin, nil), false
			if _, has := j.json(t)[field]; has {
				got = slices.Contains(warningCodes(t, j, field), config.WarnKeptCallsMemory)
			}
			if got != c.want {
				t.Errorf("%+v: %s: %v", c.lic, path, got)
			}
		}
	}
}

// A pair whose dead time is too short is told before the commit, and the change is not refused.
func TestAShortDeadTimeOfThePairIsAWarningBeforeTheCommit(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	c := pairCfg()
	c.HA.HeartbeatMS = 200
	for _, r := range []resp{
		h.do("PUT", "/v1/config/candidate", admin, CandidateRequest{Config: c}),
		h.do("GET", "/v1/config/diff", admin, nil),
		h.do("POST", "/v1/config/commit", admin, CommitRequest{Revision: 1}),
	} {
		if got := warningCodes(t, r, "warnings"); len(got) != 1 || got[0] != config.WarnHACrash {
			t.Errorf("%v: %s", got, r.body)
		}
	}
}
