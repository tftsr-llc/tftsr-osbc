// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func rollback() *ClockStatus {
	return &ClockStatus{Mode: "rollback", BehindSeconds: 40 * 24 * 3600, GraceEnds: time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC), Since: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}
}

func TestTheStatusShowsTheClockAndSaysWhatToDo(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	vera := h.login("vera")
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: rollback()}
	}
	lic := h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	clock, _ := lic["clock"].(map[string]any)
	if clock["mode"] != "rollback" || clock["behind_seconds"] != float64(40*24*3600) || clock["grace_ends"] == nil || clock["since"] == nil {
		t.Fatalf("%v", lic)
	}
	n, _ := lic["notice"].(string)
	for _, want := range []string{"40 days", "2027-01-05", "ack-clock"} {
		if !strings.Contains(n, want) {
			t.Errorf("the notice lacks %q: %q", want, n)
		}
	}
	// an expired license and a rollback: both are said
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "grace", Edition: "business", MaxSessions: 200, Clock: rollback()}
	}
	n, _ = h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)["notice"].(string)
	if !strings.Contains(n, "not operating under a valid license") || !strings.Contains(n, "ack-clock") {
		t.Errorf("%q", n)
	}
	// a clock that is fine says nothing, and once acknowledged it says who
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: &ClockStatus{Mode: "ok", AckedAt: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC), AckedBy: "alice"}}
	}
	lic = h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	if lic["notice"] != nil || lic["clock"].(map[string]any)["acked_by"] != "alice" {
		t.Errorf("%v", lic)
	}
	// a lock
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "clock_locked", Edition: "community", MaxSessions: 5, Clock: &ClockStatus{Mode: "locked", BehindSeconds: 3600}}
	}
	n, _ = h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)["notice"].(string)
	if !strings.Contains(n, "free tier") {
		t.Errorf("%q", n)
	}
}

func TestOnlyAnAdministratorAsksForTheClockToBeAcknowledgedAndItIsAudited(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	viewer, op, admin := h.login("vera"), h.login("oscar"), h.login("alice")
	var asked []string
	h.srv.deps.AckClock = func(by string) error { asked = append(asked, by); return nil }
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: rollback()}
	}
	if r := h.do("POST", "/v1/license/clock/ack", "", nil); r.status != 401 {
		t.Errorf("no login: %d", r.status)
	}
	for name, tok := range map[string]string{"viewer": viewer, "operator": op} {
		if r := h.do("POST", "/v1/license/clock/ack", tok, nil); r.status != 403 {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("a request was made for someone who may not: %v", asked)
	}
	r := h.do("POST", "/v1/license/clock/ack", admin, nil)
	if r.status != 202 || r.json(t)["requested"] != true || len(asked) != 1 || asked[0] != "alice" {
		t.Fatalf("%d %s %v", r.status, r.body, asked)
	}
	last := h.records(1)[0]
	if last.Action != "license.clock.ack" || last.Actor != "alice" || last.Detail["mode"] != "rollback" || last.Detail["behind_seconds"] != "3456000" {
		t.Errorf("%+v", last)
	}
}

func TestTheClockCannotBeAcknowledgedWhenThereIsNothingToAcknowledge(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	called := false
	h.srv.deps.AckClock = func(string) error { called = true; return nil }
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 404 || r.errCode(t) != "not_available" {
		t.Errorf("no license source: %d %s", r.status, r.body)
	}
	h.srv.deps.License = func() LicenseStatus { return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200} }
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 409 || r.errCode(t) != "nothing_to_acknowledge" {
		t.Errorf("a fine clock: %d %s", r.status, r.body)
	}
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: &ClockStatus{Mode: "ok", AckedBy: "bob"}}
	}
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 409 {
		t.Errorf("an acknowledged clock: %d", r.status)
	}
	if called {
		t.Error("a request was made with nothing to acknowledge")
	}
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "clock_locked", Edition: "community", MaxSessions: 5, Clock: &ClockStatus{Mode: "locked"}}
	}
	h.srv.deps.AckClock = nil
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 404 {
		t.Errorf("no way to ask: %d", r.status)
	}
}

func TestAFailedRequestIsAnErrorThatNamesNoPathAndALockCanBeAcknowledged(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "clock_locked", Edition: "community", MaxSessions: 5, Clock: &ClockStatus{Mode: "locked"}}
	}
	h.srv.deps.AckClock = func(string) error { return errors.New("open /var/spool/osbc-license/x: permission denied") }
	r := h.do("POST", "/v1/license/clock/ack", admin, nil)
	if r.status != 500 || strings.Contains(string(r.body), "/var/spool") || strings.Contains(string(r.body), "permission") {
		t.Errorf("%d %s", r.status, r.body)
	}
	h.srv.deps.AckClock = func(string) error { return nil }
	h.clk.advance(time.Minute)
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 202 {
		t.Errorf("a lock is acknowledged too: %d %s", r.status, r.body)
	}
}

func TestAnAcknowledgementIsNotAskedForTwiceInAMoment(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	n := 0
	h.srv.deps.AckClock = func(string) error { n++; return nil }
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: rollback()}
	}
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 202 {
		t.Fatal(r.status)
	}
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 429 || r.header.Get("Retry-After") == "" || n != 1 {
		t.Errorf("%d %v", r.status, n)
	}
}

func TestAFineClockWithAGraceUsedCanBeAcknowledgedAndIsShown(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	asked := 0
	h.srv.deps.AckClock = func(string) error { asked++; return nil }
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: &ClockStatus{Mode: "ok", GraceUsedSeconds: 10 * 24 * 3600}}
	}
	lic := h.do("GET", "/v1/status", admin, nil).json(t)["license"].(map[string]any)
	if lic["clock"].(map[string]any)["grace_used_seconds"] != float64(10*24*3600) || !strings.Contains(lic["notice"].(string), "10 of the 30 days") {
		t.Errorf("%v", lic)
	}
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 202 || asked != 1 {
		t.Errorf("%d %s %d", r.status, r.body, asked)
	}
}

func TestAnAcknowledgementWhenTheLicenseStateIsNotKnownIsNotCalledNothingToAcknowledge(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	admin := h.login("alice")
	called := false
	h.srv.deps.AckClock = func(string) error { called = true; return nil }
	h.srv.deps.License = func() LicenseStatus { return LicenseStatus{State: "unknown"} }
	if r := h.do("POST", "/v1/license/clock/ack", admin, nil); r.status != 503 || r.errCode(t) != "license_state_unknown" || called {
		t.Errorf("%d %s %v", r.status, r.body, called)
	}
}

func TestTheStatusSaysWhenTheLicenseDoesNotDependOnTheClock(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	vera := h.login("vera")
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "psap", Unlimited: true, Clock: &ClockStatus{Mode: "locked", BehindSeconds: 40 * 24 * 3600, NoLock: true}}
	}
	lic := h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	if lic["clock"].(map[string]any)["no_lock"] != true {
		t.Fatalf("%v", lic)
	}
	n, _ := lic["notice"].(string)
	if !strings.Contains(n, "decides no licensed feature") || strings.Contains(n, "free tier") {
		t.Errorf("the notice must not threaten a lock: %q", n)
	}
}

func TestTheStatusShowsTheTimeSourcesWhenTheyAreWrong(t *testing.T) {
	h, _, _ := newConfigHarness(t)
	vera := h.login("vera")
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, TimeSources: &TimeSourcesStatus{State: "unexpected", Offending: []string{"server", "peer"}}}
	}
	lic := h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)
	ts, _ := lic["time_sources"].(map[string]any)
	if ts["state"] != "unexpected" || len(ts["offending"].([]any)) != 2 {
		t.Fatalf("%v", lic)
	}
	n, _ := lic["notice"].(string)
	if !strings.Contains(n, "time.google.com") || !strings.Contains(n, "server, peer") {
		t.Errorf("%q", n)
	}
	// with a clock notice too, both are there
	h.srv.deps.License = func() LicenseStatus {
		return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: rollback(), TimeSources: &TimeSourcesStatus{State: "missing"}}
	}
	n, _ = h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any)["notice"].(string)
	if !strings.Contains(n, "ack-clock") || !strings.Contains(n, "no time source") {
		t.Errorf("%q", n)
	}
	h.srv.deps.License = func() LicenseStatus { return LicenseStatus{State: "active", Edition: "business", MaxSessions: 200} }
	if lic := h.do("GET", "/v1/status", vera, nil).json(t)["license"].(map[string]any); lic["time_sources"] != nil {
		t.Errorf("%v", lic)
	}
}
