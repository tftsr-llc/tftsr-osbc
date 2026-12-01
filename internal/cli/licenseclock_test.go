// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bufio"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func rolledBack() *api.ClockStatus {
	return &api.ClockStatus{Mode: "rollback", BehindSeconds: 40 * 24 * 3600, GraceEnds: time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)}
}

func TestShowStatusSaysWhatTheClockIsDoing(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: rolledBack()}
		}
	})
	e.user("vera", auth.RoleViewer)
	s, out, _ := e.loggedIn("vera")
	run(t, s, "show status")
	for _, want := range []string{"clock: rollback", "40 days", "2027-01-05", "NOTICE:", "ack-clock"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("lacks %q: %s", want, out)
		}
	}
	// a clock that was acknowledged says who, and has no notice
	e2 := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: &api.ClockStatus{Mode: "ok", AckedAt: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC), AckedBy: "al\x1b[2Jice"}}
		}
	})
	e2.user("vera", auth.RoleViewer)
	s2, out2, _ := e2.loggedIn("vera")
	run(t, s2, "show status")
	if !strings.Contains(out2.String(), "clock: ok, acknowledged") || strings.Contains(out2.String(), "NOTICE") || strings.Contains(out2.String(), "\x1b") {
		t.Errorf("%q", out2)
	}
}

func TestLicenseAckClockAsksForTheAcknowledgementAndOnlyAnAdminMay(t *testing.T) {
	var by []string
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: rolledBack()}
		}
		d.AckClock = func(who string) error { by = append(by, who); return nil }
	})
	e.user("alice", auth.RoleAdmin)
	e.user("oscar", auth.RoleOperator)
	op, _, _ := e.loggedIn("oscar")
	fails(t, op, "license ack-clock", "forbidden")
	if len(by) != 0 {
		t.Fatalf("%v", by)
	}
	s, out, _ := e.loggedIn("alice")
	run(t, s, "license ack-clock")
	if len(by) != 1 || by[0] != "alice" || !strings.Contains(out.String(), "asked") {
		t.Errorf("%v %q", by, out)
	}
	fails(t, s, "license ack-clock extra", "usage")
}

func TestLicenseAckClockIsNeverRunFromAnAbbreviationAndAsksBeforeItGoesOn(t *testing.T) {
	var by []string
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "clock_locked", Edition: "community", MaxSessions: 5, Clock: &api.ClockStatus{Mode: "locked"}}
		}
		d.AckClock = func(who string) error { by = append(by, who); return nil }
	})
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	if err := s.Exec(context.Background(), "lic ack"); err == nil {
		t.Error("an abbreviation ran a command that accepts the clock")
	}
	s.Interactive = true
	s.In = bufio.NewReader(strings.NewReader("no\n"))
	fails(t, s, "license ack-clock", "cancelled")
	if len(by) != 0 {
		t.Fatalf("asked without a yes: %v", by)
	}
	s.In = bufio.NewReader(strings.NewReader("yes\n"))
	run(t, s, "license ack-clock")
	if len(by) != 1 {
		t.Errorf("%v", by)
	}
}

func TestLicenseAckClockSaysWhenThereIsNothingToAcknowledge(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200}
		}
		d.AckClock = func(string) error { return nil }
	})
	e.user("alice", auth.RoleAdmin)
	s, _, _ := e.loggedIn("alice")
	fails(t, s, "license ack-clock", "nothing to acknowledge")
}

func TestShowStatusSaysHowMuchOfTheGraceIsUsed(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: &api.ClockStatus{Mode: "ok", GraceUsedSeconds: 10 * 24 * 3600}}
		}
	})
	e.user("vera", auth.RoleViewer)
	s, out, _ := e.loggedIn("vera")
	run(t, s, "show status")
	if !strings.Contains(out.String(), "clock: ok, 10 days of the grace used") || !strings.Contains(out.String(), "NOTICE:") {
		t.Errorf("%s", out)
	}
}

func TestShowStatusSaysLessThanADayWhenTheClockIsLessThanADayBehind(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, Clock: &api.ClockStatus{Mode: "rollback", BehindSeconds: 3 * 3600}}
		}
	})
	e.user("vera", auth.RoleViewer)
	s, out, _ := e.loggedIn("vera")
	run(t, s, "show status")
	if strings.Contains(out.String(), "0 days") || !strings.Contains(out.String(), "less than a day behind") {
		t.Errorf("%s", out)
	}
}

func TestShowStatusSaysWhenTheLicenseDoesNotDependOnTheClock(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "psap", Unlimited: true, Clock: &api.ClockStatus{Mode: "rollback", BehindSeconds: 3 * 24 * 3600, NoLock: true}}
		}
	})
	e.user("vera", auth.RoleViewer)
	s, out, _ := e.loggedIn("vera")
	run(t, s, "show status")
	if !strings.Contains(out.String(), ", the clock decides no licensed feature here") || strings.Contains(out.String(), "free tier") {
		t.Errorf("%s", out)
	}
}

func TestShowStatusSaysTheTimeSourcesAreWrong(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, TimeSources: &api.TimeSourcesStatus{State: "unexpected", Offending: []string{"server", "pe\x1b[2Jer"}}}
		}
	})
	e.user("vera", auth.RoleViewer)
	s, out, _ := e.loggedIn("vera")
	run(t, s, "show status")
	if !strings.Contains(out.String(), "time sources: unexpected (server,") || !strings.Contains(out.String(), "NOTICE:") || strings.Contains(out.String(), "\x1b") {
		t.Errorf("%q", out.String())
	}
}

func TestShowStatusDoesNotPrintEmptyBracketsForTimeSources(t *testing.T) {
	e := newEnvWith(t, func(d *api.Deps) {
		d.License = func() api.LicenseStatus {
			return api.LicenseStatus{State: "active", Edition: "business", MaxSessions: 200, TimeSources: &api.TimeSourcesStatus{State: "missing"}}
		}
	})
	e.user("vera", auth.RoleViewer)
	s, out, _ := e.loggedIn("vera")
	run(t, s, "show status")
	if !strings.Contains(out.String(), "time sources: missing\n") || strings.Contains(out.String(), "()") {
		t.Errorf("%q", out.String())
	}
}
