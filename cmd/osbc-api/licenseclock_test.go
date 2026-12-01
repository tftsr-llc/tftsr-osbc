// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

func TestThePublishedClockIsShownByTheStatus(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	now := time.Now()
	st := license.Status{State: license.StateActive, Entitlements: license.Entitlements{Edition: license.EditionBusiness, MaxSessions: 200}}
	rep := license.ClockReport{Mode: license.ClockRollback, Behind: 40 * 24 * time.Hour, GraceEnds: now.Add(24 * time.Hour), Since: now.Add(-time.Hour), Tampered: true,
		AckedAt: now.Add(-48 * time.Hour), AckedBy: "alice"}
	if err := license.PublishWithClock(file, st, now, rep); err != nil {
		t.Fatal(err)
	}
	got := publishedLicense(file)()
	c := got.Clock
	if got.State != "active" || c == nil || c.Mode != "rollback" || c.BehindSeconds != 40*24*3600 || !c.Tampered || c.AckedBy != "alice" || c.GraceEnds.IsZero() || c.Since.IsZero() || c.AckedAt.IsZero() {
		t.Fatalf("%+v", got)
	}
	if err := license.Publish(file, st, now); err != nil {
		t.Fatal(err)
	}
	if got := publishedLicense(file)(); got.Clock != nil {
		t.Errorf("a state without a clock: %+v", got)
	}
}

func TestAnAcknowledgementIsLeftForTheHelperInTheSpoolDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := clockAcker(dir)("alice"); err != nil {
		t.Fatal(err)
	}
	by, ok, err := license.TakeAckRequest(dir, time.Now(), os.Geteuid())
	if !ok || err != nil || by != "alice" {
		t.Errorf("%q %v %v", by, ok, err)
	}
	if err := clockAcker(filepath.Join(dir, "missing"))("alice"); err == nil {
		t.Error("a spool directory that is not there")
	}
}

func TestAPublishedClockThatLocksNothingIsShownAsSuch(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	now := time.Now()
	st := license.Status{State: license.StateActive, Entitlements: license.Entitlements{Version: 2, Edition: license.EditionPSAP, Unlimited: true, MaxSessions: license.UnlimitedSessions, Perpetual: true}}
	rep := license.ClockFor(st, license.ClockReport{Mode: license.ClockLocked, Behind: 40 * 24 * time.Hour})
	if err := license.PublishWithClock(file, license.WithClock(st, rep), now, rep); err != nil {
		t.Fatal(err)
	}
	got := publishedLicense(file)()
	if got.State != "active" || got.Clock == nil || got.Clock.Mode != "locked" || !got.Clock.NoLock {
		t.Errorf("%+v", got)
	}
}

func TestPublishedTimeSourcesAreShownByTheStatus(t *testing.T) {
	file := filepath.Join(t.TempDir(), "status.json")
	st := license.Status{State: license.StateActive, Entitlements: license.Entitlements{Edition: license.EditionBusiness, MaxSessions: 200}}
	if err := license.PublishFull(file, st, time.Now(), license.ClockReport{Mode: license.ClockOK}, license.TimeSources{State: license.TimeSourcesUnexpected, Offending: []string{"server"}}); err != nil {
		t.Fatal(err)
	}
	got := publishedLicense(file)()
	if got.TimeSources == nil || got.TimeSources.State != "unexpected" || len(got.TimeSources.Offending) != 1 {
		t.Errorf("%+v", got)
	}
}
