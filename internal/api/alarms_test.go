// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func alarmHarness(t *testing.T) (*harness, *alarm.Engine) {
	t.Helper()
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	return newHarnessWith(t, func(d *Deps) { d.Alarms = e }), e
}

func TestTheAlarmsAreListedForWhoMaySeeTheStatusAndAcknowledgedByWhoMayAck(t *testing.T) {
	h, e := alarmHarness(t)
	_ = e.Raise("license.grace", "", "ends 2027-03-01")
	_ = e.Raise("audit.forward.failing", "", "")
	viewer, operator := h.login("vera"), h.login("oscar")

	r := h.do("GET", "/v1/alarms", viewer, nil)
	if r.status != 200 {
		t.Fatalf("list: %d %s", r.status, r.body)
	}
	act := r.json(t)["active"].([]any)
	if len(act) != 2 || act[0].(map[string]any)["id"] != "license.grace" { // the most severe first
		t.Errorf("%v", act)
	}
	if st := h.do("GET", "/v1/status", viewer, nil).json(t); st["alarms"].(map[string]any)["critical"] != float64(1) || st["alarms"].(map[string]any)["unacknowledged"] != float64(2) {
		t.Errorf("status alarms %v", st["alarms"])
	}

	if r := h.do("POST", "/v1/alarms/1/ack", viewer, nil); r.status != 403 {
		t.Errorf("a viewer acknowledged: %d", r.status)
	}
	if r := h.do("POST", "/v1/alarms/1/ack", operator, nil); r.status != 204 {
		t.Fatalf("ack: %d %s", r.status, r.body)
	}
	got := e.Active()[0]
	if !got.Acked || got.AckedBy != "oscar" {
		t.Errorf("%+v", got)
	}
	if !strings.Contains(h.auditText(), "alarms.ack") || !strings.Contains(h.auditText(), "alarm:1") {
		t.Error("the acknowledgement is not in the audit log")
	}
	for _, path := range []string{"/v1/alarms/99/ack", "/v1/alarms/x/ack"} {
		if r := h.do("POST", path, operator, nil); r.status != 404 && r.status != 400 {
			t.Errorf("%s: %d", path, r.status)
		}
	}
	if r := h.do("GET", "/v1/alarms?history=9999", viewer, nil); r.status != 400 {
		t.Errorf("history out of range: %d", r.status)
	}
}

func TestWithoutAnEngineTheAlarmsAreNotAvailable(t *testing.T) {
	h := newHarness(t)
	if r := h.do("GET", "/v1/alarms", h.login("vera"), nil); r.status != 404 {
		t.Errorf("%d", r.status)
	}
	if err := h.srv.SyncAlarms(); err != nil {
		t.Error(err)
	}
}

func TestTheAlarmsFollowTheLicenseAndTheAuditLog(t *testing.T) {
	grace := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		l    *LicenseStatus
		f    *ForwardStatus
		rot  bool
		want []string
	}{
		{"nothing known", nil, nil, false, nil},
		{"an active license", &LicenseStatus{State: "active"}, &ForwardStatus{}, false, nil},
		{"grace", &LicenseStatus{State: "grace", GraceEnds: grace}, nil, false, []string{"license.grace"}},
		{"expired", &LicenseStatus{State: "expired"}, nil, false, []string{"license.expired"}},
		{"a locked clock", &LicenseStatus{State: "clock_locked"}, nil, false, []string{"license.clock"}},
		{"a rollback under a license that still works", &LicenseStatus{State: "active", Clock: &ClockStatus{Mode: "rollback", BehindSeconds: 90}}, nil, false, []string{"license.clock"}},
		{"wrong time sources", &LicenseStatus{State: "active", TimeSources: &TimeSourcesStatus{State: "unexpected"}}, nil, false, []string{"license.time_sources"}},
		{"time sources not checked", &LicenseStatus{State: "active", TimeSources: &TimeSourcesStatus{State: "not_checked"}}, nil, false, nil},
		{"forwarding failing", nil, &ForwardStatus{Error: "x"}, false, []string{"audit.forward.failing"}},
		{"rotation failing", nil, nil, true, []string{"audit.rotation.failing"}},
	}
	for _, c := range cases {
		var got []string
		for _, cond := range AlarmConditions(c.l, c.f, c.rot) {
			got = append(got, cond.ID)
			if _, ok := alarm.Lookup(cond.ID); !ok {
				t.Errorf("%s: %q is not in the catalogue", c.name, cond.ID)
			}
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// every alarm the service manages is in the catalogue, and a condition it makes is one of them
	for _, id := range alarmManaged {
		if _, ok := alarm.Lookup(id); !ok {
			t.Errorf("%q is managed but not in the catalogue", id)
		}
	}
}

func TestSyncAlarmsRaisesAndClearsWithTheLicense(t *testing.T) {
	state := "grace"
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.License = func() LicenseStatus {
			return LicenseStatus{State: state, GraceEnds: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}
		}
	})
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	if a := e.Active(); len(a) != 1 || a[0].ID != "license.grace" || !strings.Contains(a[0].Detail, "2027-03-01") {
		t.Fatalf("%+v", a)
	}
	state = "active"
	_ = h.srv.SyncAlarms()
	if len(e.Active()) != 0 {
		t.Errorf("%+v", e.Active())
	}
	// the permission is the operator's and the admin's only
	for role, want := range map[auth.Role]bool{auth.RoleOperator: true, auth.RoleAdmin: true, auth.RoleViewer: false, auth.RoleAuditor: false} {
		if role.Has(auth.PermAlarmAck) != want {
			t.Errorf("%s: alarms.ack = %v", role, !want)
		}
	}
}

// When the alarm state cannot be written (a full disk), the alarms are held in memory and the service raises an alarm about that, which ends when the state can be written.
func TestSyncAlarmsRaisesAnAlarmWhileTheStateCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	dir := t.TempDir()
	e, err := alarm.New(filepath.Join(dir, "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	state := "grace"
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.License = func() LicenseStatus {
			return LicenseStatus{State: state, GraceEnds: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}
		}
	})
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // the test takes the right to write away
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // gives it back so the directory can be removed
	_ = h.srv.SyncAlarms()
	_ = h.srv.SyncAlarms() // the second sync sees the failure of the first
	ids := map[string]bool{}
	for _, a := range e.Active() {
		ids[a.ID] = true
	}
	if !ids["license.grace"] || !ids["alarm.state.unsaved"] {
		t.Fatalf("held in memory and reported: %+v", e.Active())
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // the test gives the right back
		t.Fatal(err)
	}
	_ = h.srv.SyncAlarms() // writes the state
	_ = h.srv.SyncAlarms() // sees it is written
	for _, a := range e.Active() {
		if a.ID == "alarm.state.unsaved" {
			t.Errorf("the alarm stays after the state could be written: %+v", e.Active())
		}
	}
}

// A failure that ends before the next cycle raises nothing (the retry comes first), and the detail of the alarm names no path and does not change from cycle to cycle.
func TestTheUnsavedAlarmIsNotRaisedForAFailureThatHasEnded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	dir := t.TempDir()
	e, err := alarm.New(filepath.Join(dir, "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.License = func() LicenseStatus {
			return LicenseStatus{State: "grace", GraceEnds: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}
		}
	})
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // the test takes the right to write away
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // gives it back so the directory can be removed
	_ = h.srv.SyncAlarms()
	if err := e.SaveError(); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("the reason names the path or is missing: %v", err)
	}
	_ = h.srv.SyncAlarms()
	_ = h.srv.SyncAlarms()
	var details []string
	for _, a := range e.Active() {
		if a.ID == "alarm.state.unsaved" {
			details = append(details, a.Detail)
		}
	}
	if len(details) != 1 || strings.Contains(details[0], dir) {
		t.Errorf("%q", details)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // the test gives the right back
		t.Fatal(err)
	}
	_ = h.srv.SyncAlarms()
	_ = h.srv.SyncAlarms()
	for _, a := range e.Active() {
		if a.ID == "alarm.state.unsaved" {
			t.Errorf("stays after the state could be written: %+v", e.Active())
		}
	}
}

// A failure that has ended when the next cycle starts raises nothing: the write is tried again before the alarm is decided.
func TestAFailureThatHasEndedByTheNextCycleRaisesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	dir := t.TempDir()
	e, err := alarm.New(filepath.Join(dir, "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) {
		d.Alarms = e
		d.License = func() LicenseStatus {
			return LicenseStatus{State: "grace", GraceEnds: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}
		}
	})
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // the test takes the right to write away
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // gives it back so the directory can be removed
	_ = h.srv.SyncAlarms()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // the test gives the right back
		t.Fatal(err)
	}
	_ = h.srv.SyncAlarms()
	for _, a := range append(e.Active(), e.History(10)...) {
		if a.ID == "alarm.state.unsaved" {
			t.Errorf("raised for a failure that had ended: %+v", a)
		}
	}
}
