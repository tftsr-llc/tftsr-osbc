// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func authAlarms(t *testing.T, e *alarm.Engine) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, a := range e.Active() {
		if strings.HasPrefix(a.ID, "auth.") {
			out[a.ID] = a.Detail
		}
	}
	return out
}

func TestALoginLockAndAChangeOfUsersAreAlarmsThatTheEngineAccepts(t *testing.T) {
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	if err := h.srv.SyncAlarms(); err != nil || len(authAlarms(t, e)) != 0 {
		t.Fatalf("%v %v", err, authAlarms(t, e))
	}
	// failed logins up to a lock: the next one is answered "locked", and that is the alarm
	for i := 0; i < auth.MaxFailures; i++ {
		h.do("POST", "/v1/login", "", LoginRequest{Username: "mallory", Password: "wrong password here"})
	}
	if err := h.srv.SyncAlarms(); err != nil || len(authAlarms(t, e)) != 0 {
		t.Fatalf("the failures alone are not a lock: %v %v", err, authAlarms(t, e))
	}
	h.do("POST", "/v1/login", "", LoginRequest{Username: "mallory", Password: "wrong password here"})
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	got := authAlarms(t, e)
	if _, ok := got["auth.locked"]; !ok || len(got) != 1 || strings.Contains(strings.Join(mapValues(got), " "), "mallory") {
		t.Fatalf("%v", got)
	}
	// a user made, a role changed, a user deleted: each says who did it, to whom
	tok := h.login("alice")
	if r := h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "newbie", Role: "viewer", Password: "a long password for the new one"}); r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if r := h.do("PATCH", "/v1/users/newbie", tok, UserPatchRequest{Role: "admin"}); r.status/100 != 2 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if err := h.srv.SyncAlarms(); err != nil {
		t.Fatal(err)
	}
	var d string
	for _, a := range e.Active() {
		if a.ID == "auth.users.changed" && strings.HasPrefix(a.Detail, "users.update") {
			d = a.Detail
		}
	}
	if !strings.Contains(d, "alice") || !strings.Contains(d, "newbie") || !strings.Contains(d, "role admin") {
		t.Fatalf("%q", d)
	}
	// a refused change (a role above the actor's) is not a change
	var fresh = newHarnessWith(t, func(d *Deps) { d.Alarms = alarmEngine(t) })
	ot := fresh.login("oscar")
	fresh.do("PATCH", "/v1/users/vera", ot, UserPatchRequest{Role: "admin"})
	_ = fresh.srv.SyncAlarms()
	if got := authAlarms(t, fresh.srv.deps.Alarms); len(got) != 0 {
		t.Errorf("%v", got)
	}
	// the hold ends the alarms
	h.clk.t = h.clk.t.Add(authHold + time.Minute)
	if err := h.srv.SyncAlarms(); err != nil || len(authAlarms(t, e)) != 0 {
		t.Errorf("%v %v", err, authAlarms(t, e))
	}
}

func alarmEngine(t *testing.T) *alarm.Engine {
	t.Helper()
	e, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestTheHoldOfALoginAlarmSurvivesARestartAndNamesAreClipped(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var a authTracker
	a.seed(now, []alarm.Alarm{{ID: "auth.locked"}, {ID: "auth.users.changed", Detail: "users.update by alice on bob at 11:59:00Z"}})
	c := a.conditions(now.Add(time.Minute))
	if len(c) != 2 || c[1].Detail != "users.update by alice on bob at 11:59:00Z" {
		t.Fatalf("%+v", c)
	}
	if c := a.conditions(now.Add(authHold + time.Second)); len(c) != 0 {
		t.Errorf("%+v", c)
	}
	var b authTracker
	b.noteChange(now, "users.delete", "al\x00ice", strings.Repeat("x", 500), "")
	d := b.conditions(now)[0].Detail
	if strings.ContainsRune(d, 0) || len(d) > 140 {
		t.Errorf("%q", d)
	}
}

func TestASecondChangeOfUsersIsANewAlarmThatIsNotHiddenByAnAcknowledgement(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	tok := h.login("alice")
	h.do("PATCH", "/v1/users/vera", tok, UserPatchRequest{Role: "operator"})
	_ = h.srv.SyncAlarms()
	var first alarm.Alarm
	for _, a := range e.Active() {
		if a.ID == "auth.users.changed" {
			first = a
		}
	}
	if first.Seq == 0 || !strings.Contains(first.Detail, "role operator") {
		t.Fatalf("%+v", first)
	}
	if err := e.Ack(first.Seq, "oscar"); err != nil {
		t.Fatal(err)
	}
	// a change after the acknowledgement: another alarm, not acknowledged, that is sent in its own right
	h.clk.t = h.clk.t.Add(time.Minute)
	h.do("POST", "/v1/users", tok, UserCreateRequest{Name: "backdoor", Role: "admin", Password: "a long password for the new one"})
	_ = h.srv.SyncAlarms()
	var second *alarm.Alarm
	n := 0
	for _, a := range e.Active() {
		if a.ID == "auth.users.changed" {
			n++
			if a.Seq != first.Seq {
				a := a
				second = &a
			}
		}
	}
	if n != 2 || second == nil || second.Acked || !strings.Contains(second.Detail, "users.create") {
		t.Fatalf("%d %+v", n, second)
	}
	// the same change again in the hold does not rewrite the first one
	h.do("PATCH", "/v1/users/vera", tok, UserPatchRequest{Role: "operator"})
	_ = h.srv.SyncAlarms()
	for _, a := range e.Active() {
		if a.Seq == first.Seq && (!a.Acked || a.Detail != first.Detail) {
			t.Errorf("the first alarm was rewritten: %+v", a)
		}
	}
}

func TestAPasswordGuessLockAndAResetOrAnAPITokenAreAlarmsToo(t *testing.T) {
	e := alarmEngine(t)
	h := newHarnessWith(t, func(d *Deps) { d.Alarms = e })
	tok := h.login("alice")
	for i := 0; i < auth.MaxFailures+1; i++ {
		h.do("POST", "/v1/password", tok, PasswordRequest{OldPassword: "not the password at all", NewPassword: "another long password here"})
	}
	_ = h.srv.SyncAlarms()
	if _, ok := authAlarms(t, e)["auth.locked"]; !ok {
		t.Errorf("a lock on the password change is not an alarm: %v", authAlarms(t, e))
	}
	e2 := alarmEngine(t)
	h2 := newHarnessWith(t, func(d *Deps) { d.Alarms = e2 })
	tok2 := h2.login("alice")
	h2.do("POST", "/v1/users/vera/reset", tok2, UserResetRequest{Password: "a long password for the new one"})
	h2.do("POST", "/v1/tokens", tok2, TokenCreateRequest{Name: "ci", Role: auth.RoleViewer, TTLHours: 24})
	_ = h2.srv.SyncAlarms()
	var ids []string
	for _, a := range e2.Active() {
		if a.ID == "auth.users.changed" {
			ids = append(ids, a.Detail)
		}
	}
	if len(ids) != 2 {
		t.Errorf("a reset and a new API token are changes of who can get in: %v", ids)
	}
}

func TestAnAlarmOfChangesIsBoundedAndKeysFitTheEngine(t *testing.T) {
	var a authTracker
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 500; i++ {
		a.noteChange(now, "users.update", "alice", "user"+strconv.Itoa(i), "admin")
	}
	c := a.conditions(now)
	if len(c) > maxAuthChanges {
		t.Errorf("%d alarms", len(c))
	}
	e := alarmEngine(t)
	if err := e.Sync(authIDs, c); err != nil {
		t.Errorf("the engine refuses a key: %v", err)
	}
}
