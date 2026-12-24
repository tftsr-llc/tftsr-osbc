// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

func writeStatus(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "status.json")
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// What the service publishes is what the management service reads.
func TestTheStatusThatTheServicePublishesIsRead(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	p := filepath.Join(t.TempDir(), "status.json")
	sf := &StatusFile{Path: p, Now: func() time.Time { return now }}
	conds := []alarm.Condition{{ID: "ha.peer.lost", Key: "ha", Detail: "no heartbeat for 3s"}, {ID: "ha.path.lost", Key: "ha"}}
	if err := sf.Sync(nil, conds); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStatus(p, now.Add(5*time.Second))
	if err != nil || len(got) != 2 || got[0] != conds[0] || got[1] != conds[1] {
		t.Fatalf("%v %+v", err, got)
	}
	if err := sf.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadStatus(p, now.Add(5*time.Second)); err != nil || len(got) != 0 {
		t.Errorf("no conditions: %v %+v", err, got)
	}
}

func TestAStatusThatIsOldOrFromTheFutureIsNotTakenForNoConditions(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	p := writeStatus(t, `{"time":"2026-12-04T12:00:00Z","conditions":[]}`, 0o644)
	if _, err := ReadStatus(p, now.Add(MaxStatusAge)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if _, err := ReadStatus(p, now.Add(MaxStatusAge+time.Second)); !errors.Is(err, ErrStatusStale) {
		t.Errorf("old: %v", err)
	}
	if _, err := ReadStatus(p, now.Add(-MaxStatusSkew-time.Minute)); err == nil || errors.Is(err, ErrStatusStale) {
		t.Errorf("from the future: %v", err)
	}
	if _, err := ReadStatus(p, now.Add(-MaxStatusSkew)); err != nil {
		t.Errorf("the skew allowed: %v", err)
	}
	if _, err := ReadStatus(p, now.Add(-MaxStatusSkew-time.Second)); err == nil {
		t.Error("a little more than the skew allowed")
	}
	if _, err := ReadStatus(p, now.Add(MaxStatusAge+time.Nanosecond)); !errors.Is(err, ErrStatusStale) {
		t.Errorf("a nanosecond too old: %v", err)
	}
}

// A newer HA service may say more of the pair or of an alarm: while the packages of a node are replaced the management service of before reads its file. What it does not
// know is left out; what it knows is checked as always.
func TestWhatANewerServiceSaysMoreIsLeftOut(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	body := func(role string) string {
		return `{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"ha.peer.lost","Key":"ha","Detail":"d","later":1}],"role":"standby","term":3,"pair":{"quiesced":false,"later":{"a":["<b>"]},
			"peer":{"role":"` + role + `","quiesced":"no","paths":[{"name":"link","up":true,"later":"<b>"}]},"switchover":{"state":"idle"}}}`
	}
	ns, c, err := ReadNode(writeStatus(t, body("active"), 0o644), now, os.Geteuid())
	if err != nil || len(c) != 1 || ns.Pair == nil || ns.Pair.Peer.Role != "active" || len(ns.Pair.Peer.Paths) != 1 {
		t.Fatalf("%+v %v %v", ns, c, err)
	}
	if _, _, err := ReadNode(writeStatus(t, body("<b>"), 0o644), now, os.Geteuid()); err == nil {
		t.Error("a word that is not known is shown")
	}
}

func TestAStatusThatIsNotRightIsRefused(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	const ok = `{"time":"2026-12-04T12:00:00Z","conditions":[]}`
	for name, c := range map[string]struct {
		body string
		mode os.FileMode
	}{
		"group writable":               {ok, 0o664},
		"world writable":               {ok, 0o646},
		"not json":                     {`nope`, 0o644},
		"empty":                        {``, 0o644},
		"trailing data":                {ok + `{}`, 0o644},
		"no time":                      {`{"conditions":[]}`, 0o644},
		"no conditions":                {`{"time":"2026-12-04T12:00:00Z"}`, 0o644},
		"null conditions":              {`{"time":"2026-12-04T12:00:00Z","conditions":null}`, 0o644},
		"an unknown field":             {`{"time":"2026-12-04T12:00:00Z","conditions":[],"x":1}`, 0o644},
		"an id of another set":         {`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"license.expired"}]}`, 0o644},
		"an unknown ha id":             {`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"ha.nothing"}]}`, 0o644},
		"too many conditions":          {`{"time":"2026-12-04T12:00:00Z","conditions":[` + strings.Repeat(`{"ID":"ha.peer.lost"},`, 100) + `{"ID":"ha.peer.lost"}]}`, 0o644},
		"a detail too long":            {`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"ha.peer.lost","Detail":"` + strings.Repeat("x", 5000) + `"}]}`, 0o644},
		"a key too long":               {`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"ha.peer.lost","Key":"` + strings.Repeat("x", 500) + `"}]}`, 0o644},
		"a key the engine refuses":     {`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"ha.peer.lost","Key":"a b"}]}`, 0o644},
		"a key that is not the node's": {`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"ha.peer.lost","Key":"x1"}]}`, 0o644},
		"a huge id":                    {`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"` + strings.Repeat("x", 100000) + `"}]}`, 0o644},
		"many empty conditions":        {`{"time":"2026-12-04T12:00:00Z","conditions":[` + strings.Repeat(`{},`, 30000) + `{}]}`, 0o644},
		"a huge file":                  {ok + strings.Repeat(" ", 2<<20), 0o644},
	} {
		if _, err := ReadStatus(writeStatus(t, c.body, c.mode), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ReadStatus(filepath.Join(t.TempDir(), "none"), now); err == nil {
		t.Error("no file")
	}
	dir := t.TempDir()
	if _, err := ReadStatus(dir, now); err == nil {
		t.Error("a directory")
	}
	p := writeStatus(t, ok, 0o644)
	l := filepath.Join(filepath.Dir(p), "l.json")
	if err := os.Symlink(p, l); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadStatus(l, now); err == nil {
		t.Error("a link")
	}
}

func TestEveryIDTheNodeCanRaiseIsOneTheReaderTakes(t *testing.T) {
	for _, id := range haAlarmIDs {
		if !IsHAAlarm(id) {
			t.Errorf("%s", id)
		}
		if _, ok := alarm.Lookup(id); !ok {
			t.Errorf("%s is not in the catalogue", id)
		}
	}
	if IsHAAlarm("license.expired") || IsHAAlarm("") || IsHAAlarm("ha.status.unknown") {
		t.Error("an id that is not the service's")
	}
	if _, ok := alarm.Lookup(StatusUnknownID); !ok {
		t.Error("the alarm for an unknown status is not in the catalogue")
	}
}

func TestTheErrorOfAHostileFileIsShort(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for _, body := range []string{
		`{"` + strings.Repeat("x", 100000) + `":1}`,
		`{"time":"` + strings.Repeat("9", 100000) + `","conditions":[]}`,
		`{"time":"2026-12-04T12:00:00Z","conditions":[{"ID":"` + strings.Repeat("x", 100000) + `"}]}`,
	} {
		_, err := ReadStatus(writeStatus(t, body, 0o644), now)
		if err == nil || len(err.Error()) > 300 {
			t.Errorf("%v", err)
		}
	}
}

func TestAPipeIsNotWaitedFor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadStatus(p, time.Now()); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a pipe was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reader waits for a writer")
	}
}

func TestTheRoleAndTheTermThatTheServicePublishesAreRead(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	p := filepath.Join(t.TempDir(), "status.json")
	st := State{Role: Active, Term: 7}
	sf := &StatusFile{Path: p, Now: func() time.Time { return now }, State: func() State { return st }}
	if err := sf.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	ns, conds, err := ReadNode(p, now.Add(time.Second), os.Geteuid())
	if err != nil || ns.Role != "active" || ns.Term != 7 || len(conds) != 0 {
		t.Fatalf("%v %+v %v", err, ns, conds)
	}
	// a change of the role alone is written at once, not at the next refresh
	st = State{Role: Standby, Term: 7}
	if err := sf.Sync(nil, nil); err != nil {
		t.Fatal(err)
	}
	if ns, _, err := ReadNode(p, now.Add(time.Second), os.Geteuid()); err != nil || ns.Role != "standby" {
		t.Fatalf("%v %+v", err, ns)
	}
	st = State{Role: Promoting, Term: 8}
	_ = sf.Sync(nil, nil)
	if ns, _, _ := ReadNode(p, now.Add(time.Second), os.Geteuid()); ns.Role != "promoting" || ns.Term != 8 {
		t.Fatalf("%+v", ns)
	}
	st = State{}
	_ = sf.Sync(nil, nil)
	if ns, _, _ := ReadNode(p, now.Add(time.Second), os.Geteuid()); ns.Role != "unknown" {
		t.Fatalf("%+v", ns)
	}
}

func TestAStatusWithoutARoleIsReadWithAnUnknownOne(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	p := writeStatus(t, `{"time":"2026-12-04T12:00:00Z","conditions":[]}`, 0o644)
	ns, _, err := ReadNode(p, now, os.Geteuid())
	if err != nil || ns.Role != "unknown" || ns.Term != 0 {
		t.Fatalf("%v %+v", err, ns)
	}
}

func TestAStatusWithARoleThatIsNotOneIsRefused(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for _, role := range []string{"boss", "", "ACTIVE", strings.Repeat("a", 100)} {
		p := writeStatus(t, `{"time":"2026-12-04T12:00:00Z","conditions":[],"role":"`+role+`","term":1}`, 0o644)
		if _, _, err := ReadNode(p, now, os.Geteuid()); err == nil {
			t.Errorf("role %q was taken", role)
		}
	}
}

func TestAssembleGivesTheStatusFileTheStateOfTheNode(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	w := wiring(t, &listenLog{})
	sf := &StatusFile{Path: filepath.Join(t.TempDir(), "s.json")}
	w.Alarms = sf
	svc, c, err := Assemble(rt, w)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if sf.State == nil || sf.State().Role != svc.Node.State().Role {
		t.Fatal("the status file does not know the node's state")
	}
}

func statusAt(t *testing.T, body string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // a folder others read
		t.Fatal(err)
	}
	p := filepath.Join(d, "status.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // a status file others read
		t.Fatal(err)
	}
	return p
}

func TestARoleThatIsNotFreshIsUnknownButTheConditionsAreStillRead(t *testing.T) {
	p := statusAt(t, `{"time":"2026-12-05T12:00:00Z","conditions":[{"id":"ha.peer.lost","key":"ha"}],"role":"standby","term":3}`)
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	ns, c, err := ReadNode(p, t0.Add(MaxRoleAge), os.Geteuid())
	if err != nil || ns.Role != "standby" || len(c) != 1 {
		t.Fatalf("at the limit: %v %+v", err, ns)
	}
	ns, c, err = ReadNode(p, t0.Add(MaxRoleAge+time.Second), os.Geteuid())
	if err != nil || ns.Role != "unknown" || ns.Term != 0 || len(c) != 1 {
		t.Fatalf("a role that is old: %v %+v", err, ns)
	}
}

func TestTheStatusFileMustBeTheServicesAndInItsFolder(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	body := `{"time":"2026-12-05T12:00:00Z","conditions":[],"role":"standby","term":3}`
	p := statusAt(t, body)
	if _, _, err := ReadNode(p, t0, os.Geteuid()+1); err == nil {
		t.Fatal("a file of another user was believed")
	}
	if _, _, err := ReadNode(p, t0, -1); err == nil {
		t.Fatal("no user was asked for")
	}
	if err := os.Chmod(filepath.Dir(p), 0o777); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, _, err := ReadNode(p, t0, os.Geteuid()); err == nil {
		t.Fatal("a folder that others can write to was accepted")
	}
}

func TestARoleNeedsATermAndTheKeysAreExact(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for name, body := range map[string]string{
		"no term":        `{"time":"2026-12-05T12:00:00Z","conditions":[],"role":"standby"}`,
		"null term":      `{"time":"2026-12-05T12:00:00Z","conditions":[],"role":"standby","term":null}`,
		"huge term":      `{"time":"2026-12-05T12:00:00Z","conditions":[],"role":"standby","term":18446744073709551615}`,
		"upper case key": `{"time":"2026-12-05T12:00:00Z","conditions":[],"ROLE":"standby","term":1}`,
		"repeated key":   `{"time":"2026-12-05T12:00:00Z","conditions":[],"role":"active","role":"standby","term":1}`,
		"another key":    `{"time":"2026-12-05T12:00:00Z","conditions":[],"role":"standby","term":1,"x":1}`,
		"not an object":  `[]`,
	} {
		if _, _, err := ReadNode(statusAt(t, body), t0, os.Geteuid()); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
