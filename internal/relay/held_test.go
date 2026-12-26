// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func heldIDs(l []HeldSession) []string {
	out := []string{}
	for _, s := range l {
		out = append(out, s.CallID)
	}
	slices.Sort(out)
	return out
}

// What the reaper can never release by itself is what a person is shown: sessions without a dialog that are of an emergency call, not proven to be ended, or
// with times that do not agree. Not those with a dialog, and not those it releases itself.
func TestTheReaperNamesTheSessionsItCannotReleaseByItself(t *testing.T) {
	old := session(20*time.Hour, 20*time.Hour, 20*time.Hour)
	old.Ports = []int{30000, 30001}
	sos := session(5*time.Hour, 5*time.Hour, 5*time.Hour)
	sos.Emergency = true
	f := &fakeRelay{calls: map[string]Session{
		"dialog":    session(20*time.Hour, 20*time.Hour, 20*time.Hour),
		"old-quiet": old,
		"old-talk":  session(20*time.Hour, 20*time.Hour, time.Second),
		"sos":       sos,
		"odd":       {Created: ago(time.Hour), LastPacket: ago(2 * time.Hour)},
		"proven":    session(5*time.Hour, 5*time.Hour, 5*time.Hour),
		"busy":      session(5*time.Hour, 5*time.Hour, time.Second),
	}}
	o := opts(f, map[string]bool{"dialog": true}, nil)
	o.Since = ago(10 * time.Hour)
	r, err := Reap(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if got := heldIDs(r.Held); !slices.Equal(got, []string{"odd", "old-quiet", "old-talk", "sos"}) {
		t.Fatalf("%v %+v", got, r)
	}
	for _, h := range r.Held {
		switch h.CallID {
		case "sos":
			if !h.Emergency {
				t.Error("the emergency label is lost")
			}
		case "old-quiet":
			if !slices.Equal(h.Ports, []int{30000, 30001}) || !h.Created.Equal(old.Created) || !h.LastPacket.Equal(old.LastPacket) || h.Emergency {
				t.Errorf("%+v", h)
			}
		}
	}
	if !slices.Equal(f.deleted, []string{"proven"}) {
		t.Errorf("deleted %v", f.deleted)
	}
}

func TestTheQueryGivesThePortsOfASession(t *testing.T) {
	stream := func(p int64) map[string]any { return map[string]any{"local port": p, "last packet": int64(100)} }
	s, err := parseSession(map[string]any{"created": int64(100), "tags": map[string]any{
		"a": map[string]any{"medias": []any{map[string]any{"streams": []any{stream(30002), stream(30003)}}}},
		"b": map[string]any{"medias": []any{map[string]any{"streams": []any{stream(30000), stream(30001), stream(30000), stream(0)}}}},
	}})
	if err != nil || !slices.Equal(s.Ports, []int{30000, 30001, 30002, 30003}) {
		t.Fatal(err, s.Ports)
	}
}

func TestTheListOfHeldSessionsIsPublishedOldestFirstAndReadBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "held.json")
	long := strings.Repeat(`"`, maxHeldCallID)
	l := HeldList{Time: now, NotJudged: 2}
	for i := 0; i < maxHeld+10; i++ {
		ports := []int{}
		for p := 0; p < maxHeldPorts+5; p++ {
			ports = append(ports, 65535)
		}
		l.Sessions = append(l.Sessions, HeldSession{CallID: long, Created: ago(time.Duration(i) * time.Second), LastSignal: now, LastPacket: now, Ports: ports})
	}
	l.Sessions = append(l.Sessions, HeldSession{CallID: "has space", Created: ago(1000 * time.Hour)})
	if err := PublishHeld(path, l); err != nil {
		t.Fatal(err)
	}
	got, err := ReadHeld(path, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	// a Call-ID that cannot be typed cannot be chosen: it is counted and not listed
	if len(got.Sessions) != maxHeld || got.Total != maxHeld+11 || got.NotJudged != 2 || !got.Sessions[0].Created.Equal(ago((maxHeld+9)*time.Second)) || len(got.Sessions[0].Ports) != maxHeldPorts {
		t.Fatalf("%d %d %v", len(got.Sessions), got.Total, got.Sessions[0].Created)
	}
	if _, err := ReadHeld(path, now.Add(MaxHeldAge+time.Second)); !errors.Is(err, ErrHeldStale) {
		t.Error("a stale list:", err)
	}
	if _, err := ReadHeld(path, now.Add(-2*time.Minute)); err == nil {
		t.Error("a list from the future")
	}
	forged := `{"version":1,"time":"2026-12-03T12:00:00Z","total":1,"sessions":[{"call_id":"a\u001b[2J","created_at":"2026-12-03T11:00:00Z"}]}`
	bad := filepath.Join(t.TempDir(), "held.json")
	if err := os.WriteFile(bad, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHeld(bad, now); err == nil {
		t.Error("a list with a Call-ID that would act on a terminal")
	}
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if _, err := ReadHeld(path, now); err == nil {
		t.Error("a list that anyone can write")
	}
}

type releaseLab struct {
	f       *fakeRelay
	dialogs []map[string]bool // one answer for each look, the last repeats
	derr    error
	looks   int
}

func (l *releaseLab) listing(context.Context) (map[string]bool, error) {
	if l.derr != nil {
		return nil, l.derr
	}
	i := min(l.looks, len(l.dialogs)-1)
	l.looks++
	return l.dialogs[i], nil
}

func newReleaseLab() *releaseLab {
	sos := session(5*time.Hour, 5*time.Hour, time.Second)
	sos.Emergency = true
	return &releaseLab{f: &fakeRelay{calls: map[string]Session{"a": session(9*time.Hour, 9*time.Hour, time.Second), "sos": sos, "b": session(9*time.Hour, 9*time.Hour, 9*time.Hour)}}, dialogs: []map[string]bool{{}}}
}

func TestAPersonReleasesOneSession(t *testing.T) {
	for id, phrase := range map[string]string{"a": ConfirmRelease, "sos": ConfirmReleaseEmergency} {
		l := newReleaseLab()
		s, err := Release(context.Background(), l.f, l.listing, id, phrase, seenOf(l.f.calls[id]))
		if err != nil || !slices.Equal(l.f.deleted, []string{id}) || s.Created.IsZero() {
			t.Fatal(id, err, l.f.deleted)
		}
		if l.looks < 2 {
			t.Errorf("%s: the dialogs were not looked at again before the release", id)
		}
	}
	for _, p := range []string{ConfirmRelease, ConfirmReleaseEmergency} {
		if !strings.Contains(p, "AUDIO") || !strings.Contains(p, "IN USE") {
			t.Errorf("%q does not say that it cuts audio that is in use", p)
		}
	}
}

func TestAReleaseIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		id, phrase string
		change     func(*releaseLab)
		says       string
	}{
		"no phrase":                        {"a", "", nil, ConfirmRelease},
		"another phrase":                   {"a", "yes", nil, ConfirmRelease},
		"the emergency phrase for another": {"a", ConfirmReleaseEmergency, nil, ConfirmRelease},
		"emergency without its phrase":     {"sos", ConfirmRelease, nil, "911"},
		"a dialog":                         {"a", ConfirmRelease, func(l *releaseLab) { l.dialogs = []map[string]bool{{"a": true}} }, "calls end"},
		"a dialog that came meanwhile":     {"a", ConfirmRelease, func(l *releaseLab) { l.dialogs = []map[string]bool{{}, {"a": true}} }, "calls end"},
		"no listing":                       {"a", ConfirmRelease, func(l *releaseLab) { l.derr = errors.New("no control socket") }, "nothing was released"},
		"the standby":                      {"a", ConfirmRelease, func(l *releaseLab) { l.f.foreign = 3 }, "other node"},
		"a session that is not there":      {"gone", ConfirmRelease, nil, "nothing was released"},
		"a relay that does not delete":     {"a", ConfirmRelease, func(l *releaseLab) { l.f.deaf = true }, "still has"},
	} {
		l := newReleaseLab()
		if c.change != nil {
			c.change(l)
		}
		_, err := Release(context.Background(), l.f, l.listing, c.id, c.phrase, seenOf(l.f.calls[c.id]))
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
		if len(l.f.deleted) != 0 && !l.f.deaf {
			t.Errorf("%s: deleted %v", name, l.f.deleted)
		}
	}
}

func seenOf(s Session) string { return SeenMark(s.Created) }

// What is released is the session the person was shown, not another one under the same Call-ID. Audio that still flows does not refuse it: the person
// was told that the release cuts it. The session that comes back is as it was just before the release, for the audit log.
func TestAReleaseIsOfTheSessionThatWasShown(t *testing.T) {
	was := session(9*time.Hour, 9*time.Hour, time.Hour)
	for name, c := range map[string]struct{ seen, says string }{
		"nothing shown":                  {"", "media sessions"},
		"not a mark":                     {"yesterday", "media sessions"},
		"another session, the same name": {SeenMark(ago(time.Minute)), "not the session"},
	} {
		l := newReleaseLab()
		l.f.calls["a"] = was
		if _, err := Release(context.Background(), l.f, l.listing, "a", ConfirmRelease, c.seen); err == nil || !strings.Contains(err.Error(), c.says) || len(l.f.deleted) != 0 {
			t.Errorf("%s: %v %v", name, err, l.f.deleted)
		}
	}
	// audio that flows, also begun between the first look and the release
	l := newReleaseLab()
	l.f.calls["a"] = was
	listing := func(ctx context.Context) (map[string]bool, error) {
		if l.looks > 0 {
			l.f.calls["a"] = session(9*time.Hour, 9*time.Hour, 0)
		}
		return l.listing(ctx)
	}
	s, err := Release(context.Background(), l.f, listing, "a", ConfirmRelease, seenOf(was))
	if err != nil || len(l.f.deleted) != 1 || !s.LastPacket.Equal(ago(0)) {
		t.Errorf("%v %v %s", err, l.f.deleted, s.LastPacket)
	}
}

// Two sessions of one Call-ID can be made within one second: the mark tells them apart by the microseconds the relay gives.
func TestASessionMadeInTheSameSecondHasAnotherMark(t *testing.T) {
	mark := func(us int64) string {
		s, err := parseSession(map[string]any{"created": int64(1700000000), "created_us": us, "tags": map[string]any{}})
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Unix(1700000000, us*1000); !s.Created.Equal(want) {
			t.Errorf("made at %v, want %v", s.Created, want)
		}
		return SeenMark(s.Created)
	}
	a, b := mark(10), mark(20)
	if a == b || !ValidSeen(a) || !ValidSeen(b) {
		t.Errorf("marks %q and %q", a, b)
	}
	for name, us := range map[string]any{"text": "soon", "negative": int64(-1), "a whole second": int64(1_000_000)} {
		if _, err := parseSession(map[string]any{"created": int64(1700000000), "created_us": us}); err == nil {
			t.Errorf("%s: a creation time that cannot be is read", name)
		}
	}
}
