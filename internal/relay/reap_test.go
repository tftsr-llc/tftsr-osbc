// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

type fakeRelay struct {
	calls   map[string]Session
	deleted []string
	listErr error
	delErr  map[string]error
}

func (f *fakeRelay) List(context.Context) ([]string, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []string
	for id := range f.calls {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeRelay) Query(_ context.Context, id string) (Session, error) {
	s, ok := f.calls[id]
	if !ok {
		return Session{}, errors.New("Unknown call-id")
	}
	return s, nil
}

func (f *fakeRelay) Delete(_ context.Context, id string) error {
	if err := f.delErr[id]; err != nil {
		return err
	}
	f.deleted = append(f.deleted, id)
	delete(f.calls, id)
	return nil
}

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) time.Time { return now.Add(-d) }

func session(created, signal, packet time.Duration) Session {
	return Session{Created: ago(created), LastSignal: ago(signal), LastPacket: ago(packet)}
}

func opts(f *fakeRelay, dialogs map[string]bool, derr error) Options {
	return Options{Relay: f, Dialogs: func(context.Context) (map[string]bool, error) { return dialogs, derr }, Now: func() time.Time { return now }, Idle: time.Hour, MaxDeletes: 100}
}

func TestASessionWithADialogIsNeverReapedHoweverIdle(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{"live": session(10*time.Hour, 10*time.Hour, 10*time.Hour)}}
	r, err := Reap(context.Background(), opts(f, map[string]bool{"live": true}, nil))
	if err != nil || len(f.deleted) != 0 || r.Orphans != 0 {
		t.Fatalf("%v %+v %v", err, r, f.deleted)
	}
}

func TestAnOrphanThatHasBeenIdleLongEnoughIsDeletedAndOneWithRecentMediaOrSignallingIsNot(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{
		"dead":       session(5*time.Hour, 5*time.Hour, 3*time.Hour),
		"talking":    session(5*time.Hour, 5*time.Hour, time.Minute),   // a call whose dialog was lost in a restart: its audio runs
		"signalling": session(5*time.Hour, 2*time.Minute, 5*time.Hour), // a re-INVITE a moment ago
		"new":        session(time.Minute, time.Minute, time.Minute),   // a call that started after the dialogs were listed
		"never":      session(3*time.Hour, 3*time.Hour, 3*time.Hour),   // no packet ever
	}}
	r, err := Reap(context.Background(), opts(f, map[string]bool{}, nil))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(f.deleted)
	if len(f.deleted) != 2 || f.deleted[0] != "dead" || f.deleted[1] != "never" {
		t.Fatalf("deleted %v", f.deleted)
	}
	if r.Listed != 5 || r.Orphans != 5 || r.Deleted != 2 || r.Active != 3 {
		t.Errorf("%+v", r)
	}
}

func TestTheTableOfTheRelaySaysWhichSessionsHaveEnded(t *testing.T) {
	out := map[string]bool{}
	const row = "ID: %60s | del:%s | creat:  1798100259 | prx:127.0.0.1:34030 | redis:-1 | frgn:n | rec:n\n"
	hostile := "x | del:y | creat"
	if !parseSessions(fmt.Sprintf(row, "a@probe", "y")+fmt.Sprintf(row, "b@probe", "n")+fmt.Sprintf(row, hostile, "n")+"\n", out) || len(out) != 3 || !out["a@probe"] || out["b@probe"] || out[hostile] {
		t.Errorf("%v", out)
	}
	for _, bad := range []string{"", "\n", "No sessions\n", "ID: a\n", "ID: a | del:", "ID: a | del:?\n"} {
		if parseSessions(bad, map[string]bool{}) {
			t.Errorf("%q was taken for the table", bad)
		}
	}
}

func TestNothingIsReapedWhenTheDialogsCannotBeListed(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{"a": session(9*time.Hour, 9*time.Hour, 9*time.Hour)}}
	if _, err := Reap(context.Background(), opts(f, nil, errors.New("kamcmd: connection refused"))); err == nil {
		t.Fatal("the dialogs could not be listed and every session looked like an orphan")
	}
	if len(f.deleted) != 0 {
		t.Fatalf("deleted %v", f.deleted)
	}
}

func TestNothingIsReapedWhenTheRelayCannotBeListedOrAQueryFails(t *testing.T) {
	f := &fakeRelay{listErr: errors.New("timeout")}
	if _, err := Reap(context.Background(), opts(f, map[string]bool{}, nil)); err == nil {
		t.Fatal("a relay that did not answer was taken for an empty one")
	}
	// a session that is gone by the time it is asked about is not an error; one that cannot be asked about is left alone
	f2 := &fakeRelay{calls: map[string]Session{"a": session(9*time.Hour, 9*time.Hour, 9*time.Hour)}}
	o := opts(f2, map[string]bool{}, nil)
	o.Relay = &queryFails{fakeRelay: f2}
	if r, err := Reap(context.Background(), o); err != nil || len(f2.deleted) != 0 || r.Skipped != 1 {
		t.Fatalf("%v %+v %v", err, r, f2.deleted)
	}
}

type queryFails struct{ *fakeRelay }

func (q *queryFails) Query(context.Context, string) (Session, error) {
	return Session{}, errors.New("timeout")
}

func TestAtMostTheLimitIsDeletedInOneRun(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{}}
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		f.calls[id] = session(9*time.Hour, 9*time.Hour, 9*time.Hour)
	}
	o := opts(f, map[string]bool{}, nil)
	o.MaxDeletes = 3
	r, err := Reap(context.Background(), o)
	if err != nil || len(f.deleted) != 3 || r.Deleted != 3 || r.Orphans != 5 {
		t.Fatalf("%v %+v %v", err, r, f.deleted)
	}
}

func TestAFailedDeleteIsCountedAndTheRunGoesOn(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{"a": session(9*time.Hour, 9*time.Hour, 9*time.Hour), "b": session(9*time.Hour, 9*time.Hour, 9*time.Hour)}, delErr: map[string]error{"a": errors.New("busy")}}
	r, err := Reap(context.Background(), opts(f, map[string]bool{}, nil))
	if err != nil || r.Deleted != 1 || r.Failed != 1 || len(f.deleted) != 1 || f.deleted[0] != "b" {
		t.Fatalf("%v %+v %v", err, r, f.deleted)
	}
}

func TestTheIdleTimeIsHeldAgainstClockSkewAndAFutureTimestamp(t *testing.T) {
	// a relay clock ahead of ours must not make a fresh session look old, and a session with no time at all is not known to be old either
	f := &fakeRelay{calls: map[string]Session{"ahead": {Created: now.Add(time.Hour), LastSignal: now.Add(time.Hour), LastPacket: now.Add(time.Hour)}, "zero": {}}}
	if _, err := Reap(context.Background(), opts(f, map[string]bool{}, nil)); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 0 {
		t.Fatalf("deleted %v", f.deleted)
	}
}

func TestParseSessionReadsTheTimesOfAQueryAnswer(t *testing.T) {
	answer := map[string]any{
		"created": int64(1000), "last signal": int64(1500),
		"tags": map[string]any{"ft": map[string]any{"medias": []any{map[string]any{"streams": []any{
			map[string]any{"last packet": int64(1200), "last user packet": int64(1900), "last kernel packet": int64(0)},
			map[string]any{"last packet": int64(1100)},
		}}}}},
	}
	s, err := parseSession(answer)
	if err != nil {
		t.Fatal(err)
	}
	if s.Created.Unix() != 1000 || s.LastSignal.Unix() != 1500 || s.LastPacket.Unix() != 1900 {
		t.Errorf("%+v", s)
	}
	if _, err := parseSession(map[string]any{"created": "x"}); err == nil {
		t.Error("a created time that is not a number was taken")
	}
}

func TestPortsInUseAreCountedFromTheKernelsTablesInTheRangeOnly(t *testing.T) {
	dir := t.TempDir()
	udp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 7018: 0100007F:753C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1 2 0 0
 7019: 0100007F:753D 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2 2 0 0
 7020: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3 2 0 0
 7021: 0100007F:753C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4 2 0 0
`
	udp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
 8000: 00000000000000000000000001000000:753E 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5 2 0 0
 8001: 00000000000000000000000001000000:9C40 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 6 2 0 0
`
	p4, p6 := filepath.Join(dir, "udp"), filepath.Join(dir, "udp6")
	if err := os.WriteFile(p4, []byte(udp), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p6, []byte(udp6), 0o600); err != nil {
		t.Fatal(err)
	}
	// 0x753C=30012, 0x753D=30013, 0x753E=30014 are in 30000-39999; 0x0035=53 and 0x9C40=40000 are not; 30012 is bound twice (two addresses)
	u, err := PortsInUse([]string{p4, p6}, 30000, 39999)
	if err != nil {
		t.Fatal(err)
	}
	if u.Used != 2 || u.Total != 10000 { // 30012 and 30013 on 127.0.0.1; the one on the IPv6 address is another pool
		t.Errorf("%+v", u)
	}
	if u.Percent() != 0 {
		t.Errorf("%d", u.Percent())
	}
	if _, err := PortsInUse([]string{filepath.Join(dir, "nope")}, 1, 2); err == nil {
		t.Error("a table that cannot be read was taken for an empty one")
	}
	if _, err := PortsInUse(nil, 5, 1); err == nil {
		t.Error("an empty range was accepted")
	}
}

func TestThePortRangeIsReadFromTheRelaysConfiguration(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rtpengine.conf")
	if err := os.WriteFile(p, []byte("[rtpengine]\ntable = -1\n# port-min = 1\nport-min = 30000\nport-max=39999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lo, hi, err := PortRange(p)
	if err != nil || lo != 30000 || hi != 39999 {
		t.Fatalf("%d %d %v", lo, hi, err)
	}
	if err := os.WriteFile(p, []byte("[rtpengine]\ntable = -1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if lo, hi, err = PortRange(p); err != nil || lo != 30000 || hi != 40000 {
		t.Errorf("the relay's own default range is 30000 to 40000: %d %d %v", lo, hi, err)
	}
}

func TestAQueryAnswerWithNoTimesIsNeverTakenForAnOldSession(t *testing.T) {
	// a relay that names its fields differently, or a call with no tags: no time is not "a long time ago"
	if _, err := parseSession(map[string]any{"result": "ok"}); err == nil {
		t.Fatal("an answer with no creation time was accepted")
	}
	f := &fakeRelay{calls: map[string]Session{"x": {}}}
	r, err := Reap(context.Background(), opts(f, map[string]bool{}, nil))
	if err != nil || len(f.deleted) != 0 || r.Skipped != 1 {
		t.Fatalf("%v %+v %v", err, r, f.deleted)
	}
}

func TestASessionOfAnEmergencyCallIsNeverReleased(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{
		"911":   {Created: ago(30 * time.Hour), LastSignal: ago(30 * time.Hour), LastPacket: ago(30 * time.Hour), Emergency: true},
		"other": session(30*time.Hour, 30*time.Hour, 30*time.Hour),
	}}
	r, err := Reap(context.Background(), opts(f, map[string]bool{}, nil))
	if err != nil || len(f.deleted) != 1 || f.deleted[0] != "other" || r.Protected != 1 {
		t.Fatalf("%v %+v %v: the relay's own timeouts end an orphaned emergency call, never this", err, r, f.deleted)
	}
}

func TestASessionThatWokeUpBetweenTheQueryAndTheDeleteIsKept(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{"a": session(9*time.Hour, 9*time.Hour, 9*time.Hour)}}
	q := &wakes{fakeRelay: f}
	o := opts(f, map[string]bool{}, nil)
	o.Relay = q
	r, err := Reap(context.Background(), o)
	if err != nil || len(f.deleted) != 0 || r.Active != 1 {
		t.Fatalf("%v %+v %v", err, r, f.deleted)
	}
}

// wakes answers the first query with an idle session and every later one with a session that has just seen a packet.
type wakes struct {
	*fakeRelay
	n int
}

func (w *wakes) Query(ctx context.Context, id string) (Session, error) {
	w.n++
	if w.n == 1 {
		return w.fakeRelay.Query(ctx, id)
	}
	return Session{Created: ago(9 * time.Hour), LastSignal: ago(9 * time.Hour), LastPacket: ago(time.Second)}, nil
}

func TestTheUsageIsTheMostUsedAddressNotTheSumOfThemAll(t *testing.T) {
	dir := t.TempDir()
	// two addresses, each with 3 of the 10 ports of the range bound, 2 of them the same ports: the relay keeps a pool for each address
	udp := "  sl  local_address rem_address\n" +
		" 1: 0100007F:7530 00000000:0000 07\n 2: 0100007F:7531 00000000:0000 07\n 3: 0100007F:7532 00000000:0000 07\n" +
		" 4: 0200007F:7530 00000000:0000 07\n 5: 0200007F:7531 00000000:0000 07\n 6: 0200007F:7535 00000000:0000 07\n"
	p := filepath.Join(dir, "udp")
	if err := os.WriteFile(p, []byte(udp), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := PortsInUse([]string{p}, 0x7530, 0x7539)
	if err != nil {
		t.Fatal(err)
	}
	if u.Used != 3 || u.Total != 10 {
		t.Errorf("%+v: each address has its own pool, and the use is that of the fullest", u)
	}
}

func TestOnlyTheRelaysOwnSectionOfItsConfigurationCounts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rtpengine.conf")
	if err := os.WriteFile(p, []byte("[rtpengine]\nport-min = 30000\nport-max = 39999\nlisten-tcp-ng = 127.0.0.1:2223\n[other]\nport-min = 1\nlisten-tcp-ng = 10.0.0.1:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if lo, hi, err := PortRange(p); err != nil || lo != 30000 || hi != 39999 {
		t.Errorf("%d %d %v", lo, hi, err)
	}
	if got, err := ListenTCPNG(p); err != nil || got != "127.0.0.1:2223" {
		t.Errorf("%q %v", got, err)
	}
	if err := os.WriteFile(p, []byte("[rtpengine]\nlisten-ng = 127.0.0.1:2223\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenTCPNG(p); err == nil {
		t.Error("a relay with no TCP control port gave an address")
	}
}

func TestTheLabelOfAnEmergencyCallIsReadFromTheQueryAnswer(t *testing.T) {
	ans := map[string]any{"created": int64(1000), "tags": map[string]any{
		"a": map[string]any{"label": "x"}, "b": map[string]any{"label": EmergencyLabel},
	}}
	s, err := parseSession(ans)
	if err != nil || !s.Emergency {
		t.Fatalf("%v %+v", err, s)
	}
	ans["tags"] = map[string]any{"a": map[string]any{"label": "x"}}
	if s, _ := parseSession(ans); s.Emergency {
		t.Error("a call with another label is not an emergency call")
	}
}

func TestASessionWhoseTimesDoNotAgreeWithItsCreationIsNotKnownToBeIdle(t *testing.T) {
	// a packet time long before the creation: a relay whose times are in another unit or on another clock must not make a live call look idle
	f := &fakeRelay{calls: map[string]Session{
		"skewed": {Created: ago(5 * time.Hour), LastSignal: ago(5 * time.Hour), LastPacket: time.Unix(5, 0)},
		"future": {Created: now.Add(3 * time.Hour), LastSignal: now.Add(3 * time.Hour), LastPacket: now.Add(3 * time.Hour)},
		"fine":   session(5*time.Hour, 5*time.Hour, 5*time.Hour),
	}}
	r, err := Reap(context.Background(), opts(f, map[string]bool{}, nil))
	if err != nil || len(f.deleted) != 1 || f.deleted[0] != "fine" || r.Skipped != 2 {
		t.Fatalf("%v %+v %v", err, r, f.deleted)
	}
}

// flaky answers the first query of each call with an error, as a relay that drops a connection now and then does.
type flaky struct {
	*fakeRelay
	seen map[string]int
}

func (f *flaky) Query(ctx context.Context, id string) (Session, error) {
	f.seen[id]++
	if f.seen[id] == 1 {
		return Session{}, errors.New("relay: no answer from the relay: EOF")
	}
	return f.fakeRelay.Query(ctx, id)
}

func TestAQueryThatTheRelayDropsIsAskedAgainOnceBeforeASessionIsSkipped(t *testing.T) {
	f := &fakeRelay{calls: map[string]Session{"a": session(9*time.Hour, 9*time.Hour, time.Minute), "b": session(9*time.Hour, 9*time.Hour, 9*time.Hour)}}
	o := opts(f, map[string]bool{}, nil)
	o.Relay = &flaky{fakeRelay: f, seen: map[string]int{}}
	r, err := Reap(context.Background(), o)
	if err != nil || r.Skipped != 0 || r.Active != 1 || r.Deleted != 1 {
		t.Fatalf("%v %+v %v", err, r, f.deleted)
	}
	// a relay that does not answer at all is still not taken for an empty one: the session is skipped, with the reason
	o.Relay = &queryFails{fakeRelay: f}
	r, err = Reap(context.Background(), o)
	if err != nil || r.Skipped != 1 || !strings.Contains(r.FirstSkip, "timeout") {
		t.Fatalf("%v %+v", err, r)
	}
}
