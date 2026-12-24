// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// aRelay is a relay with sessions: its own, and the peer's.
type aRelay struct {
	mu           sync.Mutex
	own, foreign int
	ids          []string
	signal       map[string]int64
	made         map[string]int64 // when the session was made (4000 if it is not said)
	did          []string
	err          error
}

func (r *aRelay) CLI(_ context.Context, body string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return "", r.err
	}
	switch body {
	case "active":
		r.own, r.foreign = r.own+r.foreign, 0
	case "standby":
		r.own, r.foreign = 0, r.own+r.foreign
	case "list numsessions":
		return fmt.Sprintf("Current sessions own: %d\nCurrent sessions foreign: %d\n", r.own, r.foreign), nil
	default:
		return "", errors.New("unknown command")
	}
	r.did = append(r.did, body)
	return "Ok\n", nil
}

func (r *aRelay) List(context.Context) ([]string, error) { return slices.Clone(r.ids), r.err }

func (r *aRelay) Query(_ context.Context, id string) (relay.Session, error) {
	made := int64(4000)
	if v, ok := r.made[id]; ok {
		made = v
	}
	return relay.Session{Created: time.Unix(made, 0), LastSignal: time.Unix(r.signal[id], 0)}, nil
}

func (r *aRelay) Delete(_ context.Context, id string) error {
	r.did = append(r.did, "delete "+id)
	r.ids = slices.DeleteFunc(r.ids, func(s string) bool { return s == id })
	return nil
}

func (r *aRelay) took() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := strings.Join(r.did, ",")
	r.did = nil
	return s
}

func owner(r *aRelay) (*MediaOwner, *time.Time) {
	now := time.Unix(1000, 0)
	return &MediaOwner{CLI: r.CLI, Role: func() Role { return Standby }, Found: func(bool, string) {}, Logf: func(string, ...any) {}, Now: func() time.Time { return now }}, &now
}

func TestTheRelayFollowsTheRoleAndIsLeftAloneWhenItDoes(t *testing.T) {
	r := &aRelay{own: 2, foreign: 3}
	m, now := owner(r)
	for i, c := range []struct {
		role Role
		want string
	}{{Unknown, ""}, {Promoting, ""}, {Active, "active"}, {Active, ""}, {Promoting, ""}, {Standby, "standby"}, {Standby, ""}} {
		if err := m.settle(context.Background(), c.role); err != nil || r.took() != c.want {
			t.Errorf("%d: %v", i, err)
		}
	}
	// a database that came back gets all sessions, now and once more; a standby has nothing to tell
	m.Push()
	_ = m.settle(context.Background(), Standby)
	_ = m.settle(context.Background(), Active)
	if got := r.took(); got != "active" { // for the role, not for the push
		t.Errorf("%q", got)
	}
	m.Push()
	for i, c := range []struct {
		after time.Duration
		want  string
	}{{0, "active"}, {0, ""}, {PushAgain - time.Second, ""}, {time.Second, "active"}, {time.Hour, ""}} {
		*now = now.Add(c.after)
		if err := m.settle(context.Background(), Active); err != nil {
			t.Error(err)
		}
		if got := r.took(); got != c.want {
			t.Errorf("push %d: %q", i, got)
		}
	}
	// a push that fails is not forgotten
	m.Push()
	r.err = errors.New("no")
	if err := m.settle(context.Background(), Active); err == nil {
		t.Error("the error is lost")
	}
	r.err = nil
	if _ = m.settle(context.Background(), Active); r.took() != "active" {
		t.Error("the push was forgotten")
	}
}

func TestARelayThatDoesNotFollowIsAnAlarmAfterAWhileAndOneThatIsNotThereIsNone(t *testing.T) {
	m, now := owner(&aRelay{})
	ok, why := true, ""
	m.Found = func(o bool, w string) { ok, why = o, w }
	bad := errors.New("it said no")
	m.tell(Active, bad)
	*now = now.Add(mediaGrace - time.Second)
	if m.tell(Active, bad); !ok {
		t.Error("too soon")
	}
	*now = now.Add(time.Second)
	if m.tell(Active, bad); ok || !strings.Contains(why, "it said no") || !strings.Contains(why, "active") {
		t.Errorf("%v %q", ok, why)
	}
	if m.tell(Active, fmt.Errorf("dial: %w", syscall.ECONNREFUSED)); !ok {
		t.Error("no relay is the alarm of the relay")
	}
	m.tell(Active, bad)
	*now = now.Add(mediaGrace)
	if m.tell(Active, bad); ok {
		t.Error("not raised again")
	}
	if m.tell(Active, nil); !ok {
		t.Error("stays")
	}
}

func TestTheOwnerSeesAChangeOfRoleAtOnce(t *testing.T) {
	r := &aRelay{foreign: 4}
	m, _ := owner(r)
	m.Now = time.Now
	var mu sync.Mutex
	role := Standby
	m.Role = func() Role { mu.Lock(); defer mu.Unlock(); return role }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.Run(ctx) }()
	time.Sleep(3 * mediaLook)
	mu.Lock()
	role = Active
	mu.Unlock()
	start := time.Now()
	for r.took() != "active" {
		if time.Since(start) > 2*time.Second {
			t.Fatal("not taken over")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	m.GiveUp(context.Background())
	if got := r.took(); got != "standby" {
		t.Errorf("at the end: %q", got)
	}
}

// memDB is a session database with the commands that are used, one for all numbers of databases except that the list is kept apart by its name.
type memDB struct {
	mu   sync.Mutex
	keys map[string]string
	log  []string
}

func (d *memDB) reply(cmd []string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	bulk := func(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }
	switch cmd[0] {
	case "GET":
		if v, ok := d.keys[cmd[1]]; ok {
			return bulk(v)
		}
		return "$-1\r\n"
	case "SET":
		d.keys[cmd[1]] = cmd[2]
		d.log = append(d.log, "set "+cmd[1])
		return "+OK\r\n"
	case "DEL":
		_, ok := d.keys[cmd[1]]
		delete(d.keys, cmd[1])
		if ok {
			d.log = append(d.log, "del "+cmd[1])
			return ":1\r\n"
		}
		return ":0\r\n"
	case "SCAN":
		var ks []string
		for k := range d.keys {
			if !strings.HasPrefix(k, "osbc-") {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		out := "*2\r\n" + bulk("0") + "*" + strconv.Itoa(len(ks)) + "\r\n"
		for _, k := range ks {
			out += bulk(k)
		}
		return out
	case "EXEC":
		return "*1\r\n+OK\r\n"
	case "SELECT", "WATCH", "UNWATCH", "MULTI":
		return "+OK\r\n"
	}
	return "" // AUTH is the server's
}

func (d *memDB) did() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := strings.Join(d.log, ",")
	d.log = nil
	return s
}

type listRig struct {
	s                  *SessionSync
	r                  *aRelay
	own, peer          *memDB
	role               Role
	dialogs            map[string]bool
	dialogErr          error
	since, at          time.Time // since when the signalling service here runs, and of when its listing is
	kept               int
	missing, emergency int
	pushed, n          int
	compared           bool
	peer3              [3]int // what the standby reported: known, missing, emergency
	now                time.Time
}

func b2n(b bool) int {
	if b {
		return 1
	}
	return 0
}

func newListRig(t *testing.T) *listRig {
	g := &listRig{r: &aRelay{}, own: &memDB{keys: map[string]string{}}, peer: &memDB{keys: map[string]string{}}, role: Standby, now: time.Unix(5000, 0)}
	at := func(d *memDB) netip.AddrPort { return fakeDB(t, "pw", d.reply) }
	g.s = &SessionSync{Relay: g.r, Own: at(g.own), Peer: at(g.peer), Password: "pw", Role: func() Role { return g.role }, Push: func() { g.pushed++ },
		Dialogs: func() (KnownCalls, error) {
			at := g.at
			if at.IsZero() {
				at = g.now
			}
			return KnownCalls{IDs: g.dialogs, Since: g.since, At: at}, g.dialogErr
		}, Kept: func(n int) { g.kept = n }, Found: func(c bool, m, e int) { g.compared, g.missing, g.emergency = c, m, e },
		PeerFound: func(k bool, m, e int) { g.peer3 = [3]int{b2n(k), m, e} }, Logf: t.Logf, Now: func() time.Time { return g.now }}
	g.since = time.Unix(1000, 0)
	return g
}

// told is a round on the standby after the active node has listed these sessions. An id that begins with a tab is a dialog of the active node.
func (g *listRig) told(t *testing.T, ids ...string) {
	t.Helper()
	g.n++
	g.own.mu.Lock()
	g.own.keys[syncListKey] = strconv.Itoa(g.n) + " 1000 " + strconv.FormatInt(g.now.Unix(), 10) + "\n" + strings.Join(ids, "\n")
	g.own.mu.Unlock()
	g.round(t)
}

func (g *listRig) round(t *testing.T) {
	t.Helper()
	g.now = g.now.Add(syncEvery)
	if err := g.s.Round(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTheStandbyReleasesWhatTheActiveNodeDoesNotHaveAndOnlyAfterTwoLists(t *testing.T) {
	g := newListRig(t)
	g.r.ids = []string{"a", "left"}
	g.own.keys["a"], g.own.keys["text"] = "x", `created10:4000000000` // the text of an ended call, which the relay does not hold
	g.told(t, "a")
	g.round(t) // the same list again says nothing new
	if got := g.r.took() + g.own.did(); got != "" {
		t.Fatalf("after one list: %q", got)
	}
	g.told(t, "a")
	if got := g.r.took(); got != "delete left" {
		t.Errorf("%q", got)
	}
	if got := g.own.did(); got != "del text" {
		t.Errorf("%q", got)
	}
	if g.missing != 0 {
		t.Errorf("%d missing", g.missing)
	}
}

func TestASessionThatADialogHoldsOnEitherNodeIsNeverReleased(t *testing.T) {
	for name, c := range map[string]struct {
		here   map[string]bool
		listed []string
	}{"known here": {map[string]bool{"held": true}, nil}, "known to the active node only": {nil, []string{"\theld"}}} {
		g := newListRig(t)
		g.dialogs = c.here
		g.r.ids = []string{"held"}
		for range 3 {
			g.told(t, c.listed...)
		}
		g.own.keys["new"] = "text" // a call that is up cannot be loaded: that is no reason to end another
		for range 4 {
			g.told(t, append([]string{"new"}, c.listed...)...)
		}
		if got := g.r.took(); got != "" || g.missing != 1 || g.kept != 0 {
			t.Errorf("%s: %q %d %d", name, got, g.missing, g.kept)
		}
	}
}

// Without a dialog a session is released only when both signalling services have run since before it was made and have listed their calls since: the one that set the
// call up then holds its dialog if the call is up. In doubt the session stays, with its text, and is counted.
func TestASessionThatNothingProvesToBeEndedIsKeptOnTheStandby(t *testing.T) {
	for name, set := range map[string]func(g *listRig){
		"the listing here cannot be read":            func(g *listRig) { g.dialogErr = errors.New("stale") },
		"the service here started after it":          func(g *listRig) { g.since = time.Unix(4500, 0) },
		"it is not known since when it runs":         func(g *listRig) { g.since = time.Time{} },
		"it is newer than the listing here":          func(g *listRig) { g.at = time.Unix(3000, 0) },
		"the active node's service started after it": func(g *listRig) { g.r.made = map[string]int64{"x": 900, "y": 900}; g.since = time.Unix(10, 0) },
		"its age is not known":                       func(g *listRig) { g.r.made = map[string]int64{"x": 0, "y": 0} },
	} {
		g := newListRig(t)
		set(g)
		g.r.ids = []string{"x"}
		g.own.keys["y"] = `created10:3000000000`
		if name == "the active node's service started after it" {
			g.own.keys["y"] = `created9:900000000`
		}
		if name == "its age is not known" {
			g.own.keys["y"] = "text"
		}
		for range 3 {
			g.told(t)
		}
		if got := g.r.took() + g.own.did(); got != "" || g.kept != 2 {
			t.Errorf("%s: %q %d", name, got, g.kept)
		}
	}
}

func TestACallThatIsNotLoadedIsWrittenAgainAndCounted(t *testing.T) {
	g := newListRig(t)
	g.own.keys["plain"] = `{"label":"other"}`
	g.told(t, "plain")
	if g.missing != 0 {
		t.Fatal("a call that began a moment ago")
	}
	g.told(t, "plain")
	if got := g.own.did(); got != "set plain" || g.missing != 1 || g.emergency != 0 || g.own.keys["plain"] != `{"label":"other"}` {
		t.Errorf("%q %d %d", got, g.missing, g.emergency)
	}
	g.own.keys["sos"] = `{"label":"` + relay.EmergencyLabel + `"}`
	g.told(t, "plain", "sos", "never")
	g.told(t, "plain", "sos", "never")
	if g.missing != 3 || g.emergency != 2 {
		t.Errorf("%d %d", g.missing, g.emergency)
	}
	if g.peer.keys[syncWantKey] == "" {
		t.Error("the active node is not asked for the session that was never written here")
	}
	g.r.ids = []string{"plain", "sos", "never"}
	g.told(t, "plain", "sos", "never")
	if g.missing != 0 || g.emergency != 0 {
		t.Errorf("stays: %d %d", g.missing, g.emergency)
	}
}

func TestACallThatNeverLoadsIsTriedLessAndLessOftenAndTheAlarmStays(t *testing.T) {
	g := newListRig(t)
	g.own.keys["stuck"] = "x"
	g.told(t, "stuck")
	n := 0
	for i := range 120 { // ten minutes
		g.told(t, "stuck")
		if g.own.did() != "" {
			n++
		}
		if g.missing != 1 {
			t.Fatalf("round %d: %d missing", i, g.missing)
		}
	}
	if n != 14 {
		t.Errorf("tried %d times", n)
	}
	if g.peer.keys[syncWantKey] != "" {
		t.Error("the active node is asked to write what is here")
	}
}

func TestACallThatIsHeldInAnOldVersionIsMissing(t *testing.T) {
	g := newListRig(t)
	for i, text := range []string{"d4:jsond11:last_signal16:17981277623007513:tos1:0ee", `{"json":{"last_signal":"1798127762300751","tos":"0"}}`} {
		g.r.ids, g.r.signal = []string{"c", "d"}, map[string]int64{"c": 1798127761, "d": 1798127762}
		g.own.keys["c"], g.own.keys["d"] = text, text
		g.told(t, "c", "d")
		g.told(t, "c", "d")
		if got := g.own.did(); g.missing != 1 || got != "set c" {
			t.Errorf("%d: %d %q", i, g.missing, got)
		}
		g.r.signal["c"]++
		if g.told(t, "c", "d"); g.missing != 0 {
			t.Errorf("%d: stays", i)
		}
	}
}

func TestWhatWasMissingIsForgottenWhenNoListComesAndWhenTheRoleChanges(t *testing.T) {
	g := newListRig(t)
	g.own.keys["c"] = "x"
	g.told(t, "c")
	g.told(t, "c")
	if g.missing != 1 {
		t.Fatal(g.missing)
	}
	delete(g.own.keys, syncListKey)
	g.round(t)
	if g.missing != 1 {
		t.Error("too soon")
	}
	g.now = g.now.Add(syncStale)
	if g.round(t); g.missing != 0 {
		t.Error("stays for ever")
	}
	g.told(t, "c")
	g.told(t, "c")
	g.role = Active
	if g.round(t); g.missing != 0 {
		t.Error("an active node lacks nothing")
	}
}

func TestTheActiveNodeListsItsSessionsAndWritesAllAgainWhenAskedLessAndLessOften(t *testing.T) {
	g := newListRig(t)
	g.role = Active
	g.r.ids, g.r.own = []string{"a", "b"}, 2
	g.round(t)
	first := g.peer.keys[syncListKey]
	if !strings.HasSuffix(first, "\na\nb") || g.pushed != 0 {
		t.Fatalf("%q %d", first, g.pushed)
	}
	if g.round(t); g.peer.keys[syncListKey] == first {
		t.Error("two lists that cannot be told apart")
	}
	for i := range 720 { // an hour in which one session cannot be had
		g.own.keys[syncWantKey] = "1"
		if g.round(t); i == 2 && g.pushed != 1 {
			t.Errorf("pushed %d times in 15 s", g.pushed)
		}
	}
	if g.pushed < 5 || g.pushed > 11 {
		t.Errorf("pushed %d times in an hour", g.pushed)
	}
	g.now = g.now.Add(3 * syncPushMost)
	n := g.pushed
	for range 6 { // and quickly again after a quiet time
		g.own.keys[syncWantKey] = "1"
		g.round(t)
	}
	if g.pushed != n+2 {
		t.Errorf("pushed %d times", g.pushed-n)
	}
	// while some are still the peer's the list would not be the calls that are up here
	delete(g.peer.keys, syncListKey)
	g.r.foreign = 1
	if g.round(t); g.peer.keys[syncListKey] != "" {
		t.Error("listed before the sessions were taken over")
	}
	g.role = Promoting
	g.r.foreign = 0
	if g.round(t); g.peer.keys[syncListKey] != "" {
		t.Error("listed by a node that is not active")
	}
}

func TestAnAnswerOfTheDatabaseIsBounded(t *testing.T) {
	for _, bad := range []string{"$99999999999\r\n", "*99999999\r\n", "$-5\r\n", "x\r\n", "\r\n", ":z\r\n", "-WRONG\r\n"} {
		addr := fakeDB(t, "pw", func(cmd []string) string {
			if cmd[0] == "GET" {
				return bad
			}
			return ""
		})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		db, err := dialDB(ctx, addr, "pw")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := db.get("k"); err == nil {
			t.Errorf("%q was taken", bad)
		}
		db.close()
		cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := dialDB(ctx, fakeDB(t, "pw", nil), "secret"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("%v", err)
	}
}

// The relay of the active node deletes a session that it ended only in the database of the other node: the text in its own stays, and a node that is started again
// loads it, as a session that nothing can prove to be ended. The active node removes that text, once no dialog holds the call. Sessions are not touched.
func TestTheActiveNodeRemovesTheTextOfASessionThatItsRelayHasEnded(t *testing.T) {
	g := newListRig(t)
	g.role = Active
	made := `created10:4000000000` // made while the signalling service ran
	g.own.keys["a"], g.own.keys["ended"], g.own.keys["never"] = made, made, made
	g.own.keys["old"] = `created9:900000000` // made before it started: it would not hold a dialog of it
	g.r.ids = []string{"old"}
	g.r.ids, g.r.own = []string{"a", "ended", "old"}, 3
	g.round(t)
	g.r.ids, g.dialogs = []string{"a"}, map[string]bool{"ended": true} // its dialog is listed a moment longer
	g.round(t)
	g.dialogErr = errors.New("stale")
	g.round(t)
	if got := g.own.did(); got != "" {
		t.Fatalf("%q", got)
	}
	g.dialogs, g.dialogErr = nil, nil
	g.round(t)
	if got := g.own.did(); got != "del ended" || g.r.took() != "" {
		t.Errorf("%q", got)
	}
	// a session that was not seen in the relay is not judged, nor any after a relay holds sessions of the other node again
	g.r.ids = []string{"a"}
	g.r.foreign = 1
	g.round(t)
	g.r.foreign, g.r.ids = 0, nil
	g.round(t)
	if got := g.own.did(); got != "" {
		t.Errorf("%q", got)
	}
}
