// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// a save as Kamailio 6.1.5 writes it (measured): two calls, with escapes and empty variables
const savedDialogs = `id(int,auto) hash_entry(int) hash_id(int) callid(string) from_uri(string) from_tag(string) to_uri(string) to_tag(string) caller_cseq(string) callee_cseq(string) caller_route_set(string,null) callee_route_set(string,null) caller_contact(string) callee_contact(string) caller_sock(string) callee_sock(string) state(int) start_time(int) timeout(int) sflags(int) iflags(int) toroute_name(string,null) req_uri(string) xdata(string,null)
9:3472:7379:kstay@probe:sip\:caller@172.17.0.5:fkstay:sip\:callee@172.17.0.5:ttkstay:1:0:::sip\:caller@172.17.0.5\:5070:sip\:trunk@172.17.0.5\:5080:udp\:172.17.0.5\:5060:udp\:172.17.0.5\:5060:4:1798084406:2113444500:0:0::sip\:15551234567@172.17.0.5\:5080:{"profiles"\:[{"name"\:"licensed","puid"\:"dlgp-6b2c9736-52-1"}]}
8:3177:12080:ktbye@probe:sip\:caller@172.17.0.5:fktbye:sip\:callee@172.17.0.5:ttktbye:1:0:::sip\:caller@172.17.0.5\:5070:sip\:trunk@172.17.0.5\:5080:udp\:172.17.0.5\:5060:udp\:172.17.0.5\:5060:4:1798084405:2113444500:0:0::sip\:15551234567@172.17.0.5\:5080:{"profiles"\:[{"name"\:"licensed","puid"\:"dlgp-6b2c9735-5e-1"}]}
`

func savedVars(trunk string) string {
	b := "id(int,auto) hash_entry(int) hash_id(int) dialog_key(string) dialog_value(string,null)\n"
	n := 1
	for _, at := range []string{"3472:7379", "3177:12080"} {
		for _, kv := range []string{"ckey:0123" + at[:4], "init_cseq:1", `to_trunk:sip\:172.17.0.5\:5080;transport=udp`, `to_caller:sip\:172.17.0.5\:5070`, "caller_ip:172.17.0.5", "trunk_id:" + trunk, "smode:", "media:1", `a_sdp:v=0\r\no=- 1\r\n`, "answered:1"} {
			b += fmt.Sprintf("%d:%s:%s\n", n, at, kv)
			n++
		}
	}
	return b
}

const copied = `{"h_entry":3472,"h_id":6037,"ref":2,"call_id":"kstay@probe","from_uri":"sip:caller@172.17.0.4","to_uri":"sip:callee@172.17.0.4","state":4,"start_ts":1798084336,"init_ts":1798084336,"end_ts":0,"timeout":1798127537,"lifetime":43200,"dflags":643,"sflags":0,"iflags":64,"caller":{"tag":"fkstay","contact":"sip:caller@172.17.0.4:5070","cseq":"1","route_set":"","socket":"udp:172.17.0.4:5060"},"callee":{"tag":"ttkstay","contact":"sip:trunk@172.17.0.4:5080","cseq":"0","route_set":"","socket":"udp:172.17.0.4:5060"},"profiles":{"licensed":""},"variables":{"media":"1","answered":"1","smode":"","trunk_id":"carrier-a","caller_ip":"172.17.0.4","to_caller":"sip:172.17.0.4:5070","to_trunk":"sip:172.17.0.4:5080;transport=udp","init_cseq":"1","ckey":"f41c61990d215ac96017bbb71f86075f"}}
`

var t0 = time.Unix(1798084500, 0)

type fixture struct {
	t *testing.T
	Store
	now      time.Time
	clock    time.Duration // how far the clock of the day was set since
	sessions []string
	relayErr error
	relayUp  time.Duration // how long the relay runs
	upErr    error
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, now: t0, relayUp: 100 * time.Hour}
	f.Store = Store{Dir: t.TempDir(), Empty: t.TempDir(), Script: "a", Now: func() time.Time { return f.now.Add(f.clock) }, Up: func() time.Duration { return f.now.Sub(t0) + time.Hour }}
	f.Sessions = func(context.Context) ([]string, error) { return f.sessions, f.relayErr }
	f.RelayUp = func(context.Context) (time.Duration, error) { return f.relayUp, errors.Join(f.upErr, f.relayErr) }
	for n, b := range EmptyTables() {
		if err := os.WriteFile(filepath.Join(f.Empty, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *fixture) put(name, content string, age time.Duration) {
	f.t.Helper()
	p := filepath.Join(f.Dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chtimes(p, f.now.Add(-age), f.now.Add(-age)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) save(age time.Duration) {
	f.put("dialog", savedDialogs, age)
	f.put("dialog_vars", savedVars("carrier-a"), age)
}

// saveNothing is what the service writes when it ends without a call that is up.
func (f *fixture) saveNothing() {
	f.put("dialog", strings.SplitAfter(savedDialogs, "\n")[0], 0)
	f.put("dialog_vars", strings.SplitAfter(savedVars("a"), "\n")[0], 0)
}

func (f *fixture) get(name string) string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.Dir, name)) //nolint:gosec // the folder of the test
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

var plan = Plan{Licensed: "licensed", Relay: "127.0.0.1:2223"}

func (f *fixture) restore(p Plan, standby bool, calls int, from string, problem bool) Result {
	f.t.Helper()
	r, err := f.Restore(f.t.Context(), p, standby)
	if err != nil {
		f.t.Fatal(err)
	}
	// what this writes is as new as the clock of the test
	for _, n := range f.names() {
		if n != fileCopy && n != fileLock {
			_ = os.Chtimes(filepath.Join(f.Dir, n), f.now, f.now)
		}
	}
	if r.Calls != calls || r.From != from || (r.Problem != "") != problem {
		f.t.Fatalf("%+v; want %d calls from %s, a problem: %v", r, calls, from, problem)
	}
	for _, n := range append(p.Tables(), "version", "dialog", "dialog_vars") {
		if t, err := parseTable([]byte(f.get(n))); err != nil || t.bad > 0 || t.cut {
			f.t.Fatalf("%s is no whole table: %v", n, err)
		}
	}
	if got := strings.Count(f.get("dialog"), "\n") - 1; got != calls {
		f.t.Fatalf("%d calls in the table, want %d", got, calls)
	}
	if got := strings.Count(f.get("calls"), ":"+slotRestored+":"); got != calls {
		f.t.Fatalf("%d slots, want %d", got, calls)
	}
	return r
}

func TestTheHashIsTheOneOfTheSignallingService(t *testing.T) {
	// measured
	for id, want := range map[string]int{"kstay@probe": 3472, "ktbye@probe": 3177, "ktinv@probe": 2963, "kcupd@probe": 2871, "kcbye@probe": 2702} {
		if got := coreHash(id, hashSize); got != want {
			t.Errorf("%s: %d, want %d", id, got, want)
		}
	}
}

func TestASaveComesBack(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	r := f.restore(plan, false, 2, FromSave, false)
	if r.LeftOut != 0 {
		t.Fatalf("%+v", r)
	}
	d, v := f.get("dialog"), f.get("dialog_vars")
	for _, want := range []string{`:3472:7379:kstay@probe:sip\:caller@172.17.0.5:fkstay:`, `:4:1798084406:2113444500:0:0::sip\:15551234567@172.17.0.5\:5080:`, `"name"\:"licensed"`} {
		if !strings.Contains(d, want) {
			t.Errorf("the call lacks %q:\n%s", want, d)
		}
	}
	// an empty variable is written as one that is empty, not as one that has no value: Kamailio does not start on that, or drops it
	for _, want := range []string{`:3472:7379:smode:\0` + "\n", `:3472:7379:to_trunk:sip\:172.17.0.5\:5080;transport=udp` + "\n"} {
		if !strings.Contains(v, want) {
			t.Errorf("the variables lack %q:\n%s", want, v)
		}
	}
}

func TestTheSameStateIsNotReadTwice(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	f.restore(plan, false, 2, FromSave, false)
	if err := f.Confirm(f.Started()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.get("dialog")+f.get("dialog_vars")+f.get("calls"), "probe") || strings.Contains(f.get("calls"), "restored") {
		t.Fatal("the data of the calls is still there after they were read")
	}
	// killed later: nothing was written
	f.now = f.now.Add(10 * time.Second)
	f.restore(plan, false, 0, FromNothing, false)
}

func TestAnOldSaveIsNotUsed(t *testing.T) {
	f := newFixture(t)
	f.save(MaxAge + time.Second)
	f.put("copy", copied, MaxAge+3*time.Second)
	f.sessions = []string{"kstay@probe"}
	if r := f.restore(plan, false, 0, FromNothing, true); r.LeftOut != 2 {
		t.Fatalf("%+v", r)
	}
	// a clock that is set does not make it old, and the time the service was down is the one its unit noted
	f = newFixture(t)
	f.save(0)
	if err := f.Ended(); err != nil {
		t.Fatal(err)
	}
	f.clock = -9 * time.Hour
	f.now = f.now.Add(MaxAge - time.Second)
	f.restore(plan, false, 2, FromSave, false)
	f = newFixture(t)
	f.save(0)
	if err := f.Ended(); err != nil {
		t.Fatal(err)
	}
	f.now, f.clock = f.now.Add(MaxAge+time.Second), -MaxAge
	f.restore(plan, false, 0, FromNothing, true)
}

func TestACallThatHasEndedIsNoGhost(t *testing.T) {
	for name, stop := range map[string]func(*fixture){"clean": (*fixture).saveNothing, "killed": func(*fixture) {}} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.saveNothing()
			f.restore(plan, false, 0, FromNothing, false)
			if err := f.Confirm(f.Started()); err != nil {
				t.Fatal(err)
			}
			f.now = f.now.Add(time.Hour)
			f.put("copy", marked(copied), 2*time.Second)
			stop(f)
			r := f.restore(plan, false, 0, FromNothing, false)
			if want := map[string]int{"clean": 0, "killed": 1}[name]; r.Ended != want {
				t.Fatalf("%+v", r)
			}
		})
	}
	// after a clean end nothing is looked for in the copy
	f := newFixture(t)
	f.save(0)
	f.put("copy", strings.ReplaceAll(copied, "kstay", "kother"), time.Second)
	f.sessions = []string{"kother@probe"}
	f.restore(plan, false, 2, FromSave, false)
}

// The relay lists the session of a call for some seconds after its end, and nothing tells it from one that goes on. The call comes back, and is ended when its session has gone.
func TestACallInDoubtIsLookedAtAgain(t *testing.T) {
	f := newFixture(t)
	f.put("copy", copied, 2*time.Second)
	f.sessions = []string{"kstay@probe"}
	f.restore(plan, false, 1, FromCopy, false)
	id := f.Started()
	if err := f.Confirm(id); err != nil {
		t.Fatal(err)
	}
	var ended []int64
	look := func(waits time.Duration) int {
		t.Helper()
		ended = nil
		var slept time.Duration
		n, _, err := f.Look(t.Context(), id, appendTo(copied), func(_ int, id int64) error { ended = append(ended, id); return nil }, func(d time.Duration) { slept += d; f.now = f.now.Add(d) })
		if err != nil || slept != waits {
			t.Fatalf("%v, slept %v", err, slept)
		}
		return n
	}
	again := f.get(fileState)
	if n := look(deletedFor); n != 0 || len(ended) != 0 {
		t.Errorf("ended %v", ended)
	}
	if len(f.state().Doubt) != 0 {
		t.Error("a call that goes on stays in doubt")
	}
	f.put(fileState, again, 0)
	f.sessions = nil
	if n := look(0); n != 1 || !slices.Equal(ended, []int64{6037}) {
		t.Errorf("%d ended: %v", n, ended)
	}
	f.put(fileState, again, 0)
	f.relayErr = errors.New("no")
	if n, _, err := f.Look(t.Context(), id, appendTo(copied), nil, nil); n != 0 || err == nil || len(f.state().Doubt) != 1 {
		t.Error("a relay that does not answer ended a call")
	}
	if n, _, err := f.Look(t.Context(), "another", nil, nil, nil); n != 0 || err != nil {
		t.Error("the calls of another start were looked at")
	}
}

// appendTo writes a listing as the service does: behind what is in the file.
func appendTo(listing string) func(string) error {
	return func(p string) error {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // the test's own file
		if err != nil {
			return err
		}
		_, err = f.WriteString(listing)
		return errors.Join(err, f.Close())
	}
}

func TestACopyBringsBackOnlyWhatTheRelayStillHolds(t *testing.T) {
	other := strings.NewReplacer("kstay@probe", "kcbye@probe", "3472", "2702").Replace(copied)
	ringing := strings.NewReplacer("kstay@probe", "ktbye@probe", "3472", "3177", `"state":4`, `"state":2`).Replace(copied)
	f := newFixture(t)
	f.put("copy", marked(copied+other)+ringing, 4*time.Second)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	if r := f.restore(plan, false, 1, FromCopy, false); r.Ended != 1 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(f.get("dialog"), "kstay@probe") {
		t.Fatal("the wrong call came back")
	}
	for name, change := range map[string]func(*fixture, *Plan){
		"the relay is on another host": func(_ *fixture, p *Plan) { p.Relay = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f, p := newFixture(t), plan
			f.put("copy", copied, 4*time.Second)
			f.sessions = []string{"kstay@probe"}
			change(f, &p)
			f.restore(p, false, 0, FromNothing, true)
		})
	}
	t.Run("too old", func(t *testing.T) {
		f := newFixture(t)
		f.put("copy", copied, MaxAge+time.Second)
		f.sessions = []string{"kstay@probe"}
		if r := f.restore(plan, false, 0, FromNothing, true); r.LeftOut != 1 {
			t.Errorf("%+v", r)
		}
	})
}

func TestAStandbyTakesNothingOfItsOwn(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	f.put("copy", copied, time.Second)
	f.sessions = []string{"kstay@probe"}
	f.restore(plan, true, 0, FromPeer, false)
}

func TestASaveThatIsNotWholeIsFilledFromTheCopy(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	f.put("dialog", strings.SplitAfter(savedDialogs, "\n")[0]+savedDialogs[strings.Index(savedDialogs, "8:3177"):len(savedDialogs)-40], time.Second)
	f.put("copy", copied, 4*time.Second)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.restore(plan, false, 1, FromCopy, true)
	if !strings.Contains(f.get("dialog"), "kstay@probe") {
		t.Fatal("the call of the copy is missing")
	}
	// a call that is in both is there once, and the one that lost its variables comes from the copy
	f = newFixture(t)
	f.save(time.Second)
	f.put("dialog_vars", savedVars("carrier-a")[:len(savedVars("carrier-a"))-150], time.Second)
	f.put("copy", copied+strings.NewReplacer("kstay@probe", "ktbye@probe", "3472", "3177").Replace(copied), 4*time.Second)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.restore(plan, false, 2, FromBoth, true)
}

// Whatever is in the directory, every table is there and whole, and nothing is read that would keep the service from starting.
func TestDamagedStateIsSetAside(t *testing.T) {
	long := strings.Repeat("x", maxField+1)
	for name, c := range map[string]struct{ dialogs, vars string }{
		"no table":           {"\x00\x01garbage", "x"},
		"empty":              {"", ""},
		"zeroes":             {strings.Repeat("\x00", 4096), strings.Repeat("\x00", 4096)},
		"no variables":       {savedDialogs, ""},
		"a column is gone":   {strings.Replace(savedDialogs, " to_tag(string)", "", 1), savedVars("carrier-a")},
		"wrong entries":      {strings.NewReplacer(":3472:", ":3473:", ":3177:", ":9999:").Replace(savedDialogs), strings.NewReplacer(":3472:", ":3473:", ":3177:", ":9999:").Replace(savedVars("a"))},
		"no number":          {strings.NewReplacer(":1798084406:", ":x:", ":1798084405:", ":x:").Replace(savedDialogs), savedVars("a")},
		"far too long":       {strings.ReplaceAll(savedDialogs, "fkstay", long), savedVars("a")[:0]},
		"a line in a header": {strings.NewReplacer("fkstay", `fk\r\nstay`, "fktbye", `fk\0`).Replace(savedDialogs), savedVars("a")},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.put("dialog", c.dialogs, time.Second)
			f.put("dialog_vars", c.vars, time.Second)
			r, err := f.Restore(t.Context(), plan, false)
			if err != nil || r.Calls != 0 {
				t.Fatalf("%+v %v", r, err)
			}
			if r.Problem == "" {
				t.Fatalf("%+v", r)
			}
			f.restore(plan, false, 0, FromNothing, false)
		})
	}
	t.Run("links and folders", func(t *testing.T) {
		f := newFixture(t)
		secret := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(secret, []byte(savedDialogs), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, filepath.Join(f.Dir, "dialog")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(f.Dir, "dialog_vars"), 0o700); err != nil {
			t.Fatal(err)
		}
		f.restore(plan, false, 0, FromNothing, true)
		if b, err := os.ReadFile(secret); err != nil || string(b) != savedDialogs { //nolint:gosec // the test's own file
			t.Fatal("the file behind the link was changed")
		}
	})
}

func TestAStartThatFailsIsTriedAgainAndThenWithoutTheCalls(t *testing.T) {
	f := newFixture(t)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.save(time.Second)
	f.restore(plan, false, 2, FromSave, false)
	f.restore(plan, false, 2, FromSave, false)
	f.restore(plan, false, 0, FromNothing, true)
	f.restore(plan, false, 0, FromNothing, true)
	// the script was to blame: the commit is rolled back, and the calls are still there
	f.Script = "b"
	f.now = f.now.Add(20 * time.Second)
	f.restore(plan, false, 2, FromSave, false)
	if err := f.Confirm(f.Started()); err != nil {
		t.Fatal(err)
	}

	// the calls were to blame: they are not tried again
	f = newFixture(t)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.save(time.Second)
	for range 3 {
		_, _ = f.Restore(t.Context(), plan, false)
	}
	if err := f.Confirm(f.Started()); err != nil {
		t.Fatal(err)
	}
	f.Script = "b"
	f.restore(plan, false, 0, FromNothing, false)
}

func TestACallThatEndedBeforeAStartWasConfirmedDoesNotComeBack(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.restore(plan, false, 2, FromSave, false)
	f.sessions = []string{"ktbye@probe"}
	if r := f.restore(plan, false, 1, FromSave, false); r.Ended != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestTheServiceMayEndBeforeItsStartIsConfirmed(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	f.restore(plan, false, 2, FromSave, false)
	one := savedDialogs[:strings.Index(savedDialogs, "8:3177")]
	f.put("dialog", one, 0) // it has written its calls again: one has ended
	v := savedVars("carrier-a")
	f.put("dialog_vars", v[:strings.Index(v, "11:3177")], 0)
	if err := f.Confirm(f.Started()); err != nil {
		t.Fatal(err)
	}
	f.restore(plan, false, 1, FromSave, false)
}

func TestTheTablesOfACall(t *testing.T) {
	full := Plan{Licensed: "licensed", Topology: true, Record: true, I3: true, Trunks: []Trunk{{Name: "a", Number: 1, Profile: "cap_1"}, {Name: "carrier-a", Number: 2, Profile: "cap_2"}}}
	f := newFixture(t)
	f.put("dialog", savedDialogs, 0)
	more := ""
	for i, kv := range []string{"rec:1", "i3key:0123", "i3c:cid", "i3i:iid", `i3from:udp\:172.17.0.5\:5070`, `i3to:udp\:172.17.0.5\:5060`, "i3tok:1.2.3", "pvn:1", "pvs:17"} {
		more += fmt.Sprintf("%d:3472:7379:%s\n", 100+i, kv)
	}
	f.put("dialog_vars", savedVars("carrier-a")+more+"200:3177:12080:pvn:1\n201:3177:12080:pvs:18\n202:3177:12080:pvl:1\n203:3177:12080:rec:1\n204:3177:12080:endcall:1\n", 0)
	f.restore(full, false, 2, FromSave, false)
	for file, want := range map[string][]string{
		"topo":   {`:c\:a4d9bfb4:`},
		"recq":   {`:01233472:0:0:fkstay kstay@probe:0`},
		"i3call": {`:0123:0:0:fkstay cid iid udp\:172.17.0.5\:5070 udp\:172.17.0.5\:5060 1.2.3 ,172.17.0.5,172.17.0.5,:0`},
		"dialog": {`"name"\:"cap_2"`},
	} {
		if file == "topo" {
			want = []string{`:fkstay:0:0:sip\:caller@172.17.0.5\:5070:0`, `:ttkstay:0:0:sip\:trunk@172.17.0.5\:5080:0`}
		}
		for _, w := range want {
			if !strings.Contains(f.get(file), w) {
				t.Errorf("%s lacks %q:\n%s", file, w, f.get(file))
			}
		}
	}
	if strings.Contains(f.get("recq"), "ktbye") {
		t.Error("a call is in a table it does not belong to")
	}
}

// A commit may rename or remove the trunk of a call that is up. What the SBC sent the call to stays the other side of it.
func TestTheTrunkOfACallMayBeGoneFromTheConfiguration(t *testing.T) {
	f := newFixture(t)
	f.save(0)
	f.restore(plan, false, 2, FromSave, false)
	if v := f.get("dialog_vars"); strings.Count(v, ":trunk_dyn:1\n") != 2 || strings.Count(v, ":trunk_ip:172.17.0.5\n") != 2 {
		t.Error(v)
	}
	// a trunk with a name of its own: the address it was learned to have stays
	f = newFixture(t)
	f.put("dialog", savedDialogs, 0)
	f.put("dialog_vars", savedVars("carrier-a")+"300:3472:7379:trunk_dyn:1\n301:3472:7379:trunk_ip:192.0.2.9\n", 0)
	f.restore(plan, false, 2, FromSave, false)
	if v := f.get("dialog_vars"); !strings.Contains(v, ":trunk_ip:192.0.2.9\n") || strings.Count(v, ":trunk_ip:") != 2 {
		t.Error(v)
	}
}

// Nothing ends a call but a BYE and a person: a call that comes back has no deadline to run into, whatever the save says of it.
func TestARestoredCallIsNeverEndedByItsTime(t *testing.T) {
	for name, c := range map[string]struct {
		now   int64
		saved string
		want  int64
	}{
		"its time is over":                {1798127605 + 30, "1798127605", 1798127605 + 30 + never},
		"the end of the 32 bits is close": {2000000000, "2147483000", 2147483647},
		"the service wrote it wrapped":    {2000000000, "-1979607296", 2147483647},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.now = time.Unix(c.now, 0)
			f.put("dialog", strings.ReplaceAll(savedDialogs, ":1798127605:", ":"+c.saved+":"), time.Second)
			f.put("dialog_vars", savedVars("carrier-a"), time.Second)
			f.restore(plan, false, 2, FromSave, false)
			if !strings.Contains(f.get("dialog"), fmt.Sprintf(":%d:0:0:", c.want)) {
				t.Fatal(f.get("dialog"))
			}
		})
	}
}

// The tables the script keeps of an answered call, made from the call itself.
func TestWhatTheScriptKeepsOfACallIsMadeAgain(t *testing.T) {
	p := Plan{Licensed: "licensed", Record: true, Refer: true, MaxCall: 600, CallState: []string{"trunk_id", "", "m_tag"},
		Rows: []VarRow{{Table: "recc", After: "|c", Var: "rcc"}}}
	f := newFixture(t)
	f.put("dialog", savedDialogs, 0)
	f.put("dialog_vars", savedVars("carrier-a")+"200:3472:7379:m_tag:ab|c\n201:3472:7379:rcc:0-PCMU\n202:3472:7379:lostc:1\n203:3472:7379:cri:9\n204:3472:7379:progress:1\n", 0)
	f.now = time.Unix(1798084406+100, 0) // the first call is 100 s old, the second 101
	f.restore(p, false, 2, FromSave, false)
	for table, want := range map[string]string{
		"live":  `:01233472:0:0:1798084406|carrier-a|kstay@probe:0`,
		"src":   `:01233472:0:0:1798084406|172.17.0.5|kstay@probe:0`,
		"up":    `:01233472:0:0:6b737461794070726f6265|666b73746179|74746b73746179|carrier-a||61627c63:0`,
		"age":   `:01233472:0:0:kstay@probe:0`,
		"recc":  `:01233472|c:0:0:0-PCMU:0`,
		"xdlg":  `:01233472:0:0:172.17.0.5|carrier-a|666b73746179|74746b73746179|1|1|9:0`,
		"longc": "",
	} {
		if !slices.Contains(p.Tables(), table) {
			t.Errorf("%s is not in the plan", table)
		} else if want != "" && !strings.Contains(f.get(table), want) {
			t.Errorf("%s lacks %q:\n%s", table, want, f.get(table))
		}
	}
	// the script reads these after the answer too
	for _, v := range []string{":lostc:1\n", ":progress:1\n"} {
		if !strings.Contains(f.get("dialog_vars"), v) {
			t.Errorf("%q was left out", v)
		}
	}
	// a call that is older than the age at which it is reported is in the list of the long ones at once
	f = newFixture(t)
	f.now = time.Unix(1798084406+600, 0)
	f.save(0)
	f.restore(p, false, 2, FromSave, false)
	if !strings.Contains(f.get("longc"), ":kstay@probe:") || strings.Contains(f.get("age"), "kstay@probe") {
		t.Errorf("%s\n%s", f.get("longc"), f.get("age"))
	}
}

// Every mark of an emergency counts for the room in the memory.
func TestEveryMarkOfAnEmergencyCounts(t *testing.T) {
	for _, v := range []string{"emergency", "urgent", "g911", "lostc", "xemg"} {
		if (&Call{Vars: map[string]string{v: "1"}}).weight() != 1 {
			t.Error(v)
		}
	}
}

func TestACallerOnAConnectionIsReachedAtItsContact(t *testing.T) {
	for _, c := range []struct{ was, contact, want string }{
		{"sip:192.0.2.1:49152;transport=tls", "sip:pbx@192.0.2.1:5071;transport=tls", "sip:192.0.2.1:5071;transport=tls"},
		{"sip:192.0.2.1:49152;transport=tls", "sip:pbx@192.0.2.1;transport=tls", "sip:192.0.2.1:5061;transport=tls"},
		{"sip:192.0.2.1:49152;transport=tcp", "sip:192.0.2.1", "sip:192.0.2.1:5060;transport=tcp"},
		{"sip:[2001:db8::1]:49152;transport=tcp", "sip:x@[2001:db8::1]:5062", "sip:[2001:db8::1]:5062;transport=tcp"},
		// never another address than the one the call came from, and no name
		{"sip:192.0.2.1:49152;transport=tcp", "sip:pbx@192.0.2.9:5060", "sip:192.0.2.1:49152;transport=tcp"},
		{"sip:192.0.2.1:49152;transport=tcp", "sip:pbx@pbx.example.org:5060", "sip:192.0.2.1:49152;transport=tcp"},
		{"sip:192.0.2.1:49152;transport=tcp", "sip:pbx@192.0.2.1:0", "sip:192.0.2.1:49152;transport=tcp"},
		// over TLS only a trunk: the SBC has no profile for anybody else
		{"sip:192.0.2.7:49152;transport=tls", "sip:pbx@192.0.2.7:5071", "sip:192.0.2.7:49152;transport=tls"},
		{"sip:192.0.2.1:5070", "sip:pbx@192.0.2.1:5099", "sip:192.0.2.1:5070"}, // UDP has no connection
	} {
		x := &Call{Vars: map[string]string{"to_caller": c.was}, Caller: Leg{Contact: c.contact}}
		if x.reachCaller([]string{"192.0.2.1"}); x.Vars["to_caller"] != c.want {
			t.Errorf("%s with the contact %s: %s, want %s", c.was, c.contact, x.Vars["to_caller"], c.want)
		}
	}
}

func TestThePlanIsReadFromTheScript(t *testing.T) {
	p := Plan{Licensed: "licensed", Trunks: []Trunk{{Name: "a", Number: 1, Profile: "cap_1"}}, Topology: true, Pair: true}
	got, err := ReadPlan("#!KAMAILIO\n" + p.Line() + "\nloadmodule\n")
	if err != nil || fmt.Sprint(got) != fmt.Sprint(p) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadPlan("#!KAMAILIO\n"); err == nil {
		t.Fatal("a script without a plan was taken")
	}
	if want := []string{"calls", "topo"}; !slices.Equal(p.Tables(), want) {
		t.Fatal(p.Tables())
	}
}

func TestACopyIsPutInPlaceWhole(t *testing.T) {
	f := newFixture(t)
	listed := copied + strings.NewReplacer(`"to_caller":"sip:172.17.0.4:5070"`, `"to_caller":"sip:172.17.0.4:40000;transport=tls"`).Replace(copied) +
		strings.NewReplacer(`"state":4`, `"state":2`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
	f.put("copy.new", "left by one that was stopped\n", 0)
	made := "#up 3600.00\n"
	if n, err := f.Copy(plan, func(p string) error {
		if fi, err := os.Lstat(p); err != nil || fi.Size() != int64(len(made)) || fi.Mode().Perm() != 0o600 {
			t.Errorf("the service would append to the old file, or make one that others can read: %v", err)
		}
		return appendTo(listed)(p)
	}); err != nil || f.get("copy") != made+listed || n != (Now{Time: f.now, Up: 2, OneWay: 1, SetUp: 1, Urgent: 1}) {
		t.Fatal(n, err)
	}
	_ = os.Chtimes(filepath.Join(f.Dir, "copy"), f.now, f.now)
	if _, err := f.Copy(plan, func(string) error { return errors.New("no") }); err == nil || f.get("copy") != made+listed {
		t.Fatal("a copy that failed took the place of the last one")
	}
	// the service writes no file when it has no call: the copy says so, and does not keep the last one
	if n, err := f.Copy(plan, func(string) error { return nil }); err != nil || n.Up != 0 || f.get("copy") != made {
		t.Fatal(n, err)
	}
}

// A copy that is cut (there is no more room) does not take the place of the last whole one, and one that has grown old does not hold the room.
func TestACopyThatIsNotWholeIsNotTaken(t *testing.T) {
	f := newFixture(t)
	if _, err := f.Copy(plan, appendTo(copied)); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(filepath.Join(f.Dir, "copy"), f.now, f.now)
	whole := f.get("copy")
	if _, err := f.Copy(plan, appendTo(copied+copied[:100])); err == nil || f.get("copy") != whole {
		t.Error("a cut copy was taken")
	}
	f.put("aside.dialog", "x", asideFor+time.Minute)
	f.now = f.now.Add(MaxAge + time.Second)
	if _, err := f.Copy(plan, func(string) error { return errors.New("no") }); err == nil || !slices.Equal(f.names(), []string{"copy"}) { // the copy stays until the service answers
		t.Errorf("left: %v", f.names())
	}
}

func TestCopiesOfOneCallComeBackOnce(t *testing.T) {
	f := newFixture(t)
	other := strings.Replace(copied, `"h_id":6037`, `"h_id":6038`, 1)
	// another Call-ID at the same place of the table: the service would hold two calls it cannot tell apart
	same := ""
	for i := range 100000 {
		if id := fmt.Sprintf("k%d@probe", i); coreHash(id, hashSize) == 3472 {
			same = strings.Replace(copied, "kstay@probe", id, 1)
			f.sessions = append(f.sessions, id)
			break
		}
	}
	f.put("copy", copied+other+same, time.Second)
	f.sessions = append(f.sessions, "kstay@probe")
	if same == "" {
		t.Fatal("no Call-ID found")
	}
	f.restore(plan, false, 1, FromCopy, false)
}

// Whatever fails in the work on the calls, the tables are there.
func TestAFaultOfThisProgramDoesNotKeepTheServiceDown(t *testing.T) {
	f := newFixture(t)
	f.put("copy", copied, time.Second)
	f.Sessions = func(context.Context) ([]string, error) { panic("a fault") }
	f.restore(plan, false, 0, FromNothing, true)
}

func TestAFileThatIsFarTooLargeIsNotRead(t *testing.T) {
	f := newFixture(t)
	f.save(0)
	if err := os.Truncate(filepath.Join(f.Dir, "dialog"), maxFile+1); err != nil { // a hole: it takes no room
		t.Fatal(err)
	}
	f.restore(plan, false, 0, FromNothing, true)
	if slices.Contains(f.names(), "aside.dialog") {
		t.Error("it was kept")
	}
}

func TestACallWithoutTheNumberOfItsInviteIsLeftOut(t *testing.T) {
	for _, v := range []string{"init_cseq", "ckey", "caller_ip", "to_trunk", "to_caller"} {
		f := newFixture(t)
		f.put("dialog", savedDialogs, 0)
		f.put("dialog_vars", strings.Replace(savedVars("a"), ":"+v+":", ":x_"+v+":", 1), 0)
		if r := f.restore(plan, false, 1, FromSave, true); r.LeftOut != 1 {
			t.Errorf("without %s: %+v", v, r)
		}
	}
}

// Every write fails from the n-th on: whatever it was in the middle of, all tables are there afterwards and whole, and no call is lost without a word.
func TestTheTablesAreThereWhenNothingCanBeWritten(t *testing.T) {
	p := Plan{Licensed: "licensed", Topology: true}
	for _, first := range []bool{false, true} {
		for n := range 12 {
			f := newFixture(t)
			if !first {
				f.restore(p, false, 0, FromNothing, false)
				if err := f.Confirm(f.Started()); err != nil {
					t.Fatal(err)
				}
			}
			f.save(0)
			f.put("copy", copied, time.Second)
			writes := 0
			f.create = func(name string, b []byte, mode os.FileMode) error {
				if writes++; writes > n {
					return errors.New("no space left on device")
				}
				return os.WriteFile(name, b, mode)
			}
			r, err := f.Restore(t.Context(), p, false)
			if err != nil {
				t.Fatalf("%d: %v", n, err)
			}
			for _, name := range append(p.Tables(), "version", "dialog", "dialog_vars") {
				if x, err := parseTable([]byte(f.get(name))); err != nil || x.bad > 0 || x.cut {
					t.Fatalf("%d: %s is no whole table: %v", n, name, err)
				}
			}
			if got := strings.Count(f.get("dialog"), "\n") - 1; got != r.Calls || r.Calls+r.LeftOut != 2 || (r.LeftOut > 0) != (r.Problem != "") {
				t.Fatalf("%d: %d calls in the table; %+v", n, got, r)
			}
			// there is room again: the service can write its calls when it ends
			f.create = nil
			if err := f.Confirm(f.Started()); err != nil {
				t.Fatal(err)
			}
			for _, name := range f.names() {
				if fi, err := os.Lstat(filepath.Join(f.Dir, name)); err != nil || !fi.Mode().IsRegular() {
					t.Fatalf("%d: %s is no file: %v", n, name, err)
				}
			}
			for name, b := range EmptyTables() {
				if got, err := os.ReadFile(filepath.Join(f.Empty, name)); err != nil || string(got) != string(b) { //nolint:gosec // the test's own files
					t.Fatalf("%d: the set of the image was changed", n)
				}
			}
		}
	}
}

func TestTheSetOfTheImageIsTheOneOfThisProgram(t *testing.T) {
	for n, b := range EmptyTables() {
		if got, err := os.ReadFile(filepath.Join("..", "..", "packaging", "sbc", "no-calls-"+n)); err != nil || string(got) != string(b) { //nolint:gosec // fixed names
			t.Errorf("packaging/sbc/no-calls-%s: %v\n%s", n, err, b)
		}
	}
}

// A call may be what ends the service, each time after it has come up and saved its calls: those of the third end are not given to it again.
func TestACallThatEndsTheServiceAgainAndAgainIsNotBroughtBackForEver(t *testing.T) {
	run := func(f *fixture, asked bool, pause time.Duration, calls int, from string, problem bool) Result {
		t.Helper()
		r := f.restore(plan, false, calls, from, problem)
		if err := f.Confirm(f.Started()); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(pause)
		if asked {
			if err := f.Asked(); err != nil {
				t.Fatal(err)
			}
		}
		f.save(0)
		return r
	}
	f := newFixture(t)
	run(f, false, time.Hour, 0, FromNothing, false)
	run(f, false, time.Second, 2, FromSave, false)
	run(f, false, time.Second, 2, FromSave, false)
	if r := run(f, false, time.Second, 0, FromNothing, true); r.LeftOut != 2 || !strings.Contains(r.Problem, "3 times") {
		t.Errorf("%+v", r)
	}
	for name, c := range map[string]struct {
		asked bool
		pause time.Duration
	}{"commits": {true, time.Second}, "now and then": {false, 70 * time.Second}} {
		f := newFixture(t)
		run(f, c.asked, c.pause, 0, FromNothing, false)
		for range 6 {
			if r := run(f, c.asked, c.pause, 2, FromSave, false); r.LeftOut != 0 {
				t.Errorf("%s: %+v", name, r)
			}
		}
	}
	// it ends before anybody could confirm the start, and writes its calls each time
	f = newFixture(t)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.save(0)
	f.restore(plan, false, 2, FromSave, false)
	f.save(0)
	f.restore(plan, false, 2, FromSave, false)
	f.save(0)
	f.restore(plan, false, 0, FromNothing, true)
	// and the way back to the script of before still has them
	f.Script = "b"
	f.restore(plan, false, 2, FromSave, false)
}

// Whoever confirms a start says which one: the copy that runs all the time may have asked the service before it ended.
func TestTheTablesOfTheNextStartAreNotEmptied(t *testing.T) {
	f := newFixture(t)
	f.restore(plan, false, 0, FromNothing, false)
	before := f.Started()
	f.save(0)
	f.restore(plan, false, 2, FromSave, false)
	if err := f.Confirm(before); err != nil || strings.Count(f.get("dialog"), "probe") == 0 {
		t.Fatal("the tables the service is about to read were emptied", err)
	}
	f.put("dialog", savedDialogs, 0) // it has ended meanwhile, and written its calls
	f.put("dialog_vars", savedVars("a"), 0)
	if err := f.Confirm(f.Started()); err != nil || f.get("dialog") != savedDialogs {
		t.Fatal("what the service saved was emptied", err)
	}
}

func TestCallsThatDoNotFitAreLeftOutAndEmergencyCallsAreNot(t *testing.T) {
	f := newFixture(t)
	d, v := strings.SplitAfter(savedDialogs, "\n")[0], strings.SplitAfter(savedVars("a"), "\n")[0]
	const n = 3000
	for i := range n {
		id := fmt.Sprintf("k%d@probe", i)
		e := coreHash(id, hashSize)
		d += fmt.Sprintf("%d:%d:%d:%s:a:f%d:b:t%d:1:0:::c:d:e:f:4:1798084406:1798127605:0:0::r:\n", i+1, e, i+1, id, i, i)
		for _, kv := range []string{fmt.Sprintf("ckey:%d", i), "init_cseq:1", "to_trunk:t", "to_caller:c", "caller_ip:192.0.2.1"} {
			v += fmt.Sprintf("%d:%d:%d:%s\n", len(v), e, i+1, kv)
		}
		if i >= n-100 {
			v += fmt.Sprintf("%d:%d:%d:emergency:1\n", len(v), e, i+1)
		}
	}
	f.put("dialog", d, 0)
	f.put("dialog_vars", v, 0)
	small := plan
	small.Memory = 32
	r, err := f.Restore(t.Context(), small, false)
	// 32 MB, four fifths of it, by 12 KB a call
	if err != nil || r.Calls < 1500 || r.Calls > 2600 || r.LeftOut != n-r.Calls || !strings.Contains(r.Problem, "32 MB") {
		t.Fatalf("%+v %v", r, err)
	}
	if got := strings.Count(f.get("dialog_vars"), ":emergency:1\n"); got != 100 {
		t.Errorf("%d emergency calls, want all 100", got)
	}
	// what came up without its variables is counted
	id := f.Started()
	calls := map[int]string{}
	for i := range 3 {
		cid := fmt.Sprintf("k%d@probe", n-1-i)
		calls[i] = strings.NewReplacer("kstay@probe", cid, `"h_entry":3472`, fmt.Sprintf(`"h_entry":%d`, coreHash(cid, hashSize)), `"h_id":6037`, fmt.Sprintf(`"h_id":%d`, n-i)).Replace(copied)
	}
	calls[1] = strings.Replace(calls[1], `"to_caller"`, `"x"`, 1)
	calls[2] = strings.NewReplacer(`"to_caller"`, `"x"`, `"state":4`, `"state":5`).Replace(calls[2]) // has ended: it has nothing any more
	if got, err := f.Missing(id, appendTo(calls[0]+calls[1]+calls[2])); err != nil || got != r.Calls-2 {
		t.Errorf("%d calls are missing (%v), want %d", got, err, r.Calls-2)
	}
	if got, err := f.Missing("another", nil); got != 0 || err != nil {
		t.Error(got, err)
	}
}

func TestOnlyWhatACallStillNeedsIsWritten(t *testing.T) {
	f := newFixture(t)
	f.put("dialog", strings.Replace(savedDialogs, ":1798084405:", fmt.Sprintf(":%d:", t0.Unix()-5), 1), 0)
	f.put("dialog_vars", savedVars("a")+"300:3472:7379:rn1:x\n301:3472:7379:t_rrt:y\n302:3472:7379:failover:1\n", 0)
	f.restore(plan, false, 2, FromSave, false)
	v := f.get("dialog_vars")
	if strings.Contains(v, ":rn1:") || strings.Contains(v, ":failover:") || !strings.Contains(v, ":t_rrt:y\n") {
		t.Error("a variable of the setting up is there, or one that a request needs is not")
	}
	// the answer may be repeated for half a minute
	if strings.Contains(v, ":3472:7379:a_sdp:") || !strings.Contains(v, ":3177:12080:a_sdp:") {
		t.Error(v)
	}
}

// two calls as the copy has them, answered so many seconds ago; the second is ktbye@probe
func twoCopied(seconds int64) (string, string) {
	a := strings.ReplaceAll(copied, "1798084336", fmt.Sprint(t0.Unix()-seconds))
	b := strings.NewReplacer("kstay", "ktbye", `"h_entry":3472,"h_id":6037`, `"h_entry":3177,"h_id":12080`).Replace(a)
	return a, b
}

// The look after a start ends calls. It must never end one that is up: only those the start was given, that have audio, and that were in doubt.
func TestTheSecondLookEndsOnlyCallsInDoubt(t *testing.T) {
	for name, c := range map[string]struct {
		age    int64               // of the calls, in seconds
		gone   []string            // from the relay by then
		change func(string) string // of the listing the look gets
		ended  int
	}{
		"in doubt":          {3, []string{"kstay@probe", "ktbye@probe"}, nil, 2},
		"one of them":       {3, []string{"kstay@probe"}, nil, 1},
		"none is gone":      {3, nil, nil, 0},
		"without audio now": {3, []string{"kstay@probe", "ktbye@probe"}, func(s string) string { return strings.ReplaceAll(s, `"media":"1"`, `"media":"0"`) }, 0},
		"ending already":    {3, []string{"kstay@probe", "ktbye@probe"}, func(s string) string { return strings.ReplaceAll(s, `"state":4`, `"state":5`) }, 0},
		"others by now": {3, []string{"kstay@probe", "ktbye@probe"}, func(s string) string {
			return strings.NewReplacer(`"h_id":6037`, `"h_id":1`, `"h_id":12080`, `"h_id":2`).Replace(s)
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			a, b := twoCopied(c.age)
			f.put("copy", a+b, 2*time.Second)
			f.sessions = []string{"kstay@probe", "ktbye@probe"}
			f.restore(plan, false, 2, FromCopy, false)
			if err := f.Confirm(f.Started()); err != nil {
				t.Fatal(err)
			}
			f.sessions = slices.DeleteFunc(f.sessions, func(id string) bool { return slices.Contains(c.gone, id) })
			list := a + b
			if c.change != nil {
				list = c.change(list)
			}
			n := 0
			ended, lost, err := f.Look(t.Context(), f.Started(), appendTo(list), func(int, int64) error { n++; return nil }, func(d time.Duration) { f.now = f.now.Add(d) })
			if err != nil || ended != c.ended || n != c.ended || lost != 0 {
				t.Errorf("%d ended, %d lost, %d BYEs, %v; want %d", ended, lost, n, err, c.ended)
			}
		})
	}
}

// A saved call without audio has no session at the relay, and one that is not known to have none is kept.
func TestASavedCallIsNotJudgedByAudioItDoesNotHave(t *testing.T) {
	noAudio := strings.Replace(savedVars("carrier-a"), "3177:12080:media:1", "3177:12080:media:0", 1)
	for name, c := range map[string]struct {
		again, renewed bool
		sessions       []string
		calls, over    int
		ended          int
	}{
		"the first start, the relay says nothing of it": {false, false, []string{"kother@probe"}, 2, 0, 0},
		"a new relay":                   {false, true, nil, 1, 1, 0},
		"a new relay that has read it":  {false, true, []string{"kstay@probe"}, 2, 0, 0},
		"again, and it ended meanwhile": {true, false, []string{"kother@probe"}, 1, 0, 1},
		"again, with a new relay":       {true, true, nil, 1, 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.sessions = []string{"kstay@probe"}
			f.save(time.Second)
			f.put("dialog_vars", noAudio, time.Second)
			if c.again {
				f.restore(plan, false, 2, FromSave, false)
				f.now = f.now.Add(2 * time.Second)
			}
			f.sessions = c.sessions
			if c.renewed {
				f.relayUp = 0
			}
			r := f.restore(plan, false, c.calls+c.over, FromSave, false)
			if r.LeftOut != 0 || r.Silent != c.over || r.Ended != c.ended {
				t.Errorf("%+v", r)
			}
			for _, at := range f.state().Silent {
				if at.Entry != 3472 {
					t.Errorf("the call without audio is said to have lost it")
				}
			}
		})
	}
}

// A relay that was started again has forgotten every call, and says nothing of it: the calls are not taken for ended. They come back without their audio.
func TestARelayThatWasStartedAgainEndsNoCall(t *testing.T) {
	a, b := twoCopied(100)
	for name, c := range map[string]struct {
		set   func(*fixture)
		calls int
		over  int
		ended int
	}{
		"it lists none, and has run all the time":  {func(*fixture) {}, 0, 0, 2},
		"it lists none, and does not say how long": {func(f *fixture) { f.upErr = errors.New("no") }, 0, 2, 0},
		"it lists one, and does not say how long":  {func(f *fixture) { f.upErr, f.sessions = errors.New("no"), []string{"kstay@probe"} }, 1, 0, 1},
		"it does not answer":                       {func(f *fixture) { f.relayErr = errors.New("no") }, 0, 2, 0},
		"it is still starting":                     {func(f *fixture) { f.relayErr = ErrRelayComing }, 0, 2, 0},
		"started after the copy":                   {func(f *fixture) { f.relayUp, f.sessions = time.Second, []string{"kstay@probe"} }, 1, 1, 0},
		"it has read them from a database":         {func(f *fixture) { f.relayUp, f.sessions = time.Second, []string{"kstay@probe", "ktbye@probe"} }, 2, 0, 0},
		"it does not run":                          {func(f *fixture) { f.relayErr = ErrRelayGone }, 0, 2, 0},
		"it runs all the time":                     {func(f *fixture) { f.sessions = []string{"kstay@probe"} }, 1, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.put("copy", marked(a+b), 2*time.Second)
			c.set(f)
			from := FromCopy
			if c.calls+c.over == 0 {
				from = FromNothing
			}
			r := f.restore(plan, false, c.calls+c.over, from, false)
			if f.relayErr != nil && !errors.Is(f.relayErr, ErrRelayGone) { // it runs by the time the service is up, and has none of them
				f.relayErr = nil
			}
			if r.LeftOut != 0 || r.Silent != c.over || r.Ended != c.ended {
				t.Fatalf("%+v", r)
			}
			id := f.Started()
			if err := f.Confirm(id); err != nil {
				t.Fatal(err)
			}
			for _, x := range []string{"another", id, id} {
				if _, err := f.Heard(t.Context(), x, appendTo(a+b)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	// while a start waits for a second look: a relay that was started since, or does not say since when it runs, says nothing of whether a call has ended
	for _, silentAbout := range []error{nil, errors.New("no")} {
		f := newFixture(t)
		young, _ := twoCopied(3)
		f.put("copy", young, 2*time.Second)
		f.sessions = []string{"kstay@probe"}
		f.restore(plan, false, 1, FromCopy, false)
		f.sessions, f.relayUp, f.upErr = nil, time.Second, silentAbout
		if silentAbout != nil {
			f.relayUp = 100 * time.Hour
		}
		ended, silent, err := f.Look(t.Context(), f.Started(), appendTo(young), func(int, int64) error { t.Error("a BYE"); return nil }, func(d time.Duration) { f.now = f.now.Add(d) })
		if ended != 0 || silent != 1 || err != nil {
			t.Error(ended, silent, err)
		}
	}
}

// The end that somebody asked for does not make a start one that failed.
func TestAStartThatSomebodyEndedHasNotFailed(t *testing.T) {
	f := newFixture(t)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.save(0)
	for range 6 {
		f.restore(plan, false, 2, FromSave, false)
		f.save(0)
		if err := f.Asked(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDamageSaysThatTheNumberIsNotKnown(t *testing.T) {
	f := newFixture(t)
	f.put("dialog", "nothing", 0)
	f.put("dialog_vars", "of the kind", 0)
	r := f.restore(plan, false, 0, FromNothing, true)
	if !r.Unknown {
		t.Errorf("%+v", r)
	}
	rep := report(Drained{}, false, r, true)
	if got := strings.Join(rep.Lines(), "; "); !strings.Contains(got, "an unknown number of calls") {
		t.Error(got)
	}
	if got := Lost(3, true); !strings.Contains(got, "at least 3") {
		t.Error(got)
	}
	// calls that were counted are a number
	f = newFixture(t)
	f.save(time.Second)
	f.now = f.now.Add(MaxAge)
	if r := f.restore(plan, false, 0, FromNothing, true); r.Unknown || r.LeftOut != 2 {
		t.Errorf("%+v", r)
	}
}

// whileLocked runs f while another program holds the lock, and says whether it waited.
func whileLocked(t *testing.T, s *Store, f func()) bool {
	t.Helper()
	unlock := s.lock()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	waited := true
	select {
	case <-done:
		waited = false
	case <-time.After(150 * time.Millisecond):
	}
	unlock()
	<-done
	return waited
}

func TestAStartAndAConfirmationKeepEachOtherOut(t *testing.T) {
	f := newFixture(t)
	if !whileLocked(t, &f.Store, func() { _, _ = f.Restore(t.Context(), plan, false) }) {
		t.Error("a start does not wait for the confirmation of the one before")
	}
	id := f.Started()
	if !whileLocked(t, &f.Store, func() { _ = f.Confirm(id) }) {
		t.Error("a confirmation does not wait for a start")
	}
}

// Without room the tables of before are not kept, and the next start must not look for them.
func TestWithoutRoomNothingIsHeld(t *testing.T) {
	f := newFixture(t)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.save(0)
	f.restore(plan, false, 2, FromSave, false)
	f.restore(plan, false, 2, FromSave, false)
	n := 0
	f.create = func(name string, b []byte, mode os.FileMode) error {
		if n++; n == 2 { // the first try to put a set in place
			return errors.New("no space")
		}
		return os.WriteFile(name, b, mode)
	}
	f.restore(plan, false, 0, FromNothing, true) // the third start without a confirmation
	if s := f.state(); s.Held {
		t.Error("it says that something is held, and nothing is")
	}
}

// Calls that are given up because of a fault of this program are counted.
func TestAFaultCountsTheCallsItCost(t *testing.T) {
	f := newFixture(t)
	f.save(0)
	f.build = func(Plan, []*Call) map[string][]byte { panic("a fault") }
	if r := f.restore(plan, false, 0, FromSave, true); r.LeftOut != 2 {
		t.Errorf("%+v", r)
	}
}

// What was written before the host started, or by a clock that ran further, says nothing: the time of the file counts then.
func TestATimeAheadOfTheClockIsNone(t *testing.T) {
	f := newFixture(t)
	f.save(MaxAge + time.Second)
	f.put("ended", "99999999", 0)
	f.restore(plan, false, 0, FromNothing, true)
	if got := f.ends(state{Confirmed: true, Ends: []float64{f.up() + 5, f.up() - 5}}); len(got) != 2 { // the one before, and this one
		t.Errorf("%v at %v", got, f.up())
	}
}

func TestTheRowsHaveALimitToo(t *testing.T) {
	calls := make([]*Call, 5)
	for i := range calls {
		calls[i] = &Call{Vars: map[string]string{}}
		for k := range maxRows / 4 {
			calls[i].Vars[strconv.Itoa(k)] = ""
		}
	}
	if kept, left := (Plan{Memory: 1 << 20}).fit(calls); len(kept) != 4 || left != 1 {
		t.Errorf("%d kept, %d left out", len(kept), left)
	}
}

// Until the ACK has come the answer is repeated, however long ago the call began by the clock.
func TestTheAnswerOfACallWithoutAnACKIsKept(t *testing.T) {
	for state, want := range map[int]bool{stateAnswered: true, stateConfirmed: false} {
		c := &Call{State: state, Start: t0.Unix() - 1000, Vars: map[string]string{"a_sdp": "x", "rn1": "x"}}
		c.trim(t0)
		if _, is := c.Vars["a_sdp"]; is != want || c.Vars["rn1"] != "" {
			t.Errorf("state %d: %v", state, c.Vars)
		}
	}
}

// The variables of a call whose own line is missing say that the save is not whole.
func TestVariablesOfNoCallAreASign(t *testing.T) {
	one := savedDialogs[:strings.Index(savedDialogs, "8:3177")]
	calls, _, cut, err := parseSaved([]byte(one), []byte(savedVars("a")))
	if err != nil || len(calls) != 1 || !cut {
		t.Errorf("%d calls, cut %v, %v", len(calls), cut, err)
	}
}

// What the second look finds is added to what the start said.
func TestWhatTheSecondLookFindsIsAdded(t *testing.T) {
	r := Result{Calls: 10, LeftOut: 2, Silent: 1, Problem: "damaged"}
	r.Looked(3, 0)
	if want := (Result{Calls: 7, LeftOut: 2, Silent: 1, Ended: 3, Problem: "damaged"}); r != want {
		t.Errorf("%+v", r)
	}
	r.Looked(1, 2)
	if want := (Result{Calls: 6, LeftOut: 2, Silent: 3, Ended: 4, Problem: "damaged"}); r != want {
		t.Errorf("%+v", r)
	}
	if r.Spared(1); r.Calls != 6 || r.Silent != 2 {
		t.Errorf("%+v", r)
	}
	if r.Spared(9); r.Calls != 6 || r.Silent != 0 {
		t.Errorf("%+v", r)
	}
}

// When the tables cannot be written every call is lost, and none is said to be brought back without its audio.
func TestCallsThatAreGivenUpAreOnlyLost(t *testing.T) {
	f := newFixture(t)
	a, b := twoCopied(3)
	f.put("copy", a+b, 2*time.Second)
	f.relayErr = ErrRelayGone
	n := 0
	f.create = func(name string, b []byte, mode os.FileMode) error {
		if n++; n <= 2 { // both tries to put the calls in place
			return errors.New("no space")
		}
		return os.WriteFile(name, b, mode)
	}
	if r := f.restore(plan, false, 0, FromNothing, true); r.LeftOut != 2 || r.Silent != 0 {
		t.Errorf("%+v", r)
	}
	if m := f.state(); len(m.Silent)+len(m.Doubt)+len(m.Calls) != 0 {
		t.Errorf("%+v was never given to the service", m)
	}
}

// The relay is asked once more when the service is up: a call it holds after all has its audio.
func TestACallTheRelayHoldsAfterAllIsNotCalledSilent(t *testing.T) {
	a, b := twoCopied(100)
	both := []string{"kstay@probe", "ktbye@probe"}
	noAnswer := errors.New("no answer")
	for name, c := range map[string]struct {
		set   func(*fixture)
		again error // the answer when nothing can be said yet
		heard int
	}{
		"it came late, with its database":            {func(f *fixture) { f.relayErr, f.sessions = nil, both }, nil, 2},
		"it came late, without one":                  {func(f *fixture) { f.relayErr = nil }, nil, 0},
		"a call has a new session":                   {func(f *fixture) { f.relayErr, f.sessions = nil, both[:1] }, nil, 1},
		"it is still coming":                         {func(*fixture) {}, ErrRelayComing, 0},
		"it does not come":                           {func(f *fixture) { f.now = f.now.Add(comingFor + time.Second) }, nil, 0},
		"it failed":                                  {func(f *fixture) { f.relayErr = ErrRelayGone }, nil, 0},
		"it runs, and does not answer, however long": {func(f *fixture) { f.relayErr, f.now = noAnswer, f.now.Add(time.Hour) }, noAnswer, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.put("copy", a+b, 2*time.Second)
			f.relayErr = ErrRelayComing
			r := f.restore(plan, false, 2, FromCopy, false)
			id := f.Started()
			if err := f.Confirm(id); err != nil {
				t.Fatal(err)
			}
			c.set(f)
			heard, err := f.Heard(t.Context(), id, appendTo(a+b))
			if !errors.Is(err, c.again) || heard != c.heard {
				t.Fatalf("%d heard, %v", heard, err)
			}
			if r.Spared(heard); r.Calls != 2 || r.Silent != 2-c.heard {
				t.Errorf("%+v", r)
			}
			if m := f.state(); len(m.Silent) != 2-c.heard {
				t.Errorf("%+v", m)
			}
			if es, _ := filepath.Glob(filepath.Join(f.Dir, fileLook+"*")); len(es) != 0 {
				t.Errorf("a listing of the calls is left: %v", es)
			}
		})
	}
}

// The service has started again while the relay was asked: what is noted of the new start stays as it is.
func TestTheNoteOfANewStartIsNotChangedForTheOldOne(t *testing.T) {
	a, b := twoCopied(100)
	f := newFixture(t)
	f.put("copy", a+b, 2*time.Second)
	f.relayErr = ErrRelayGone
	f.restore(plan, false, 2, FromCopy, false)
	id := f.Started()
	if err := f.Confirm(id); err != nil {
		t.Fatal(err)
	}
	restarted := false
	f.Sessions = func(context.Context) ([]string, error) {
		if !restarted && f.state().Confirmed {
			restarted = true
			f.put("copy", a+b, time.Second)
			f.restore(plan, false, 2, FromCopy, false) //nolint:contextcheck // the helper uses the test's own context
		}
		return nil, ErrRelayGone
	}
	if _, err := f.Heard(t.Context(), id, appendTo(a+b)); err != nil {
		t.Error(err)
	}
	if m := f.state(); m.Start == id || m.Confirmed || len(m.Silent) != 2 {
		t.Errorf("the note of the new start was changed: %+v", m)
	}
}

// A call that could not be ended is tried again, and one that somebody else has settled meanwhile is not counted twice.
func TestWhatCouldNotBeEndedIsTriedAgain(t *testing.T) {
	a, b := twoCopied(100)
	f := newFixture(t)
	f.put("copy", a+b, 2*time.Second)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.restore(plan, false, 2, FromCopy, false)
	id := f.Started()
	if err := f.Confirm(id); err != nil {
		t.Fatal(err)
	}
	f.sessions, f.now = nil, f.now.Add(deletedFor)
	refuse := func(at int, _ int64) error {
		if at == 3472 {
			return errors.New("busy")
		}
		return nil
	}
	if ended, _, err := f.Look(t.Context(), id, appendTo(a+b), refuse, nil); ended != 1 || err == nil || len(f.state().Doubt) != 1 {
		t.Errorf("%d ended, %v, %+v", ended, err, f.state())
	}
	other := func(int, int64) error {
		_, _, err := f.Look(t.Context(), id, appendTo(a), func(int, int64) error { return nil }, nil)
		return err
	}
	if ended, _, err := f.Look(t.Context(), id, appendTo(a), other, nil); ended != 0 || err != nil {
		t.Errorf("%d ended twice, %v", ended, err)
	}
}

// A call without audio has no session, and is no reason to wait for a relay.
func TestTheRelayIsAskedOnlyForCallsWithAudio(t *testing.T) {
	quiet := strings.ReplaceAll(copied, `"media":"1"`, `"media":"0"`)
	for name, set := range map[string]func(*fixture){
		"a save": func(f *fixture) {
			f.save(0)
			f.put("dialog_vars", strings.ReplaceAll(savedVars("a"), ":media:1", ":media:0"), 0)
		},
		"a copy":  func(f *fixture) { f.put("copy", quiet, time.Second) },
		"no call": func(f *fixture) { f.saveNothing() },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			set(f)
			f.Sessions = func(context.Context) ([]string, error) { t.Error("the relay was asked"); return nil, ErrRelayGone }
			if _, err := f.Restore(t.Context(), plan, false); err != nil || len(f.state().Silent) != 0 {
				t.Errorf("%v, %+v", err, f.state())
			}
		})
	}
	// and a new relay says nothing of a call without audio
	f := newFixture(t)
	a, b := twoCopied(100)
	f.put("copy", a+strings.ReplaceAll(b, `"media":"1"`, `"media":"0"`), time.Second)
	f.relayErr = ErrRelayGone
	if r := f.restore(plan, false, 2, FromCopy, false); r.Silent != 1 || r.Ended != 0 {
		t.Errorf("%+v", r)
	}
}

// The service ends again before it was known whether its calls have audio, or had ended: the next start still has the question, whatever the relay is by then.
func TestAnOpenQuestionOutlivesARestart(t *testing.T) {
	a, b := twoCopied(100)
	both := []string{"kstay@probe", "ktbye@probe"}
	for name, c := range map[string]struct {
		first  error // of the relay at the first start
		holds  []string
		silent bool // at the second
		over   int
		doubt  int
		ended  int
	}{
		"no audio, and the relay has none of them": {ErrRelayComing, nil, false, 2, 0, 0},
		"no audio, and the relay has one":          {ErrRelayComing, both[:1], false, 1, 1, 0},
		"no audio, and still no answer":            {ErrRelayComing, nil, true, 2, 0, 0},
		"one had ended":                            {nil, both[:1], false, 0, 1, 1},
		"in doubt, and no answer":                  {nil, nil, true, 0, 2, 0},
	} {
		for _, how := range []string{"TERM", "KILL"} {
			if how == "KILL" && c.first == nil && c.silent {
				continue // the calls of a copy are in question anyhow, and nothing is said of their audio before the relay speaks (Heard)
			}
			t.Run(name+"/"+how, func(t *testing.T) {
				f := newFixture(t)
				f.put("copy", a+b, 2*time.Second)
				f.relayErr, f.sessions = c.first, both
				f.restore(plan, false, 2, FromCopy, false)
				d, v := f.get("dialog"), f.get("dialog_vars")
				v = strings.Join(slices.DeleteFunc(strings.SplitAfter(v, "\n"), func(l string) bool { return strings.Contains(l, unreadKey) }), "") // the service wrote it
				if err := f.Confirm(f.Started()); err != nil {
					t.Fatal(err)
				}
				f.now = f.now.Add(5 * time.Second)
				from := FromCopy
				if how == "TERM" {
					from = FromSave
					f.put("dialog", d, 0)
					f.put("dialog_vars", v, 0)
				} else {
					f.put("copy", marked(a+b), time.Second)
				}
				if f.relayErr, f.sessions = nil, c.holds; c.silent {
					f.relayErr = errors.New("no answer")
				}
				r := f.restore(plan, false, 2-c.ended, from, false)
				if m := f.state(); len(m.Silent) != c.over || len(m.Doubt) != c.doubt || r.Ended != c.ended || r.Silent != c.over {
					t.Errorf("%+v; %+v", r, m)
				}
			})
		}
	}
}

// Some tables hold no more than a variable of the call: the row is made from it. A call without the variable has no row.
func TestRowsThatAreAVariableOfTheCall(t *testing.T) {
	f := newFixture(t)
	p := plan
	p.Rows = []VarRow{{Table: "cdrl", Before: "p", Var: "cdr_p"}, {Table: "cdrl", Before: "s", Var: "cdr_x"}, {Table: "recc", After: "|c", Var: "rcc"}}
	if got := p.Tables(); !slices.Equal(got, []string{"calls", "cdrl", "recc"}) {
		t.Fatalf("%v", got)
	}
	f.put("dialog", savedDialogs, 0)
	f.put("dialog_vars", savedVars("carrier-a")+"100:3472:7379:cdr_p:id|1|-|2\n101:3472:7379:cdr_x:end\n102:3472:7379:rcc:0 PCMU\n", 0)
	f.restore(p, false, 2, FromSave, false)
	for file, want := range map[string][]string{"cdrl": {":p01233472:0:0:id|1|-|2:0\n", ":s01233472:0:0:end:0\n"}, "recc": {":01233472|c:0:0:0 PCMU:0\n"}} {
		for _, w := range want {
			if !strings.Contains(f.get(file), w) {
				t.Errorf("%s lacks %q:\n%s", file, w, f.get(file))
			}
		}
		if n := strings.Count(f.get(file), "\n") - 1; n != len(want) {
			t.Errorf("%s has %d rows, want %d", file, n, len(want))
		}
	}
}
