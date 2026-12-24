// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// a save as Kamailio 6.1.5 writes it (measured): two calls, with escapes and empty variables
const savedDialogs = `id(int,auto) hash_entry(int) hash_id(int) callid(string) from_uri(string) from_tag(string) to_uri(string) to_tag(string) caller_cseq(string) callee_cseq(string) caller_route_set(string,null) callee_route_set(string,null) caller_contact(string) callee_contact(string) caller_sock(string) callee_sock(string) state(int) start_time(int) timeout(int) sflags(int) iflags(int) toroute_name(string,null) req_uri(string) xdata(string,null)
9:3472:7379:kstay@probe:sip\:caller@172.17.0.5:fkstay:sip\:callee@172.17.0.5:ttkstay:1:0:::sip\:caller@172.17.0.5\:5070:sip\:trunk@172.17.0.5\:5080:udp\:172.17.0.5\:5060:udp\:172.17.0.5\:5060:4:1798084406:1798127605:0:0::sip\:15551234567@172.17.0.5\:5080:{"profiles"\:[{"name"\:"licensed","puid"\:"dlgp-6b2c9736-52-1"}]}
8:3177:12080:ktbye@probe:sip\:caller@172.17.0.5:fktbye:sip\:callee@172.17.0.5:ttktbye:1:0:::sip\:caller@172.17.0.5\:5070:sip\:trunk@172.17.0.5\:5080:udp\:172.17.0.5\:5060:udp\:172.17.0.5\:5060:4:1798084405:1798127605:0:0::sip\:15551234567@172.17.0.5\:5080:{"profiles"\:[{"name"\:"licensed","puid"\:"dlgp-6b2c9735-5e-1"}]}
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
	sessions []string
	relayErr error
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, now: t0}
	f.Store = Store{Dir: t.TempDir(), Script: "a", Now: func() time.Time { return f.now }, Sessions: func(context.Context) ([]string, error) { return f.sessions, f.relayErr }}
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
		if n != fileCopy {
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
	if got := strings.Count(f.get("calls"), ":restored:"); got != calls {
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
	for _, want := range []string{`:3472:7379:kstay@probe:sip\:caller@172.17.0.5:fkstay:`, `:4:1798084406:1798127605:0:0::sip\:15551234567@172.17.0.5\:5080:`, `"name"\:"licensed"`} {
		if !strings.Contains(d, want) {
			t.Errorf("the call lacks %q:\n%s", want, d)
		}
	}
	// an empty variable is written as one that is empty, not as one that has no value: Kamailio does not start on that, or drops it
	for _, want := range []string{`:3472:7379:smode:\0` + "\n", `:3472:7379:a_sdp:v=0\r\no=- 1\r\n` + "\n"} {
		if !strings.Contains(v, want) {
			t.Errorf("the variables lack %q:\n%s", want, v)
		}
	}
}

func TestTheSameStateIsNotReadTwice(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
	f.restore(plan, false, 2, FromSave, false)
	if err := f.Confirm(); err != nil {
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
	if r := f.restore(plan, false, 0, FromNothing, false); r.LeftOut != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestACopyBringsBackOnlyWhatTheRelayStillHolds(t *testing.T) {
	other := strings.NewReplacer("kstay@probe", "kcbye@probe", "3472", "2702").Replace(copied)
	ringing := strings.NewReplacer("kstay@probe", "ktbye@probe", "3472", "3177", `"state":4`, `"state":2`).Replace(copied)
	f := newFixture(t)
	f.put("copy", copied+other+ringing, 4*time.Second)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	if r := f.restore(plan, false, 1, FromCopy, false); r.Ended != 1 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(f.get("dialog"), "kstay@probe") {
		t.Fatal("the wrong call came back")
	}
	for name, change := range map[string]func(*fixture, *Plan){
		"the relay does not answer":    func(f *fixture, _ *Plan) { f.relayErr = errors.New("no") },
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
		f.restore(plan, false, 0, FromNothing, false)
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
		"no number":          {strings.ReplaceAll(savedDialogs, ":1798127605:", ":x:"), savedVars("a")},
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
			if (r.Problem == "") != (name == "empty") {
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
		f.restore(plan, false, 0, FromNothing, false)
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
	if err := f.Confirm(); err != nil {
		t.Fatal(err)
	}

	// the calls were to blame: they are not tried again
	f = newFixture(t)
	f.sessions = []string{"kstay@probe", "ktbye@probe"}
	f.save(time.Second)
	for range 3 {
		_, _ = f.Restore(t.Context(), plan, false)
	}
	if err := f.Confirm(); err != nil {
		t.Fatal(err)
	}
	f.Script = "b"
	f.restore(plan, false, 0, FromNothing, false)
}

func TestACallThatEndedBeforeAStartWasConfirmedDoesNotComeBack(t *testing.T) {
	f := newFixture(t)
	f.save(time.Second)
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
	if err := f.Confirm(); err != nil {
		t.Fatal(err)
	}
	f.restore(plan, false, 1, FromSave, false)
}

func TestTheTablesOfACall(t *testing.T) {
	full := Plan{Licensed: "licensed", Topology: true, Record: true, I3: true, Trunks: []Trunk{{Name: "a", Number: 1, Profile: "cap_1", Preempt: true}, {Name: "carrier-a", Number: 2, Profile: "cap_2", Preempt: true}}}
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
		"pv_2":   {":17:0:1:2:0\n", ":18:0:1:4:0\n"},
		"pvd":    {":2_17_c:0:0:kstay@probe:0\n", ":2_17_t:0:0:ttkstay:0\n", ":2_18_k:0:0:01233177:0\n"},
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
	if strings.Contains(f.get("recq"), "ktbye") || strings.Count(f.get("pv_1"), "\n") != 1 || !strings.Contains(f.get("dialog_vars"), ":pvn:2\n") {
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

func TestAnEmergencyCallIsNeverPutAmongThoseThatMayBeEnded(t *testing.T) {
	f := newFixture(t)
	f.put("dialog", savedDialogs, 0)
	f.put("dialog_vars", savedVars("a")+"200:3177:12080:pvn:1\n201:3177:12080:pvs:18\n202:3177:12080:emergency:1\n", 0)
	f.restore(Plan{Licensed: "licensed", Trunks: []Trunk{{Name: "a", Number: 1, Profile: "cap_1", Preempt: true}}}, false, 2, FromSave, false)
	if strings.Count(f.get("pv_1"), "\n") != 1 || strings.Contains(f.get("dialog_vars"), ":pvs:") {
		t.Error("the emergency call may be ended")
	}
}

func TestACallOverItsTimeIsEndedAndNotDropped(t *testing.T) {
	f := newFixture(t)
	f.now = time.Unix(1798127605+30, 0)
	f.save(time.Second)
	f.restore(plan, false, 2, FromSave, false)
	if !strings.Contains(f.get("dialog"), fmt.Sprintf(":%d:0:0:", f.now.Add(endSoon).Unix())) {
		t.Fatal(f.get("dialog"))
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
	p := Plan{Licensed: "licensed", Trunks: []Trunk{{Name: "a", Number: 1, Profile: "cap_1", Preempt: true}}, Topology: true, Pair: true}
	got, err := ReadPlan("#!KAMAILIO\n" + p.Line() + "\nloadmodule\n")
	if err != nil || fmt.Sprint(got) != fmt.Sprint(p) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadPlan("#!KAMAILIO\n"); err == nil {
		t.Fatal("a script without a plan was taken")
	}
	if want := []string{"calls", "topo", "pv_1", "pvd"}; !slices.Equal(p.Tables(), want) {
		t.Fatal(p.Tables())
	}
}

func TestACopyIsPutInPlaceWhole(t *testing.T) {
	f := newFixture(t)
	listed := copied + strings.NewReplacer(`"to_caller":"sip:172.17.0.4:5070"`, `"to_caller":"sip:172.17.0.4:40000;transport=tls"`).Replace(copied) +
		strings.NewReplacer(`"state":4`, `"state":2`, `"media":"1"`, `"urgent":"1"`).Replace(copied)
	f.put("copy.new", "left by one that was stopped\n", 0)
	if n, err := f.Copy(plan, func(p string) error {
		if fi, err := os.Lstat(p); err != nil || fi.Size() != 0 || fi.Mode().Perm() != 0o600 {
			t.Errorf("the service would append to the old file, or make one that others can read: %v", err)
		}
		return os.WriteFile(p, []byte(listed), 0o600)
	}); err != nil || f.get("copy") != listed || n != (Now{Time: f.now, Up: 2, OneWay: 1, SetUp: 1, Urgent: 1}) {
		t.Fatal(n, err)
	}
	if _, err := f.Copy(plan, func(string) error { return errors.New("no") }); err == nil || f.get("copy") != listed {
		t.Fatal("a copy that failed took the place of the last one")
	}
	// the service writes no file when it has no call: the copy says so, and does not keep the last one
	if n, err := f.Copy(plan, func(string) error { return nil }); err != nil || n.Up != 0 || f.get("copy") != "" {
		t.Fatal(n, err)
	}
}
