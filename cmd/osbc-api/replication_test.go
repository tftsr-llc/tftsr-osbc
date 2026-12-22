// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

type nopApplier struct{}

func (nopApplier) Apply(config.Config) error { return nil }

func testStore(t *testing.T) *cfgstore.Store {
	t.Helper()
	d := filepath.Join(t.TempDir(), "cfg")
	s, err := cfgstore.Open(d, nopApplier{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func statusFile(t *testing.T, role string, age time.Duration) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // a folder others read
		t.Fatal(err)
	}
	p := filepath.Join(d, "status.json")
	ts := time.Now().Add(-age).UTC().Format(time.RFC3339Nano)
	body := `{"time":"` + ts + `","conditions":[],"role":"` + role + `","term":1}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // a status file others read
		t.Fatal(err)
	}
	return p
}

func opts(t *testing.T, status string, uid int, uerr error) replicationOpts {
	t.Helper()
	return replicationOpts{statusFile: status, syncSock: filepath.Join(t.TempDir(), "s.sock"), replicaSock: filepath.Join(t.TempDir(), "r.sock"), haUser: "osbc-ha",
		uidOf: func(string) (int, error) { return uid, uerr }, logf: func(string, ...any) {}}
}

func TestTheRoleOfTheNodeComesFromTheStatusOfItsServiceUser(t *testing.T) {
	r := newReplicationRole(opts(t, statusFile(t, "standby", 0), os.Geteuid(), nil))
	if got, err := r(); err != nil || got != "standby" {
		t.Fatalf("%q %v", got, err)
	}
	// the file of another user is not believed
	r = newReplicationRole(opts(t, statusFile(t, "standby", 0), os.Geteuid()+1, nil))
	if _, err := r(); err == nil {
		t.Fatal("a status of another user was believed")
	}
}

func TestOnlyAStandbyWithAFreshStatusOpensTheStore(t *testing.T) {
	for role, want := range map[string]bool{"standby": true, "active": false, "promoting": false, "unknown": false} {
		f := newStandbyGate(newReplicationRole(opts(t, statusFile(t, role, 0), os.Geteuid(), nil)))
		if f() != want {
			t.Errorf("%s: %v", role, !want)
		}
	}
	old := newStandbyGate(newReplicationRole(opts(t, statusFile(t, "standby", time.Minute), os.Geteuid(), nil)))
	if old() {
		t.Error("a role that is a minute old opened the store")
	}
	none := newStandbyGate(newReplicationRole(opts(t, filepath.Join(t.TempDir(), "nothing"), os.Geteuid(), nil)))
	if none() {
		t.Error("no status opened the store")
	}
}

func TestReplicationIsOffWithoutTheServiceUser(t *testing.T) {
	var logged []string
	for name, o := range map[string]replicationOpts{
		"unknown user": opts(t, "x", 0, errors.New("no such user")),
		"root":         opts(t, "x", 0, nil),
		"unmapped":     opts(t, "x", 65534, nil),
		"our own":      opts(t, "x", os.Geteuid(), nil),
	} {
		o.logf = func(f string, a ...any) { logged = append(logged, f) }
		o.running = func() (config.Config, bool) { return config.Config{HA: &config.HA{NodeID: 1}}, true }
		cs := testStore(t)
		conds, stop := startReplication(context.Background(), cs, o)
		stop()
		if c := conds(); len(c) != 1 || c[0].ID != replica.OffID { // a node in a pair that does not replicate says so
			t.Errorf("%s: %+v", name, c)
		}
	}
	if len(logged) != 4 {
		t.Errorf("it did not say why: %v", logged)
	}
}

type fakeStaged struct {
	staged  bool
	dropped int
	err     error
}

func (f *fakeStaged) Staged() (string, bool) { return "d", f.staged }
func (f *fakeStaged) DropStaged() error {
	f.dropped++
	return f.err
}

func TestANodeThatIsActiveDropsWhatWasOfferedToItAndAStandbyKeepsIt(t *testing.T) {
	for role, want := range map[string]int{"active": 1, "standby": 0, "promoting": 0, "unknown": 0} {
		f := &fakeStaged{staged: true}
		dropOnce(f, func() (string, error) { return role, nil }, func(string, ...any) {})
		if f.dropped != want {
			t.Errorf("%s: dropped %d", role, f.dropped)
		}
	}
	f := &fakeStaged{staged: false}
	dropOnce(f, func() (string, error) { return "active", nil }, func(string, ...any) {})
	if f.dropped != 0 {
		t.Error("dropped what was not there")
	}
	f = &fakeStaged{staged: true}
	dropOnce(f, func() (string, error) { return "", errors.New("old") }, func(string, ...any) {})
	if f.dropped != 0 {
		t.Error("dropped on a status that is not known")
	}
}

func TestTheUserThatWasCheckedIsTheOneThatIsTrusted(t *testing.T) {
	n := 0
	o := opts(t, statusFile(t, "standby", 0), os.Geteuid()+1, nil)
	o.uidOf = func(string) (int, error) {
		n++
		if n == 1 {
			return os.Geteuid() + 1, nil // the user at the start
		}
		return os.Geteuid(), nil // the name later resolves to the user that owns the file
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := testStore(t)
	_, stop := startReplication(ctx, cs, o)
	defer stop()
	sh, err := config.ParseShared(strings.NewReader("{}"))
	if err != nil {
		t.Skipf("an empty shared part is not one: %v", err)
	}
	if err := cs.Stage([]byte("{}"), sh.Digest()); !errors.Is(err, cfgstore.ErrNotStandby) {
		t.Fatalf("a status of another user than the one checked was believed: %v", err)
	}
}

func TestTheAlarmStateOfTheActiveNodeIsTakenStrictly(t *testing.T) {
	eng, err := alarm.New(filepath.Join(t.TempDir(), "alarms.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	eng.SetHeldGate(func() bool { return true })
	adopt := adoptAlarmState(eng)
	good := `{"next":5000,"acks":[{"id":"license.grace","by":"ann","at":"2026-12-05T12:00:00Z"}]}`
	if err := adopt([]byte(good)); err != nil {
		t.Fatal(err)
	}
	_ = eng.Raise("license.grace", "", "x")
	if a := eng.Active()[0]; !a.Acked || a.Seq < 5000 {
		t.Fatalf("%+v", a)
	}
	for name, doc := range map[string]string{
		"unknown field": `{"next":5,"x":1}`,
		"trailing":      good + ` {}`,
		"not json":      `nope`,
		"wrong type":    `{"next":"5"}`,
		"unknown alarm": `{"next":5,"acks":[{"id":"nope","by":"a","at":"2026-12-05T12:00:00Z"}]}`,
	} {
		err := adopt([]byte(doc))
		if err == nil || !strings.HasPrefix(err.Error(), "alarm: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestANodeInAPairThatDoesNotReplicateRaisesTheAlarm(t *testing.T) {
	pair := config.Config{HA: &config.HA{NodeID: 1}}
	conds := replicationOffConds(func() (config.Config, bool) { return pair, true })
	if c := conds(); len(c) != 1 || c[0].ID != replica.OffID || c[0].Detail == "" {
		t.Fatalf("%+v", c)
	}
	for name, run := range map[string]func() (config.Config, bool){
		"no HA":      func() (config.Config, bool) { return config.Config{}, true },
		"no running": func() (config.Config, bool) { return config.Config{}, false },
	} {
		if c := replicationOffConds(run)(); len(c) != 0 {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestWhenReplicationCannotStartTheAlarmIsWhatIsReturned(t *testing.T) {
	o := opts(t, "x", 0, errors.New("no such user"))
	o.running = func() (config.Config, bool) { return config.Config{HA: &config.HA{NodeID: 1}}, true }
	cs := testStore(t)
	conds, stop := startReplication(context.Background(), cs, o)
	stop()
	if c := conds(); len(c) != 1 || c[0].ID != replica.OffID {
		t.Fatalf("a node that does not replicate says nothing: %+v", c)
	}
}

func TestTheCountOfDialogsIsTheOneTheHelperPublishedAndOnlyWhenItIsKnown(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	good := sigstatus.Status{Dialogs: &sigstatus.DialogsInfo{Time: now.Add(-20 * time.Second), Count: 17}}
	n, at, ok := ownDialogs(func() (sigstatus.Status, error) { return good, nil })
	if !ok || n != 17 || !at.Equal(now.Add(-20*time.Second)) {
		t.Fatalf("%d %v %v", n, at, ok)
	}
	for name, read := range map[string]func() (sigstatus.Status, error){
		"an error":   func() (sigstatus.Status, error) { return good, errors.New("stale") },
		"no listing": func() (sigstatus.Status, error) { return sigstatus.Status{}, nil },
		"a negative one": func() (sigstatus.Status, error) {
			return sigstatus.Status{Dialogs: &sigstatus.DialogsInfo{Count: -1}}, nil
		},
	} {
		if _, _, ok := ownDialogs(read); ok {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestTheCountOfTheActiveNodeIsTakenAtTheTimeItArrivesAndABadOneIsRefusedInTheWordsTheActiveNodeKnows(t *testing.T) {
	w := &replica.CallWatch{}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	take := adoptCalls(w, func() time.Time { return now })
	if err := take(30); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ { // this node holds none for long enough to be behind, so the count was taken
		at := now.Add(time.Duration(i) * 10 * time.Second)
		_ = w.Told(at, 30)
		w.Step(at, "standby", 0, at, true)
	}
	if len(w.Conditions()) == 0 {
		t.Fatal("the count was not taken")
	}
	if err := take(-5); err == nil || !strings.HasPrefix(err.Error(), "calls: ") {
		t.Fatalf("%v", err)
	}
}

func TestTheWatchOfTheCallsGivesItsAlarmsWithThoseOfTheSender(t *testing.T) {
	ids := replica.IDs()
	for _, want := range replica.CallIDs() {
		found := false
		for _, id := range ids {
			found = found || id == want
		}
		if !found {
			t.Errorf("%s is not among the alarms the replication decides: an alarm of an earlier run would not end when replication is off", want)
		}
	}
}

func TestOverviewRoleOnlyForAHostWithAPair(t *testing.T) {
	var asked int
	role := func() (string, error) { asked++; return "standby", nil }
	solo := func() (config.Config, bool) { return config.Config{}, true }
	pair := func() (config.Config, bool) { return config.Config{HA: &config.HA{NodeID: 1}}, true }
	if _, conf, _ := overviewRoleOf(solo, role)(); conf || asked != 0 {
		t.Errorf("a host without a pair: configured %v, asked %d", conf, asked)
	}
	r, conf, err := overviewRoleOf(pair, role)()
	if !conf || err != nil || r != "standby" {
		t.Errorf("a node of a pair: %q %v %v", r, conf, err)
	}
	bad := func() (string, error) { return "", errors.New("stale") }
	if _, conf, err := overviewRoleOf(pair, bad)(); !conf || err == nil {
		t.Errorf("a role that cannot be read: %v %v", conf, err)
	}
}

func TestTheOverviewInfoOfThePairIsMadeFromTheConfigurationAndTheStatus(t *testing.T) {
	cfg := config.Config{HA: &config.HA{NodeID: 2, Link: config.HAPath{Local: "172.16.0.2", Peer: "172.16.0.1"}, VIPs: []string{"192.0.2.20/24"}, ManagementVIP: "10.0.0.20/24",
		Fence: &config.HAFence{Method: "redfish"}, OnFenceFailure: "promote"}}
	pair := &ha.PairStatus{Peer: ha.PairPeer{Role: "active", Quiesced: "no"}, Switchover: ha.PairSwitch{State: "idle"}}
	read := func() (ha.NodeStatus, error) { return ha.NodeStatus{Role: "standby", Term: 9, Pair: pair}, nil }
	f := haInfoOf(func() (config.Config, bool) { return cfg, true }, read)
	got := f()
	if !got.Configured || got.NodeID != 2 || got.Role != "standby" || got.Term != 9 || got.Pair != pair || got.PeerAddress != "172.16.0.1" ||
		len(got.VIPs) != 1 || got.ManagementVIP != "10.0.0.20/24" || !got.FenceConfigured || got.FenceMethod != "redfish" || got.OnFenceFailure != "promote" {
		t.Errorf("%+v", got)
	}
	// a status that cannot be read: the configuration's values, and the rest unknown
	bad := haInfoOf(func() (config.Config, bool) { return cfg, true }, func() (ha.NodeStatus, error) { return ha.NodeStatus{}, ha.ErrStatusStale })()
	if !bad.Configured || bad.Role != "unknown" || bad.Pair != nil || bad.Term != 0 || bad.PeerAddress != "172.16.0.1" {
		t.Errorf("%+v", bad)
	}
	// no pair, or no running configuration: nothing is read
	called := false
	spy := func() (ha.NodeStatus, error) { called = true; return ha.NodeStatus{}, nil }
	for _, c := range []func() (config.Config, bool){func() (config.Config, bool) { return config.Config{}, true }, func() (config.Config, bool) { return cfg, false }} {
		if i := haInfoOf(c, spy)(); i.Configured || called {
			t.Errorf("%+v %v", i, called)
		}
	}
}

func TestTheRecordsOfTheActiveNodeAreTakenStrictlyAndMarkedAsItsOwn(t *testing.T) {
	st, err := cdr.Open(cdr.Options{Dir: filepath.Join(t.TempDir(), "peer")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	adopt := adoptPeerCDRs(st, "node2")
	at := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	good := cdr.Record{ID: "000000000000000000000001", CallID: "c", StartTime: at, EndTime: at.Add(time.Second), Direction: cdr.DirOutbound, Src: "192.0.2.1:5060", SrcTransport: "udp",
		Status: 200, Answered: true, EndCause: cdr.CauseCallerHangup}
	if err := adopt([]cdr.Record{good}); err != nil {
		t.Fatal(err)
	}
	p, _ := st.Query(cdr.Filter{}, "", 10)
	if len(p.Records) != 1 || p.Records[0].SourceNode != "node2" {
		t.Fatalf("%+v", p.Records)
	}
	bad := good
	bad.ID, bad.EndCause = "000000000000000000000002", "angry"
	// a record of a kind this version does not know is skipped (and counted), and the batch is not refused for it
	if err := adopt([]cdr.Record{bad}); err != nil {
		t.Fatalf("a bad record stopped the batch: %v", err)
	}
	if p, _ := st.Query(cdr.Filter{}, "", 10); len(p.Records) != 1 {
		t.Fatalf("a bad record was taken: %+v", p.Records)
	}
	big := make([]cdr.Record, cdr.MaxBatchRecords+1)
	if err := adopt(big); err == nil || !strings.HasPrefix(err.Error(), "cdr: ") {
		t.Fatalf("a batch over the limit was taken, or refused in words that do not reach the active node: %v", err)
	}
}

func TestReplicationOptsHaveNoCDRByDefault(t *testing.T) {
	o := opts(t, statusFile(t, "standby", 0), 1, nil)
	if o.cdrSource != nil || o.cdrAdopt != nil {
		t.Fatal("records are replicated without being asked")
	}
}
