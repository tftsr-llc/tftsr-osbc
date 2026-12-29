// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

func (f *fakeAlarms) detail(id string) string {
	for _, c := range f.conds {
		if c.ID == id {
			return c.Detail
		}
	}
	return ""
}

func settingsRuntime() Runtime {
	a := netip.MustParseAddr
	return Runtime{NodeID: 1, Link: RuntimePath{Local: a("172.16.0.1"), Peer: a("172.16.0.2")}, Second: RuntimePath{Local: a("10.0.0.5"), Peer: a("10.0.0.6")},
		Gateway: a("192.0.2.1"), VIPs: []RuntimeVIP{{Iface: "eno2", Prefix: netip.MustParsePrefix("192.0.2.20/24")}}, PolicyName: "hold", HeartbeatMS: 400, DeadMS: 2400}
}

func writeSettings(t *testing.T, path string, rt Runtime) string {
	t.Helper()
	b, err := rt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := rt.Sum()
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// settingsRig is a node with a watch of its runtime file, which holds what the node runs on.
func settingsRig(t *testing.T) (*rig, *Settings, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a folder
		t.Fatal(err)
	}
	path := filepath.Join(dir, "runtime.json")
	writeSettings(t, path, settingsRuntime())
	return newRig(t, 1), &Settings{Path: path, Loaded: settingsRuntime()}, path
}

func (r *rig) makeActive(t *testing.T) {
	t.Helper()
	r.peers.p = seenStandby()
	r.settle()
	if r.n.State().Role != Active {
		t.Fatalf("not active: %+v", r.n.State())
	}
}

// look runs a step after d and says whether the service should restart.
func (r *rig) look(s *Settings, d time.Duration) bool {
	_ = r.step(d)
	return s.Look(r.n)
}

func TestAFileThatIsTheOneTheServiceRunsOnRestartsNothing(t *testing.T) {
	r, s, _ := settingsRig(t)
	r.makeActive(t)
	sum, _ := settingsRuntime().Sum()
	if done, err := r.n.ApplySettings(sum); done || err == nil {
		t.Fatalf("answered before the file was read: %v %v", done, err)
	}
	for i := 0; i < 400; i++ {
		if r.look(s, time.Second) {
			t.Fatal("restarted")
		}
	}
	if done, err := r.n.ApplySettings(sum); !done || err != nil {
		t.Fatalf("nothing waits: %v %v", done, err)
	}
	// settings the node has not seen yet (the file was written a moment ago) are not "done": the caller would never ask again
	if done, err := r.n.ApplySettings(strings.Repeat("1", 64)); done || err == nil {
		t.Fatalf("other settings are done: %v %v", done, err)
	}
}

// The flaw this is for: the active node must not give the role away because its settings changed, before the standby holds the configuration.
func TestAnActiveNodeKeepsTheRoleWhenItsSettingsChangeUntilItIsTold(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	sum := writeSettings(t, path, rt)
	for i := 0; i < 180; i++ {
		if r.look(s, time.Second) || r.n.State().Role != Active {
			t.Fatalf("the role was given away at %d s: %+v", i, r.n.State())
		}
	}
	if done, err := r.n.ApplySettings(strings.Repeat("0", 64)); done || err == nil {
		t.Fatalf("told of other settings than the ones that wait: %v %v", done, err)
	}
	if done, err := r.n.ApplySettings(sum); done || err != nil {
		t.Fatalf("%v %v", done, err)
	}
	if r.look(s, time.Second) || r.n.State().Role != Standby || !r.n.State().HandedOver {
		t.Fatalf("no hand-over, or a restart before the peer took the role: %+v", r.n.State())
	}
	r.peers.p.Role, r.peers.p.Term = Active, 99
	if !r.look(s, 2*time.Second) {
		t.Fatal("no restart after the peer took the role")
	}
}

func TestTheSettingsAreHandedOverOnlyToAStandbyThatCanTakeTheRole(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	sum := writeSettings(t, path, rt)
	for i := 0; i < 130; i++ {
		r.look(s, time.Second)
	}
	r.peers.p.Ready = false // it is restarting on its own new settings
	if done, err := r.n.ApplySettings(sum); done || err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("%v %v", done, err)
	}
	if r.look(s, time.Second); r.n.State().Role != Active {
		t.Fatal("handed over")
	}
}

func TestAStandbyWithAnActivePeerRestartsAtOnce(t *testing.T) {
	r, s, path := settingsRig(t)
	r.peers.p = seenStandby()
	r.peers.p.Role, r.peers.p.Term = Active, 5
	r.settle()
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	writeSettings(t, path, rt)
	if !r.look(s, 2*time.Second) {
		t.Fatal("no restart")
	}
}

// Two nodes that do not hear each other because an address was wrong: neither is active, and the new address is only used after a restart.
func TestAStandbyWithNoActivePeerRestartsAfterAWhile(t *testing.T) {
	r, s, path := settingsRig(t)
	r.settle()
	rt := settingsRuntime()
	rt.Link.Peer = netip.MustParseAddr("172.16.0.3")
	writeSettings(t, path, rt)
	if r.look(s, 2*time.Second) {
		t.Fatal("restarted at once")
	}
	if !r.look(s, settingsWait+time.Second) {
		t.Fatal("no restart")
	}
}

// lone makes the node active and then its peer silent.
func lone(t *testing.T, r *rig) {
	t.Helper()
	r.makeActive(t)
	r.peers.p = Peer{}
	r.settle()
	if r.n.State().Role != Active {
		t.Fatal("not active")
	}
}

// A restart of an active node that hears no peer may leave no active node at all (the fence of a dead BMC fails, the new policy is to hold): it is never done by itself.
func TestALoneActiveNodeNeverRestartsByItself(t *testing.T) {
	for name, change := range map[string]func(*Runtime){
		"timing": func(rt *Runtime) { rt.HeartbeatMS, rt.DeadMS = 500, 3000 },
		"path":   func(rt *Runtime) { rt.Link.Peer = netip.MustParseAddr("172.16.0.3") },
		"policy": func(rt *Runtime) { rt.PolicyName = "promote" },
	} {
		for _, heard := range []bool{true, false} {
			r, s, path := settingsRig(t)
			if heard {
				lone(t, r)
			} else {
				r.n.Policy, r.n.Fence = PromoteOnFenceFailure, nil
				for i := 0; i < 20 && r.n.State().Role != Active; i++ {
					_ = r.step(4 * time.Second)
				}
			}
			rt := settingsRuntime()
			change(&rt)
			writeSettings(t, path, rt)
			for i := 0; i < 400; i++ {
				if r.look(s, time.Second) || r.n.State().Role != Active {
					t.Fatalf("%s, heard %v: the role was given up", name, heard)
				}
			}
			if d := r.al.detail("ha.settings.pending"); !strings.Contains(d, "systemctl restart osbc-ha") {
				t.Fatalf("%s: the alarm does not say what to do: %q", name, d)
			}
		}
	}
}

// activeWithNewSettings is an active node, past the rest after a change of role, with settings that wait.
func activeWithNewSettings(t *testing.T) (*rig, *Settings, string, string) {
	t.Helper()
	r, s, path := settingsRig(t)
	r.makeActive(t)
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	sum := writeSettings(t, path, rt)
	for i := 0; i < 130; i++ {
		r.look(s, time.Second)
	}
	return r, s, path, sum
}

// A standby that says it is ready and cannot take the addresses: the role comes back, and is not given away for the same settings again and again.
func TestAHandOverForSettingsThatThePeerDidNotTakeIsNotRepeated(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	hands, prev := 0, Active
	for i := 0; i < 1200; i++ {
		if r.look(s, time.Second) {
			t.Fatal("restarted")
		}
		if i%35 == 0 {
			_, _ = r.n.ApplySettings(sum)
		}
		role := r.n.State().Role
		if prev == Active && role != Active {
			hands++
		}
		prev = role
	}
	if hands != 1 || prev != Active {
		t.Fatalf("%d hand-overs, %v at the end", hands, prev)
	}
	if d := r.al.detail("ha.settings.pending"); !strings.Contains(d, "did not take the role") {
		t.Fatalf("%q", d)
	}
	if err := r.n.RequestSwitchover(); err != nil { // an operator may still try
		t.Fatal(err)
	}
}

func TestAReleaseThatFailsIsNotRepeatedForTheSameSettings(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	r.vip.releaseErr = errors.New("busy")
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	r.look(s, time.Second)
	r.vip.releaseErr = nil
	for i := 0; i < 60; i++ {
		r.look(s, time.Second)
	}
	if _, err := r.n.ApplySettings(sum); err == nil || r.n.State().Role != Active {
		t.Fatalf("%v %+v", err, r.n.State())
	}
}

// Another change of the settings after the word: it was not for these.
func TestTheWordForSettingsEndsWhenTheyChangeAgain(t *testing.T) {
	r, s, path, sum := activeWithNewSettings(t)
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 450, 3000
	writeSettings(t, path, rt)
	r.now = r.now.Add(time.Second)
	s.Look(r.n) // the file is read before the next decision
	if r.look(s, time.Second); r.n.State().Role != Active {
		t.Fatal("the role was given away with the word for the settings of before")
	}
}

func TestAHandOverForSettingsSaysSo(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	r.look(s, time.Second)
	if c := r.n.Pair().LastChange; c == nil || !strings.Contains(c.Reason, "settings") || strings.Contains(c.Reason, "operator") {
		t.Fatalf("%+v", c)
	}
}

func TestAFileThatStaysUnreadableIsAnAlarm(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 310; i++ {
		r.look(s, time.Second)
	}
	if d := r.al.detail("ha.settings.pending"); !strings.Contains(d, "cannot be read") {
		t.Fatalf("%q", d)
	}
}

func TestSettingsThatGoBackAreNotWaitingAnyMore(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	writeSettings(t, path, rt)
	for i := 0; i < 400; i++ {
		r.look(s, time.Second)
	}
	if !r.al.has("ha.settings.pending") {
		t.Fatal("no alarm")
	}
	writeSettings(t, path, settingsRuntime()) // a commit that was not confirmed was reverted
	r.look(s, 2*time.Second)
	r.look(s, time.Second)
	if r.al.has("ha.settings.pending") {
		t.Fatal("the alarm stays")
	}
	if sum, _ := settingsRuntime().Sum(); true {
		if done, err := r.n.ApplySettings(sum); !done || err != nil {
			t.Fatalf("%v %v", done, err)
		}
	}
}

// A file that is gone, damaged or not the applier's is not a reason to give the role away, and neither is it "nothing waits".
func TestAFileThatCannotBeReadRestartsNothing(t *testing.T) {
	r, s, path := settingsRig(t)
	r.peers.p = seenStandby()
	r.peers.p.Role, r.peers.p.Term = Active, 5
	r.settle()
	var logged []string
	r.n.Logf = func(f string, _ ...any) { logged = append(logged, f) }
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 60; i++ {
		if r.look(s, time.Second) {
			t.Fatal("restarted on a damaged file")
		}
	}
	if len(logged) != 1 {
		t.Fatalf("logged %d times", len(logged))
	}
	if done, err := r.n.ApplySettings("x"); done || err == nil {
		t.Fatalf("%v %v", done, err)
	}
}

func TestTheServiceEndsWithItsOwnErrorWhenTheSettingsChanged(t *testing.T) {
	p := newLoopPair(t, true)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a folder
		t.Fatal(err)
	}
	path := filepath.Join(dir, "runtime.json")
	writeSettings(t, path, settingsRuntime())
	p.svc[1].Settings = &Settings{Path: path, Loaded: settingsRuntime()}
	p.svc[1].Control = &Control{Socket: sockPath(t), UID: 4242, Node: p.svc[1].Node} // it ends with the loop, not only with the signal to stop
	p.svc[1].Node.Crashes = OpenCrashNote(filepath.Join(dir, "crashes"), "boot-a", time.Now())
	p.start(t, 0)
	p.start(t, 1)
	within(t, "one active, one standby", func() bool {
		return p.svc[0].Node.State().Role == Active && p.svc[1].Node.State().Ready && p.svc[1].Node.State().Role == Standby
	})
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	writeSettings(t, path, rt)
	select {
	case err := <-p.done[1]:
		if !errors.Is(err, ErrSettingsChanged) || strings.Contains(err.Error(), "did not stop") {
			t.Fatalf("%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the service goes on")
	}
	if note := noteFile(t, dir); !strings.HasPrefix(note, "crashes-v1 boot-a ended") {
		t.Errorf("a start for new settings is no crash: %q", note)
	}
	if p.svc[0].Node.State().Role != Active {
		t.Fatal("the active node lost the role")
	}
}

type fakeSettings struct {
	fakeSwitch
	got  string
	done bool
	serr error
}

func (f *fakeSettings) ApplySettings(sum string) (bool, error) { f.got = sum; return f.done, f.serr }

func TestTheControlSocketTellsThatTheStandbyHoldsTheConfiguration(t *testing.T) {
	asUID(t, 4242)
	f := &fakeSettings{done: true}
	p := startControl(t, 4242, f)
	sum := strings.Repeat("ab", 32)
	if done, err := AskSettings(context.Background(), p, 4242, sum); !done || err != nil || f.got != sum || f.calls != 0 {
		t.Fatalf("%v %v %q", done, err, f.got)
	}
	f.done = false
	if done, err := AskSettings(context.Background(), p, 4242, sum); done || err != nil {
		t.Fatalf("%v %v", done, err)
	}
	f.serr = errors.New("the standby says it is not ready to take over")
	var re *SyncRefused
	if _, err := AskSettings(context.Background(), p, 4242, sum); !errors.As(err, &re) || !strings.Contains(re.Reason, "not ready") {
		t.Fatalf("%v", err)
	}
	f.got = ""
	for _, bad := range []string{"", "xyz", strings.Repeat("AB", 32), sum + "0"} {
		if _, err := AskSettings(context.Background(), p, 4242, bad); err == nil || f.got != "" {
			t.Errorf("%q was taken", bad)
		}
	}
}

// epochPeers is a peer whose process can start again.
type epochPeers struct {
	*fakePeers
	epoch uint64
}

func (e *epochPeers) PeerEpoch() uint64 { return e.epoch }

// The standby takes the same change by starting again. Until it has, its last "ready" is the word of a process that is about to end.
func TestTheRoleIsNotHandedToAStandbyThatHasNotStartedAgainOnTheSharedChange(t *testing.T) {
	r, s, path := settingsRig(t)
	ep := &epochPeers{r.peers, 7}
	r.n.Peers = ep
	r.makeActive(t)
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	sum := writeSettings(t, path, rt)
	for i := 0; i < 130; i++ {
		r.look(s, time.Second)
	}
	if _, err := r.n.ApplySettings(sum); err == nil || !strings.Contains(err.Error(), "started again") {
		t.Fatalf("%v", err)
	}
	ep.epoch = 8
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	// a change of the node's own part alone does not make the standby start again
	r2, s2, path2 := settingsRig(t)
	r2.n.Peers = &epochPeers{r2.peers, 7}
	r2.makeActive(t)
	rt = settingsRuntime()
	rt.Second.Peer = netip.MustParseAddr("10.0.0.7")
	sum = writeSettings(t, path2, rt)
	for i := 0; i < 130; i++ {
		r2.look(s2, time.Second)
	}
	if _, err := r2.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
}

// New addresses of a heartbeat path: the path is down until this node starts again on them, so the hand-over cannot wait for both.
func TestAChangeOfAPathIsHandedOverOnTheOtherPath(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	rt := settingsRuntime()
	rt.Link = RuntimePath{Local: netip.MustParseAddr("172.16.1.1"), Peer: netip.MustParseAddr("172.16.1.2")}
	sum := writeSettings(t, path, rt)
	for i := 0; i < 130; i++ {
		r.look(s, time.Second)
	}
	r.peers.p.OnLink = false
	if err := r.n.RequestSwitchover(); err == nil {
		t.Fatal("an operator's switchover needs both paths")
	}
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	if r.look(s, time.Second); r.n.State().Role != Standby {
		t.Fatal("no hand-over")
	}
	// any other change waits for both paths
	r, s, _, sum = activeWithNewSettings(t)
	r.peers.p.OnLink = false
	if _, err := r.n.ApplySettings(sum); err == nil {
		t.Fatal("asked on one path")
	}
	r.look(s, time.Second)
}

func TestTheAlarmSaysThatTheReleaseFailedAndNotThatThePeerDidNotTakeTheRole(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	r.vip.releaseErr = errors.New("busy")
	_, _ = r.n.ApplySettings(sum)
	r.look(s, time.Second)
	r.vip.releaseErr = nil
	for i := 0; i < 310; i++ {
		r.look(s, time.Second)
	}
	if d := r.al.detail("ha.settings.pending"); !strings.Contains(d, "could not release") || strings.Contains(d, "did not take") {
		t.Fatalf("%q", d)
	}
}

func TestANodeSaysWhetherItRunsOnSettings(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	old, _ := settingsRuntime().Sum()
	if ok, err := r.n.RunsOn(old); ok || err == nil {
		t.Fatalf("before the file was read: %v %v", ok, err)
	}
	r.look(s, time.Second)
	if ok, err := r.n.RunsOn(old); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	rt := settingsRuntime()
	rt.HeartbeatMS, rt.DeadMS = 500, 3000
	sum := writeSettings(t, path, rt)
	if ok, _ := r.n.RunsOn(sum); ok {
		t.Fatal("runs on settings it has not seen")
	}
	r.look(s, 2*time.Second)
	if ok, _ := r.n.RunsOn(sum); ok {
		t.Fatal("runs on settings that wait")
	}
}

func (f *fakeSettings) RunsOn(sum string) (bool, error) { f.got = sum; return f.done, f.serr }

func TestTheControlSocketSaysWhetherTheNodeRunsOnSettings(t *testing.T) {
	asUID(t, 4242)
	f := &fakeSettings{done: true}
	p := startControl(t, 4242, f)
	sum := strings.Repeat("cd", 32)
	if ok, err := AskRunsOn(context.Background(), p, 4242, sum); !ok || err != nil || f.got != sum {
		t.Fatalf("%v %v", ok, err)
	}
	f.done = false
	if ok, err := AskRunsOn(context.Background(), p, 4242, sum); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
}

// The standby had started again on a shared change that this node still waits for. A change on top of it that it does not have to take makes it start again never.
func TestTheWaitForTheStandbyToStartAgainEnds(t *testing.T) {
	r, s, path := settingsRig(t)
	ep := &epochPeers{r.peers, 7}
	r.n.Peers = ep
	r.makeActive(t)
	rt := settingsRuntime()
	rt.PolicyName = "promote"
	writeSettings(t, path, rt)
	r.look(s, time.Second)
	ep.epoch = 8
	for i := 0; i < 130; i++ {
		r.look(s, time.Second)
	}
	rt.Second.Peer = netip.MustParseAddr("10.0.0.7")
	sum := writeSettings(t, path, rt)
	r.look(s, 2*time.Second)
	if _, err := r.n.ApplySettings(sum); err == nil {
		t.Fatal("not refused at first: the standby may be about to start again")
	}
	r.look(s, settingsPeerWait+time.Second)
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatalf("refused for ever: %v", err)
	}
}

// A node that starts again on new addresses must hear its peer on a path that did not change, or it takes the healthy peer for dead and powers it off.
func TestANodeDoesNotStartAgainDeaf(t *testing.T) {
	link := func(rt *Runtime) {
		rt.Link = RuntimePath{Local: netip.MustParseAddr("172.16.1.1"), Peer: netip.MustParseAddr("172.16.1.2")}
	}
	second := func(rt *Runtime) {
		rt.Second = RuntimePath{Local: netip.MustParseAddr("10.0.1.5"), Peer: netip.MustParseAddr("10.0.1.6")}
	}
	both := func(rt *Runtime) { link(rt); second(rt) }
	for _, c := range []struct {
		name             string
		change           func(*Runtime)
		onLink, onSecond bool
		ok               bool
	}{
		{"link changed, link alone alive", link, true, false, false},
		{"link changed, second alive", link, false, true, true},
		{"second changed, second alone alive", second, false, true, false},
		{"second changed, link alive", second, true, false, true},
		{"both changed, both alive", both, true, true, false},
	} {
		rt := settingsRuntime()
		c.change(&rt)
		// the active node
		r, s, path := settingsRig(t)
		r.makeActive(t)
		sum := writeSettings(t, path, rt)
		for i := 0; i < 130; i++ {
			r.look(s, time.Second)
		}
		r.peers.p.OnLink, r.peers.p.OnSecond = c.onLink, c.onSecond
		_, err := r.n.ApplySettings(sum)
		if (err == nil) != c.ok {
			t.Errorf("%s: active: %v", c.name, err)
		}
		if r.look(s, time.Second); (r.n.State().Role == Standby) != c.ok {
			t.Errorf("%s: active: role %v", c.name, r.n.State().Role)
		}
		// the standby
		r, s, path = settingsRig(t)
		r.peers.p = seenStandby()
		r.peers.p.Role, r.peers.p.Term = Active, 5
		r.settle()
		r.peers.p.OnLink, r.peers.p.OnSecond = c.onLink, c.onSecond
		writeSettings(t, path, rt)
		again := false
		for i := 0; i < 400 && !again; i++ {
			again = r.look(s, time.Second)
		}
		if again != c.ok {
			t.Errorf("%s: standby: started again %v", c.name, again)
		}
		if d := r.al.detail("ha.settings.pending"); !c.ok && !strings.Contains(d, "one path at a time") {
			t.Errorf("%s: standby: %q", c.name, d)
		}
	}
}

// ctxVIP remembers whether a release had a limit.
type ctxVIP struct {
	*fakeVIP
	limited bool
}

func (v *ctxVIP) Release(ctx context.Context) error {
	_, v.limited = ctx.Deadline()
	return v.fakeVIP.Release(ctx)
}

func TestTheReleaseOfAHandOverHasALimit(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	v := &ctxVIP{fakeVIP: r.vip}
	r.n.VIP = v
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	if r.look(s, time.Second); r.n.State().Role != Standby || !v.limited {
		t.Fatalf("%+v, limited %v", r.n.State(), v.limited)
	}
}

// A change that a standby may not take now waits as long as it must. When the active peer is not heard for a moment, or its service starts again, that is no reason to
// start again deaf: the network comes back, and this node would power off a healthy peer that it does not hear.
func TestAChangeOfThePathsThatWaitsIsNotTakenWhenThePeerIsLost(t *testing.T) {
	link := RuntimePath{Local: netip.MustParseAddr("172.16.1.1"), Peer: netip.MustParseAddr("172.16.1.2")}
	second := RuntimePath{Local: netip.MustParseAddr("10.0.1.5"), Peer: netip.MustParseAddr("10.0.1.6")}
	both, one := settingsRuntime(), settingsRuntime()
	both.Link, both.Second, one.Link = link, second, link
	notReady := seenStandby()
	notReady.Ready = false
	for _, c := range []struct {
		name  string
		rt    Runtime
		other bool // the second path is up while the change waits
		then  Peer
	}{
		{"both paths, nobody heard", both, true, Peer{}},
		{"both paths, the peer's service starts again", both, true, notReady},
		{"the link with the second path down, nobody heard", one, false, Peer{}},
	} {
		r, s, path := settingsRig(t)
		r.peers.p = seenStandby()
		r.peers.p.Role, r.peers.p.Term, r.peers.p.OnSecond = Active, 5, c.other
		r.settle()
		writeSettings(t, path, c.rt)
		for i := 0; i < 60; i++ {
			if r.look(s, time.Second) {
				t.Fatalf("%s: started again with an active peer", c.name)
			}
		}
		r.gw, r.peers.p = false, c.then
		for i := 0; i < 60; i++ {
			if r.look(s, time.Second) {
				t.Fatalf("%s: started again deaf after %d s", c.name, i)
			}
		}
	}
}

// The alarm tells the operator to start the service again only where that is safe.
func TestTheAlarmOffersARestartOnNewPathsOnlyWhenTheOtherPathIsUp(t *testing.T) {
	for _, c := range []struct {
		name string
		peer func(*Peer)
		want string
		not  string
	}{
		{"the other path up", func(*Peer) {}, "restart the HA service on the standby, wait until it is heard again, and then restart it on this node", "do not restart"},
		{"the other path down", func(p *Peer) { p.OnSecond = false }, "do not restart the HA service", "systemctl"},
		{"nobody heard", func(p *Peer) { *p = Peer{} }, "then waits as a standby until it hears the peer on them or a person takes over by hand", "on the standby, wait"},
	} {
		r, s, path := settingsRig(t)
		r.makeActive(t)
		rt := settingsRuntime()
		rt.Link = RuntimePath{Local: netip.MustParseAddr("172.16.1.1"), Peer: netip.MustParseAddr("172.16.1.2")}
		writeSettings(t, path, rt)
		c.peer(&r.peers.p)
		for i := 0; i < 310; i++ {
			r.look(s, time.Second)
		}
		d := r.al.detail("ha.settings.pending")
		if !strings.Contains(d, c.want) || strings.Contains(d, c.not) {
			t.Errorf("%s: %q", c.name, d)
		}
		// on an appliance nobody is root: the way out is a command of the console, and it is not cut off
		if len(d) > alarm.MaxDetail || !strings.Contains(d, "do not restart") && !strings.Contains(d, "console: service restart ha;") {
			t.Errorf("%s: %d bytes: %q", c.name, len(d), d)
		}
	}
}

// After a hand-over that failed, a restart of the active node would lose the memory of it, and with it the way to take the role back from a peer that cannot take it.
func TestTheAlarmOffersNoRestartAfterAHandOverThatFailed(t *testing.T) {
	for _, paths := range []bool{false, true} {
		r, s, path := settingsRig(t)
		r.makeActive(t)
		rt := settingsRuntime()
		rt.PolicyName = "promote"
		if paths {
			rt = settingsRuntime()
			rt.Link = RuntimePath{Local: netip.MustParseAddr("172.16.1.1"), Peer: netip.MustParseAddr("172.16.1.2")}
		}
		sum := writeSettings(t, path, rt)
		for i := 0; i < 130; i++ {
			r.look(s, time.Second)
		}
		r.vip.releaseErr = errors.New("busy")
		if _, err := r.n.ApplySettings(sum); err != nil {
			t.Fatal(err)
		}
		r.look(s, time.Second)
		r.vip.releaseErr = nil
		for i := 0; i < 310; i++ {
			r.look(s, time.Second)
		}
		d := r.al.detail("ha.settings.pending")
		if !strings.Contains(d, "could not release") || strings.Contains(d, "systemctl") || !strings.Contains(d, "do not restart the HA service") {
			t.Errorf("paths %v: %q", paths, d)
		}
		// with a path changed a switchover may be refused, so another way to ask again is named
		if strings.Contains(d, "ask for a switchover") == paths || strings.Contains(d, "commit the addresses of before") != paths {
			t.Errorf("paths %v: %q", paths, d)
		}
		if !paths {
			continue
		}
		// the link carries the replication: the two nodes must reach each other on it before the standby can be asked again
		if !strings.Contains(d, "on both nodes, wait until ha.replica.behind has cleared") || !strings.Contains(d, "on the standby first") {
			t.Errorf("the link: %q", d)
		}
		// and it works
		writeSettings(t, path, settingsRuntime())
		r.look(s, 2*time.Second)
		writeSettings(t, path, rt)
		r.look(s, 2*time.Second)
		r.peers.p.OnLink = false
		if _, err := r.n.ApplySettings(sum); err != nil {
			t.Errorf("not asked again: %v", err)
		}
	}
}

// The addresses of a path may change when the node still hears its peer afterwards: on a path that it uses now, hears the peer on, and that stays. The node decides it
// with what it runs on, not with what waits in the file.
func TestANodeSaysWhetherTheAddressesOfThePathsMayChange(t *testing.T) {
	is := settingsRuntime()
	link := RuntimePath{Local: netip.MustParseAddr("172.16.1.1"), Peer: netip.MustParseAddr("172.16.1.2")}
	second := RuntimePath{Local: netip.MustParseAddr("10.0.1.5"), Peer: netip.MustParseAddr("10.0.1.6")}
	r, s, path := settingsRig(t)
	if _, err := r.n.PathsMayChange(is.Link, is.Second); err == nil {
		t.Fatal("answered before the file was read")
	}
	r.makeActive(t)
	wrong := is
	wrong.Link = link
	writeSettings(t, path, wrong) // a change of the link waits
	r.look(s, 2*time.Second)
	r.look(s, 2*time.Second)
	for _, c := range []struct {
		name             string
		onLink, onSecond bool
		link, second     RuntimePath
		ok               bool
	}{
		{"back to what it runs on", true, true, is.Link, is.Second, true},
		{"another address of the link", true, true, second, is.Second, true},
		{"both", true, true, link, second, false},
		{"the second, with the link back", true, true, is.Link, second, true},
		{"the link, heard on the link alone", true, false, link, is.Second, false},
		{"the second, with the link down", false, true, is.Link, second, false},
		{"back, heard on the second alone", false, true, is.Link, is.Second, true},
		{"both, nobody heard: nothing is lost", false, false, link, second, true},
	} {
		r.peers.p = seenStandby()
		r.peers.p.OnLink, r.peers.p.OnSecond = c.onLink, c.onSecond
		if ok, err := r.n.PathsMayChange(c.link, c.second); ok != c.ok || err != nil {
			t.Errorf("%s: %v %v", c.name, ok, err)
		}
	}
}

// A service that has just started has not had the time to hear its peer: that it does not is no answer.
func TestANodeThatHasJustStartedDoesNotSayThatNobodyIsHeard(t *testing.T) {
	is := settingsRuntime()
	r, s, _ := settingsRig(t)
	r.peers.p = Peer{}
	r.look(s, 100*time.Millisecond)
	if ok, err := r.n.PathsMayChange(is.Second, is.Link); ok || !errors.Is(err, ErrStarting) {
		t.Fatalf("%v %v", ok, err)
	}
	r.settle()
	if ok, err := r.n.PathsMayChange(is.Second, is.Link); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
}

func (f *fakeSettings) PathsMayChange(link, second RuntimePath) (bool, error) {
	f.got = link.Local.String() + " " + second.Peer.String()
	return f.done, f.serr
}

func TestTheControlSocketSaysWhetherThePathsMayChange(t *testing.T) {
	asUID(t, 4242)
	f := &fakeSettings{done: true}
	p := startControl(t, 4242, f)
	rt := settingsRuntime()
	rt.Second.Peer = netip.MustParseAddr("fd00::6")
	want := rt.Link.Local.String() + " fd00::6"
	if ok, err := AskPaths(context.Background(), p, 4242, rt.Link, rt.Second); !ok || err != nil || f.got != want {
		t.Fatalf("%v %v %q", ok, err, f.got)
	}
	f.done = false
	if ok, err := AskPaths(context.Background(), p, 4242, rt.Link, rt.Second); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	f.serr = ErrStarting
	if ok, err := AskPaths(context.Background(), p, 4242, rt.Link, rt.Second); ok || !errors.Is(err, ErrStarting) {
		t.Fatalf("%v %v", ok, err)
	}
	f.serr = errors.New("not yet")
	if ok, err := AskPaths(context.Background(), p, 4242, rt.Link, rt.Second); ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
	f.serr = nil
	for _, bad := range []string{"paths ", "paths 1.2.3.4 1.2.3.4 1.2.3.4", "paths 1.2.3.4 1.2.3.4 1.2.3.4 x"} {
		if _, err := LocalCall(context.Background(), p, 4242, []byte(bad), time.Second); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
