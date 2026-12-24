// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bothPaths is a pair that heard each other on the link and on the second path.
var bothPaths = [2]bool{true, true}

func fenced(uuid string) Runtime {
	return Runtime{NodeID: 1, Fence: &RuntimeFence{Method: "redfish", SystemUUID: uuid}}
}

func TestThePairThatHasHeardEachOtherIsRememberedAcrossARestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	rt := fenced(testUUID)
	r := OpenPairRecord(p, key, rt)
	if r.Formed() || !strings.Contains(r.Why(), "no record") {
		t.Fatalf("formed with no record: %q", r.Why())
	}
	must(t, r.Keep(bothPaths))
	if !r.Formed() {
		t.Error("not formed after it was kept")
	}
	if r := OpenPairRecord(p, key, rt); !r.Formed() || r.Why() != "" {
		t.Errorf("forgotten: %q", r.Why())
	}
	b, err := os.ReadFile(p) //nolint:gosec // a test path
	must(t, err)
	if bytes.Contains(b, key) || strings.Contains(string(b), testUUID) {
		t.Errorf("the record gives something away: %q", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if l, _ := os.ReadDir(filepath.Dir(p)); len(l) != 1 {
		t.Errorf("left behind: %v", l)
	}
}

// "Heard once" belongs to one pair: another key, this node with the other id or another machine behind the fence starts it again.
func TestARecordOfAnotherPairDoesNotCount(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	must(t, OpenPairRecord(p, key, fenced(testUUID)).Keep(bothPaths))
	other := append([]byte(nil), key...)
	other[0]++
	node2 := fenced(testUUID)
	node2.NodeID = 2
	for name, r := range map[string]*PairRecord{
		"another key":               OpenPairRecord(p, other, fenced(testUUID)),
		"another node id":           OpenPairRecord(p, key, node2),
		"another machine":           OpenPairRecord(p, key, fenced("4c4c4544-0042-5710-8052-b4c04f4d9999")),
		"another key, no fence now": OpenPairRecord(p, other, Runtime{NodeID: 1}),
	} {
		want := "another pair"
		if name == "another machine" {
			want = "another machine behind the fence"
		}
		if r.Formed() || !strings.Contains(r.Why(), want) {
			t.Errorf("%s: formed %v, %q", name, r.Formed(), r.Why())
		}
	}
	// what is not who the peer is does not start it again: how the machine is reached, and the case of its id
	same := fenced(strings.ToUpper(testUUID))
	same.Fence.Port, same.Fence.User, same.DeadMS = 8443, "other", 9000
	if !OpenPairRecord(p, key, same).Formed() {
		t.Error("another way to reach the same machine started it again")
	}
}

// With no fence there is no machine to be sure of: the pair is what counts. A fence that is added or points at another machine is not used before the nodes have heard
// each other with it.
func TestAFenceThatIsRemovedDoesNotMakeANewPair(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	none := Runtime{NodeID: 1}
	must(t, OpenPairRecord(p, key, fenced(testUUID)).Keep(bothPaths))
	if r := OpenPairRecord(p, key, none); !r.Formed() || r.Why() != "" {
		t.Errorf("the fence is removed: %q", r.Why())
	}
	r := handNode(t, 1, OpenPairRecord(p, key, none).Formed(), nil) // and the site chose to take over
	r.n.Policy = PromoteOnFenceFailure
	r.run(10 * time.Second)
	if !r.vip.held {
		t.Error("a pair that formed waits for a person because its fence was removed")
	}
	if !OpenPairRecord(p, key, fenced(testUUID)).Formed() {
		t.Error("the same fence again")
	}
	must(t, OpenPairRecord(p, key, none).Keep(bothPaths))
	if !OpenPairRecord(p, key, none).Formed() {
		t.Error("a pair with no fence is not remembered")
	}
	if r := OpenPairRecord(p, key, fenced(testUUID)); r.Formed() || !strings.Contains(r.Why(), "machine behind the fence") {
		t.Errorf("a fence that is added: formed %v, %q", r.Formed(), r.Why())
	}
	b, err := os.ReadFile(p) //nolint:gosec // a test path
	must(t, err)
	for _, cut := range []int{1, 2, 40, 65} { // a damaged file does not count for a pair without a fence either
		must(t, os.WriteFile(p, b[:len(b)-cut], 0o600)) //nolint:gosec // a file of the test
		if OpenPairRecord(p, key, none).Formed() {
			t.Errorf("believed without its last %d bytes", cut)
		}
	}
}

func TestADamagedRecordIsNotBelievedAndIsReplaced(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "peer-heard")
	must(t, OpenPairRecord(p, key, fenced(testUUID)).Keep(bothPaths))
	good, _ := os.ReadFile(p) //nolint:gosec // a test path
	for name, mk := range map[string]func(){
		"empty":              func() { must(t, os.WriteFile(p, nil, 0o600)) },
		"cut":                func() { must(t, os.WriteFile(p, good[:20], 0o600)) },                                  //nolint:gosec // a file of the test
		"more behind it":     func() { must(t, os.WriteFile(p, append(append([]byte{}, good...), good...), 0o600)) }, //nolint:gosec // a file of the test
		"garbage":            func() { must(t, os.WriteFile(p, bytes.Repeat([]byte{0xff}, 5000), 0o600)) },
		"others may write":   func() { must(t, os.WriteFile(p, good, 0o600)); must(t, os.Chmod(p, 0o622)) },         //nolint:gosec // what is refused
		"a link":             func() { must(t, os.WriteFile(p+".x", good, 0o600)); must(t, os.Symlink(p+".x", p)) }, //nolint:gosec // a file of the test
		"the folder is open": func() { must(t, os.WriteFile(p, good, 0o600)); must(t, os.Chmod(dir, 0o777)) },       //nolint:gosec // what is refused
	} {
		_ = os.Chmod(dir, 0o700) //nolint:gosec // a folder
		_ = os.Remove(p)
		mk()
		r := OpenPairRecord(p, key, fenced(testUUID))
		if r.Formed() || r.Why() == "" {
			t.Errorf("%s: believed", name)
		}
		_ = os.Chmod(dir, 0o700) //nolint:gosec // a folder
		must(t, r.Keep(bothPaths))
		if !OpenPairRecord(p, key, fenced(testUUID)).Formed() {
			t.Errorf("%s: not replaced", name)
		}
	}
}

func TestARecordThatCannotBeWrittenIsAnError(t *testing.T) {
	r := OpenPairRecord(filepath.Join(t.TempDir(), "no", "peer-heard"), key, fenced(testUUID))
	if r.Formed() {
		t.Error("formed")
	}
	if r.Keep(bothPaths) == nil || r.Formed() {
		t.Error("kept in a folder that is not there")
	}
}

// Asked only, each fence reads the identity and the power state of the peer and gives no order: off is a peer that is off, on is an answer of its own.
func TestAFenceThatIsAskedOnlyPowersNothingOff(t *testing.T) {
	for _, c := range []struct {
		name string
		on   bool
		bad  bool
	}{{"off", false, false}, {"on", true, false}, {"no answer", false, true}} {
		im, rf, pv := &fakeIPMI{status: []string{"Chassis Power is off"}}, &fakeRedfish{states: []string{"Off"}}, &fakePVE{states: []string{"stopped"}}
		if c.on {
			im.status, rf.states, pv.states = []string{"Chassis Power is on"}, []string{"On"}, []string{"running"}
		}
		if c.bad {
			im.statErr, rf.getCode, pv.getCode = errors.New("no route"), 500, 500
		}
		rfe, _ := newRedfishFencer(t, rf)
		pve, _ := newPVEFencer(t, pv)
		for name, f := range map[string]func(context.Context) error{"ipmi": newFencer(t, im).Fence, "redfish": rfe.Fence, "proxmox": pve.Fence} {
			err := f(withAskOnly(context.Background()))
			switch {
			case c.on && !errors.Is(err, errPeerOn), !c.on && !c.bad && err != nil, c.bad && (err == nil || errors.Is(err, errPeerOn)):
				t.Errorf("%s, %s: %v", name, c.name, err)
			}
		}
		for _, call := range im.calls {
			if contains2(call, "off") {
				t.Errorf("%s: ipmi gave the order", c.name)
			}
		}
		if len(rf.resets) != 0 || pv.stops != 0 {
			t.Errorf("%s: an order was given: %v %d", c.name, rf.resets, pv.stops)
		}
	}
	// a machine that is not the peer's says nothing about the peer
	im := &fakeIPMI{guid: "2222aaaa-bbbb-cccc-dddd-eeeeffff0000", status: []string{"Chassis Power is off"}}
	if err := newFencer(t, im).Fence(withAskOnly(context.Background())); err == nil || errors.Is(err, errPeerOn) {
		t.Errorf("another machine: %v", err)
	}
	// a power state that is none of the known words is not "on" and not "off"
	odd := &fakeIPMI{status: []string{"gibberish"}}
	if err := newFencer(t, odd).Fence(withAskOnly(context.Background())); err == nil || errors.Is(err, errPeerOn) {
		t.Errorf("an odd state: %v", err)
	}
}

// A power off that has no effect: when the controller last said that the peer is on, the error says so, whatever else went wrong around it. When no power state could
// be read after the order, or it was none of the known ones, it does not.
func TestAFailedPowerOffSaysWhetherTheControllerSawThePeerOn(t *testing.T) {
	stop := errors.New("no more time")
	pauses := func(n int) func(context.Context) error { // ends the fence at the pause after n
		return func(context.Context) error {
			if n--; n < 0 {
				return stop
			}
			return nil
		}
	}
	for _, c := range []struct {
		name       string
		im, rf, pv []string
		after      int
		on         bool
	}{
		{"always on", []string{"Chassis Power is on"}, []string{"On"}, []string{"running"}, 1000, true},
		{"cut off while it is on", []string{"Chassis Power is on"}, []string{"On"}, []string{"running"}, 1, true},
		{"on, then states that say nothing", []string{"Chassis Power is on", "gibberish"}, []string{"On", "On", ""}, []string{"running", ""}, 3, true},
		{"no state at all", []string{"gibberish"}, []string{""}, []string{""}, 1000, false},
	} {
		im, rf, pv := &fakeIPMI{status: c.im}, &fakeRedfish{states: c.rf}, &fakePVE{states: c.pv}
		ime := newFencer(t, im)
		rfe, _ := newRedfishFencer(t, rf)
		pve, _ := newPVEFencer(t, pv)
		ime.Pause, rfe.Pause, pve.Pause = pauses(c.after), pauses(c.after), pauses(c.after)
		for name, f := range map[string]func(context.Context) error{"ipmi": ime.Fence, "redfish": rfe.Fence, "proxmox": pve.Fence} {
			if err := f(context.Background()); err == nil || errors.Is(err, errPeerOn) != c.on {
				t.Errorf("%s, %s: %v", name, c.name, err)
			}
		}
		if len(rf.resets) != 1 || pv.stops != 1 {
			t.Errorf("%s: %v %d orders", c.name, rf.resets, pv.stops)
		}
	}
	// a read that fails after one that said "on" does not take that back
	im := &fakeIPMI{status: []string{"Chassis Power is on"}}
	f := newFencer(t, im)
	f.Pause = func(context.Context) error { im.statErr = errors.New("no route"); return nil }
	if err := f.Fence(context.Background()); !errors.Is(err, errPeerOn) || !strings.Contains(err.Error(), "no route") {
		t.Errorf("%v", err)
	}
	im = &fakeIPMI{statErr: errors.New("no route")}
	if err := newFencer(t, im).Fence(context.Background()); err == nil || errors.Is(err, errPeerOn) {
		t.Errorf("no answer: %v", err)
	}
}

// Life is any authentic heartbeat of the peer, also one that does not prove a round trip (the peer does not hear this node); a recording that is played again, and
// what is made with another key, is not.
func TestASignOfLifeIsAnAuthenticHeartbeatEvenWithoutARoundTrip(t *testing.T) {
	a, b := newPair(t)
	if !a.LastSign().IsZero() {
		t.Error("a sign before anything came")
	}
	m := b.Build(state(Active, 5), now0)
	must(t, a.Receive(PathLink, m, now0))
	if p := a.Peer(now0); p.OnLink || !a.LastSign().Equal(now0) {
		t.Fatalf("%+v %v", p, a.LastSign())
	}
	later := now0.Add(time.Minute)
	_ = a.Receive(PathLink, m, later)
	if !a.LastSign().Equal(now0) {
		t.Error("a recording that was played again is a sign of life")
	}
	k2 := append([]byte(nil), key...)
	k2[0]++
	x, err := NewTracker(2, k2, 300, dead)
	must(t, err)
	if err := a.Receive(PathLink, x.Build(state(Active, 5), later), later); !errors.Is(err, errNotAuthentic) || !a.LastSign().Equal(now0) {
		t.Errorf("another key: %v", err)
	}
	// a peer whose process started again and that does not hear this node: its heartbeat is refused for the state, and is a sign of life all the same
	handshake(t, a, state(Standby, 0), b, state(Active, 5), later)
	b2, err := NewTracker(2, key, 400, dead)
	must(t, err)
	again := later.Add(time.Minute)
	if err := a.Receive(PathSecond, b2.BuildFor(PathSecond, state(Standby, 0), again), again); err == nil {
		t.Fatal("a later process was taken without an echo")
	}
	if !a.LastSign().Equal(again) {
		t.Error("a peer that is heard one way only shows no life")
	}
}
