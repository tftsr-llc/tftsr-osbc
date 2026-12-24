// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Contact is proven again after a change of the addresses the pair talks over (owner, 2026-12-23).

func onAddresses(link, linkPeer, second, secondPeer string) Runtime {
	rt := fenced(testUUID)
	a := netip.MustParseAddr
	rt.Link, rt.Second = RuntimePath{Local: a(link), Peer: a(linkPeer)}, RuntimePath{Local: a(second), Peer: a(secondPeer)}
	return rt
}

func ownAddresses() Runtime { return onAddresses("172.16.0.1", "172.16.0.2", "10.0.0.5", "10.0.0.6") }

func TestTheRecordIsOfTheAddressesOfBothPaths(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	must(t, OpenPairRecord(p, key, ownAddresses()).Keep(bothPaths))
	if r := OpenPairRecord(p, key, ownAddresses()); !r.Formed() || r.Stale() || r.Proved() != bothPaths {
		t.Fatalf("not known on the same addresses: %q", r.Why())
	}
	const link, second = "the HA link", "the second path"
	for name, c := range map[string]struct {
		rt     Runtime
		proved [2]bool
		says   []string
	}{
		"another peer on the link":   {onAddresses("172.16.0.1", "172.16.0.9", "10.0.0.5", "10.0.0.6"), [2]bool{false, true}, []string{link, "172.16.0.1", "172.16.0.9"}},
		"another own on the link":    {onAddresses("172.16.0.9", "172.16.0.2", "10.0.0.5", "10.0.0.6"), [2]bool{false, true}, []string{link}},
		"another peer on the second": {onAddresses("172.16.0.1", "172.16.0.2", "10.0.0.5", "10.0.0.9"), [2]bool{true, false}, []string{second, "10.0.0.9"}},
		"another own on the second":  {onAddresses("172.16.0.1", "172.16.0.2", "10.0.0.9", "10.0.0.6"), [2]bool{true, false}, []string{second}},
		"both":                       {onAddresses("172.16.0.1", "172.16.0.9", "10.0.0.5", "10.0.0.9"), [2]bool{}, []string{link, second}},
		"the two paths exchanged":    {onAddresses("10.0.0.5", "10.0.0.6", "172.16.0.1", "172.16.0.2"), [2]bool{}, []string{link, second}},
		"own and peer exchanged":     {onAddresses("172.16.0.2", "172.16.0.1", "10.0.0.5", "10.0.0.6"), [2]bool{false, true}, []string{link}},
	} {
		for _, fence := range []bool{true, false} { // with no fence the role would be taken from a healthy peer
			rt := c.rt
			if !fence {
				rt.Fence = nil
			}
			r := OpenPairRecord(p, key, rt)
			if r.Formed() || r.Proved() != c.proved || !r.Stale() {
				t.Errorf("%s: formed %v, proved %v, stale %v", name, r.Formed(), r.Proved(), r.Stale())
			}
			for _, s := range append(c.says, "have not heard each other on the addresses") {
				if !strings.Contains(r.Why(), s) {
					t.Errorf("%s: does not say %q: %q", name, s, r.Why())
				}
			}
		}
	}
	b, err := os.ReadFile(p) //nolint:gosec // a test path
	must(t, err)
	if strings.Contains(string(b), "172.16") || strings.Contains(string(b), "10.0.0") {
		t.Errorf("the record gives the addresses away: %q", b)
	}
}

// The same addresses in another order of the file, or an IPv6 address written in another way, are no change.
func TestAnotherWayToWriteTheSameAddressesIsNoChange(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	read := func(s string) Runtime {
		rt := fenced(testUUID)
		must(t, json.Unmarshal([]byte(s), &rt))
		return rt
	}
	was := read(`{"link":{"local":"2001:db8::1","peer":"2001:db8::2"},"second":{"local":"10.0.0.5","peer":"10.0.0.6"},"gateway":"10.0.0.1","heartbeat_ms":500,"dead_ms":3000}`)
	must(t, OpenPairRecord(p, key, was).Keep(bothPaths))
	is := read(`{"dead_ms":6000,"second":{"peer":"10.0.0.6","local":"10.0.0.5"},"link":{"peer":"2001:0DB8:0:0:0:0:0:0002","local":"2001:DB8:0::0:1"},"gateway":"10.0.0.2"}`)
	if r := OpenPairRecord(p, key, is); !r.Formed() || r.Stale() {
		t.Errorf("started again: %q", r.Why())
	}
}

// Heard on one path proves the addresses of that path and no others.
func TestEachPathIsProvenByItself(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	r := OpenPairRecord(p, key, ownAddresses())
	must(t, r.Keep([2]bool{false, true}))
	for _, r := range []*PairRecord{r, OpenPairRecord(p, key, ownAddresses())} {
		if r.Formed() || r.Proved() != [2]bool{false, true} || !strings.Contains(r.Why(), "the HA link") || strings.Contains(r.Why(), "second path") {
			t.Fatalf("formed %v, proved %v: %q", r.Formed(), r.Proved(), r.Why())
		}
	}
	must(t, OpenPairRecord(p, key, ownAddresses()).Keep([2]bool{true, false}))
	if r := OpenPairRecord(p, key, ownAddresses()); !r.Formed() {
		t.Errorf("both were heard, one after the other: %q", r.Why())
	}
	// another machine behind the fence: the addresses stay proven, and any contact counts for the machine
	other := ownAddresses()
	other.Fence.SystemUUID = "4c4c4544-0042-5710-8052-b4c04f4d9999"
	r = OpenPairRecord(p, key, other)
	if r.Formed() || r.Proved() != bothPaths || !strings.Contains(r.Why(), "machine behind the fence") {
		t.Fatalf("%v %v %q", r.Formed(), r.Proved(), r.Why())
	}
	must(t, r.Keep([2]bool{true, false}))
	if !r.Formed() || !OpenPairRecord(p, key, other).Formed() {
		t.Error("not formed after a contact with the new machine behind the fence")
	}
}

// A change there and back: the peer may have made the change meanwhile, so the addresses of before are not known any more. What is taken out says nothing new of
// the machine behind the fence.
func TestTheAddressesOfBeforeAreForgotten(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	must(t, OpenPairRecord(p, key, ownAddresses()).Keep(bothPaths))
	wrong := onAddresses("172.16.0.1", "172.16.0.9", "10.0.0.5", "10.0.0.6")
	wrong.Fence.SystemUUID = "4c4c4544-0042-5710-8052-b4c04f4d9999"
	r := OpenPairRecord(p, key, wrong)
	must(t, r.Keep([2]bool{})) // nobody was heard
	if r.Stale() || r.Formed() || r.Proved() != [2]bool{false, true} {
		t.Fatalf("stale %v formed %v proved %v", r.Stale(), r.Formed(), r.Proved())
	}
	if r := OpenPairRecord(p, key, wrong); !strings.Contains(r.Why(), "HA link") || r.has.machine == r.now.machine {
		t.Errorf("the path is not named, or the new machine counts although nobody was heard: %q", r.Why())
	}
	back := OpenPairRecord(p, key, ownAddresses())
	if back.Formed() || back.Proved() != [2]bool{false, true} {
		t.Fatalf("back on the addresses of before: formed %v, proved %v", back.Formed(), back.Proved())
	}
	must(t, back.Keep([2]bool{true, false}))
	if !back.Formed() {
		t.Errorf("%q", back.Why())
	}
	// a peer that goes to other addresses
	back.Forget()
	if back.Formed() || !back.Stale() || back.Proved() != [2]bool{} || !strings.Contains(back.Why(), "other node") {
		t.Fatalf("formed %v, stale %v: %q", back.Formed(), back.Stale(), back.Why())
	}
	must(t, back.Keep([2]bool{}))
	if r := OpenPairRecord(p, key, ownAddresses()); r.Formed() || r.Proved() != [2]bool{} {
		t.Error("not forgotten in the file")
	}
}

// Another key and back: the peer may have the other one by now, and the addresses may have changed under it.
func TestTheRecordOfAnotherKeyIsTakenOut(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	must(t, OpenPairRecord(p, key, ownAddresses()).Keep(bothPaths))
	other := append([]byte(nil), key...)
	other[0]++
	r := OpenPairRecord(p, other, ownAddresses())
	if !r.Stale() {
		t.Fatal("the record of the other key stays")
	}
	must(t, r.Keep([2]bool{}))
	if r.Formed() || r.Stale() || !strings.Contains(r.Why(), "another key") {
		t.Errorf("formed %v, stale %v: %q", r.Formed(), r.Stale(), r.Why())
	}
	if OpenPairRecord(p, key, ownAddresses()).Formed() {
		t.Error("the key of before counts at once")
	}
}

// The record of the format before does not say on which addresses the nodes heard each other: the first exchange replaces it.
func TestARecordOfTheFormatBeforeCountsAfterTheFirstExchange(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	must(t, os.WriteFile(p, []byte("pair-heard-v1 "+strings.Repeat("a", 64)+" "+strings.Repeat("b", 64)+"\n"), 0o600))
	r := OpenPairRecord(p, key, ownAddresses())
	if r.Formed() || r.Proved() != [2]bool{} || !strings.Contains(r.Why(), "earlier version") {
		t.Fatalf("formed %v: %q", r.Formed(), r.Why())
	}
	must(t, r.Keep(bothPaths))
	if !r.Formed() || !OpenPairRecord(p, key, ownAddresses()).Formed() {
		t.Error("not formed after the exchange")
	}
}

// ---- the node

func (r *handRig) unproven() (out []string) {
	for _, p := range r.n.Pair().Peer.Paths {
		if p.Unproven {
			out = append(out, p.Name)
		}
	}
	return out
}

// pathPeers is lifePeers with the view of the two paths.
type pathPeers struct{ *lifePeers }

func (p pathPeers) Paths(time.Time) [2]PathView {
	return [2]PathView{{Up: p.p.OnLink}, {Up: p.p.OnSecond}}
}

// One path is on its new addresses and heard, the other never was: its address may be wrong, and then the loss of the one good path would look like a dead peer.
func TestAPathThatWasNeverHeardHoldsTheFenceBack(t *testing.T) {
	for _, pol := range []FencePolicy{HoldOnFenceFailure, PromoteOnFenceFailure} {
		for _, onLink := range []bool{true, false} {
			for _, withFence := range []bool{true, false} {
				var b *bmc
				if withFence {
					b = &bmc{on: true}
				}
				r := handNode(t, 1, false, b)
				r.n.Peers = pathPeers{r.life}
				r.n.Policy = pol
				r.life.p = seenStandby()
				r.life.p.Role, r.life.p.Term, r.life.p.OnLink, r.life.p.OnSecond = Active, 3, onLink, !onLink
				r.run(10 * time.Second)
				d, want := r.detail("ha.pair.unformed"), "link"
				if onLink {
					want = "second"
				}
				if !strings.Contains(d, "take over by hand") || !strings.Contains(d, "one path only") {
					t.Errorf("the alarm while the peer is heard: %q", d)
				}
				if u := r.unproven(); len(u) != 1 || u[0] != want {
					t.Errorf("the status names %v, not %s", u, want)
				}
				silent := Peer{}
				r.life.p = silent
				r.run(time.Hour)
				if r.n.State().Role != Standby || r.vip.held || (b != nil && b.offs+b.asked != 0) {
					t.Fatalf("policy %v: %v %+v", pol, r.n.State().Role, b)
				}
				if tk := r.n.Pair().Takeover; tk == nil || tk.State != "offered" {
					t.Errorf("no takeover is offered: %+v", tk)
				}
				// heard on the other path as well: from then on the pair works by itself
				r.life.p = seenStandby()
				r.life.p.Role, r.life.p.Term, r.life.p.OnLink, r.life.p.OnSecond = Active, 3, !onLink, onLink
				r.run(10 * time.Second)
				if r.al.has("ha.pair.unformed") || len(r.unproven()) != 0 {
					t.Errorf("both paths were heard: %q %v", r.detail("ha.pair.unformed"), r.unproven())
				}
				r.life.p = silent
				r.run(10 * time.Second)
				if works := withFence || pol == PromoteOnFenceFailure; (r.n.State().Role == Active) != works || (b != nil && b.offs != 1) {
					t.Errorf("fence %v, policy %v: %v", withFence, pol, r.n.State().Role)
				}
			}
		}
	}
}

// The peer says that it starts again on other addresses: it is healthy and will be silent here, so what was heard before counts no more, also after a restart of
// this node. A peer that comes back on the addresses of before is known again at once.
func TestAPeerThatLeavesItsAddressesIsNotPoweredOff(t *testing.T) {
	b := &bmc{on: true}
	r := handNode(t, 1, true, b)
	r.life.p = seenStandby()
	r.life.p.Role, r.life.p.Term = Active, 3
	r.run(10 * time.Second)
	r.life.p.Moves = true
	r.run(2 * time.Second)
	if r.mem.formed || r.n.formed {
		t.Fatal("what was heard on the addresses of before still counts")
	}
	r.life.p = Peer{}
	r.run(time.Hour)
	if b.offs+b.asked != 0 || r.n.State().Role != Standby || !r.al.has("ha.pair.unformed") {
		t.Fatalf("%d power offs, %v", b.offs, r.n.State().Role)
	}
	r.life.p = seenStandby()
	r.life.p.Role, r.life.p.Term = Active, 3
	_ = r.step(time.Second)
	if !r.mem.formed || r.al.has("ha.pair.unformed") {
		t.Fatal("not known again when it was heard")
	}
	r.life.p = Peer{}
	r.run(10 * time.Second)
	if b.offs != 1 || r.n.State().Role != Active {
		t.Errorf("%d power offs, %v", b.offs, r.n.State().Role)
	}
	// a peer that hands the role over as it leaves: this node takes it all the same
	r = handNode(t, 2, true, b)
	r.life.p = Peer{OnLink: true, OnSecond: true, Role: Standby, Term: 3, Gateway: true, GatewayKnown: true, HandedOver: true, Moves: true, Fresh: true}
	r.run(6 * time.Second)
	if r.n.State().Role != Active {
		t.Error("a role that was handed over was not taken")
	}
}

// What cannot be written down yet is tried again, also while nobody is heard, and the alarm says so.
func TestWhatTheRecordNoLongerMayClaimIsTakenOutAlsoWhenThePeerIsSilent(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	p := filepath.Join(dir, "peer-heard")
	must(t, OpenPairRecord(p, key, ownAddresses()).Keep(bothPaths))
	r := handNode(t, 1, false, nil)
	r.n.Memory = OpenPairRecord(p, key, onAddresses("172.16.0.1", "172.16.0.9", "10.0.0.5", "10.0.0.6"))
	must(t, os.Chmod(dir, 0o777)) //nolint:gosec // what is refused
	r.run(5 * time.Second)
	if d := r.detail("ha.pair.unformed"); !strings.Contains(d, "HA link") || !strings.Contains(d, "cannot write down") {
		t.Errorf("%q", d)
	}
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
	r.run(15 * time.Second)
	if OpenPairRecord(p, key, ownAddresses()).Formed() {
		t.Error("the addresses of before still count")
	}
	if d := r.detail("ha.pair.unformed"); strings.Contains(d, "cannot write down") {
		t.Errorf("%q", d)
	}
}

// A record that cannot be replaced is deleted, so that a start does not find what is not so any more.
func TestARecordThatCannotBeReplacedIsDeleted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "peer-heard")
	must(t, OpenPairRecord(p, key, ownAddresses()).Keep(bothPaths))
	r := OpenPairRecord(p, key, ownAddresses())
	r.replace = func(*os.Root, string, string) error { return errors.New("no space left") }
	if err := r.Keep(bothPaths); err != nil {
		t.Fatal("something was written although nothing changed")
	}
	r.Forget()
	if err := r.Keep([2]bool{}); err == nil || r.Stale() || r.Formed() {
		t.Errorf("%v, stale %v, formed %v", err, r.Stale(), r.Formed())
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old record is still there: %v", err)
	}
	// a new proof that cannot be written does not cost the good record of the other path
	r = OpenPairRecord(p, key, ownAddresses())
	must(t, r.Keep([2]bool{true, false}))
	r.replace = func(*os.Root, string, string) error { return errors.New("no space left") }
	if r.Keep(bothPaths) == nil || OpenPairRecord(p, key, ownAddresses()).Proved() != [2]bool{true, false} {
		t.Error("the record of the link is lost")
	}
}

// When the old record can neither be replaced nor deleted, a start would believe it: every role says so.
func TestAnOldRecordThatStaysIsAnAlarmInEveryRole(t *testing.T) {
	for _, role := range []Role{Active, Standby} {
		dir := t.TempDir()
		p := filepath.Join(dir, "peer-heard")
		must(t, OpenPairRecord(p, key, ownAddresses()).Keep(bothPaths))
		r := handNode(t, 1, true, nil)
		r.n.Memory = OpenPairRecord(p, key, ownAddresses())
		if r.life.p = seenStandby(); role == Standby {
			r.life.p.Role, r.life.p.Term = Active, 3
		}
		r.run(10 * time.Second)
		// nobody can write into the folder or delete from it, root neither: a file is in its place
		must(t, os.Rename(dir, dir+".away"))
		must(t, os.WriteFile(dir, nil, 0o600))
		r.life.p.Moves = true
		r.run(2 * time.Second)
		for _, seen := range []bool{true, false} {
			if d := r.detail("ha.pair.unformed"); r.n.State().Role != role || !strings.Contains(d, "do not restart the HA service while node 2 may run") {
				t.Errorf("role %v, heard %v: %q", r.n.State().Role, seen, d)
			}
			r.life.p = Peer{}
			r.run(5 * time.Second)
		}
		must(t, os.Remove(dir))
		must(t, os.Rename(dir+".away", dir))
		r.run(15 * time.Second)
		if d := r.detail("ha.pair.unformed"); strings.Contains(d, "do not restart") || OpenPairRecord(p, key, ownAddresses()).Formed() {
			t.Errorf("role %v: %q", role, d)
		}
	}
}

// A peer that goes on saying that it starts again, and does not: the alarm says that, and not that a path is missing.
func TestAPeerThatSaysForEverThatItMovesHasASentenceOfItsOwn(t *testing.T) {
	r := handNode(t, 1, true, &bmc{on: true})
	r.life.p = seenStandby()
	r.life.p.Role, r.life.p.Term, r.life.p.Moves = Active, 3, true
	r.run(time.Minute)
	d := r.detail("ha.pair.unformed")
	for _, want := range []string{"node 2 says that it starts again on other addresses", "restart the HA service on node 2", "by hand"} {
		if !strings.Contains(d, want) {
			t.Errorf("does not say %q: %q", want, d)
		}
	}
	if strings.Contains(d, "one path only") {
		t.Errorf("%q", d)
	}
}

// The word of the peer counts also when this node was busy with a fence while it was said.
func TestTheWordOfThePeerIsNotMissedInALongStep(t *testing.T) {
	a, b := newPair(t)
	st := state(Standby, 5)
	handshake(t, a, state(Standby, 0), b, st, now0)
	if a.Goodbyes() != 0 {
		t.Fatal("counted before it was said")
	}
	st.Moves = true
	must(t, a.Receive(PathLink, b.Build(st, now0), now0))
	st.Moves = false
	must(t, a.Receive(PathLink, b.Build(st, now0), now0))
	if a.Peer(now0).Moves || a.Goodbyes() != 1 {
		t.Fatalf("%v %d", a.Peer(now0).Moves, a.Goodbyes())
	}
	r := handNode(t, 1, true, nil)
	r.life.p = seenStandby()
	r.life.p.Role, r.life.p.Term = Active, 3
	r.run(5 * time.Second)
	r.life.p.OnLink, r.life.byes = false, 1
	r.run(5 * time.Second)
	if r.n.formed || r.mem.Proved() != [2]bool{false, true} {
		t.Errorf("formed %v, proved %v", r.n.formed, r.mem.Proved())
	}
}

func TestThePeerSaysThatItLeavesItsAddresses(t *testing.T) {
	a, b := newPair(t)
	st := state(Standby, 5)
	handshake(t, a, state(Standby, 0), b, st, now0)
	if a.Peer(now0).Moves {
		t.Error("said before it is so")
	}
	st.Moves = true
	must(t, a.Receive(PathLink, b.Build(st, now0), now0))
	if !a.Peer(now0).Moves {
		t.Error("not heard")
	}
	// one that could not let its addresses go does not say so: its peer has to power it off
	r := newRig(t, 1)
	r.makeActive(t)
	r.vip.releaseErr = errors.New("x")
	r.n.Leaving(true)
	_ = r.n.Stop(context.Background())
	if s := r.n.State(); s.Role != Active || s.Moves {
		t.Errorf("%+v", s)
	}
	r = newRig(t, 1)
	r.makeActive(t)
	r.n.Leaving(true)
	must(t, r.n.Stop(context.Background()))
	if s := r.n.State(); s.Role != Standby || !s.Moves || !s.HandedOver {
		t.Errorf("%+v", s)
	}
}

// ---- two nodes in simulated time

// aPair runs until node 1 is active and both know the pair.
func aPair(t *testing.T, seed int64) *world {
	t.Helper()
	w := newWorld(t, seed, HoldOnFenceFailure, true)
	w.run(20 * time.Second)
	if w.nodes[0].n.State().Role != Active || !w.nodes[0].n.formed || !w.nodes[1].n.formed {
		w.fail("no pair")
	}
	return w
}

// Somebody types a wrong address of the peer for both paths and starts the service again, or the machine starts: nobody is powered off, on either side, whichever
// service starts after that. When the healthy peer really dies, a person takes over.
func TestAWrongAddressPowersNobodyOff(t *testing.T) {
	for _, inOrder := range []bool{true, false} {
		w := aPair(t, 1)
		w.nodes[1].moves([2]int{1, 1}, inOrder)
		w.run(5 * time.Minute)
		if inOrder { // the peer was told, so it does not take the silence for a death after a start of its own either
			w.nodes[0].boot()
			w.run(5 * time.Minute)
		}
		if w.orders != 0 || w.nodes[1].n.State().Role != Standby {
			w.fail("in order %v: %d power offs", inOrder, w.orders)
		}
		if d := w.nodes[1].al.detail("ha.pair.unformed"); !strings.Contains(d, "HA link") || !strings.Contains(d, "second path") {
			t.Errorf("the alarm: %q", d)
		}
		w.nodes[0].powerOff()
		w.run(time.Minute)
		if w.nodes[1].vip.held {
			w.fail("taken over by itself")
		}
		must(t, w.nodes[1].n.RequestTakeover())
		w.run(10 * time.Second)
		if !w.nodes[1].vip.held {
			w.fail("not taken over by hand")
		}
	}
}

// The service dies without a goodbye while one path has new addresses pending, and is back within the dead time: its peer hears it on the other path and never saw it
// silent. It says at its start that it runs on other addresses, whatever its role is, so the loss of the good path is not taken for its death.
func TestANodeThatComesBackOnOtherAddressesAfterACrashSaysSo(t *testing.T) {
	for _, who := range []int{0, 1} {
		for _, addr := range [][2]int{{1, 0}, {0, 1}} {
			for _, restart := range []bool{false, true} {
				w := aPair(t, 1)
				w.nodes[who].moves(addr, false)
				w.run(time.Minute)
				good := PathSecond
				if addr[1] == 1 {
					good = PathLink
				}
				if w.nodes[1-who].n.formed {
					t.Errorf("node %d was not told", 2-who)
				}
				w.nodes[0].knows, w.nodes[1].knows = bothPaths, bothPaths // it is judged here
				w.cut[good] = [2]bool{true, true}
				if restart {
					w.nodes[1-who].boot()
				}
				w.run(2 * time.Minute)
				if w.orders != 0 || !w.nodes[0].on || !w.nodes[1].on {
					w.fail("node %d on %v: %d healthy nodes powered off", who+1, addr, w.orders)
				}
			}
		}
	}
	// it starts once more before the peer has heard it: the record then has nothing old in it, only a path that is not proven
	w := aPair(t, 1)
	w.cut = [2][2]bool{{true, true}, {true, true}}
	w.nodes[1].powerOff() // the peer is off meanwhile, and has its own record
	w.nodes[0].moves([2]int{1, 0}, false)
	w.run(10 * time.Second)
	w.cut = [2][2]bool{}
	w.nodes[0].boot()
	w.nodes[1].on = true
	w.nodes[1].boot()
	w.run(10 * time.Second)
	if w.nodes[1].n.formed {
		w.fail("node 2 was not told after a second start")
	}
	// the active one says it too, and only for as long as it takes
	r := newRig(t, 1)
	r.n.moved = true
	r.makeActive(t)
	r.n.moved = true
	r.peers.p = Peer{}
	r.settle()
	if !r.n.State().Moves {
		t.Error("not said by an active node")
	}
	r.peers.p = seenStandby()
	for range 4 {
		_ = r.step(time.Second)
	}
	if r.n.State().Moves {
		t.Error("said for ever")
	}
}

// When neither node is active, both paths go and both gateways come back at about the same time, a node does not take the role on the word of a peer that did not know
// yet that this node has its gateway: the peer may be doing the same.
func TestTwoNodesDoNotBothTakeTheRoleWhenThePathsGo(t *testing.T) {
	t.Parallel() // a simulation of its own: minutes on a slow machine
	n := int64(200)
	if testing.Short() {
		n = 60
	}
	for _, fence := range []bool{true, false} {
		one, none := 0, 0
		for s := range n {
			w := newWorld(t, s, HoldOnFenceFailure, fence)
			w.nodes[0].gw, w.nodes[1].gw = false, false
			for _, x := range w.nodes {
				x.boot()
			}
			w.run(20 * time.Second)
			at := [2]int{w.rng.Intn(25), w.rng.Intn(25)} // up to 3 s before the cut, and after it
			for i := range 26 {
				if i == 12 {
					w.cut = [2][2]bool{{true, true}, {true, true}}
				}
				for k := range at {
					if at[k] == i {
						w.nodes[k].gw = true
					}
				}
				w.run(worldTick)
			}
			w.run(time.Minute) // the world fails when two are active
			switch a, b := w.nodes[0], w.nodes[1]; {
			case a.vip.held || b.vip.held:
				one++
			default:
				none++
				for _, x := range w.nodes { // and a person sees it
					if d := x.al.detail("ha.fence.hold"); !strings.Contains(d, "take over by hand") || x.n.Pair().Takeover == nil {
						w.fail("node %d says nothing: %+v", x.id, x.al.conds)
					}
				}
			}
		}
		t.Logf("fence %v: one active node %d times, none %d times", fence, one, none)
		if fence && none != 0 {
			t.Errorf("%d pairs with a fence have no active node", none)
		}
	}
}

// The right way: one path on both nodes, one after the other, and then the other path. In between nobody is powered off; after the first exchange on the new
// addresses the pair takes over by itself again.
func TestAfterTheFirstExchangeOnTheNewAddressesThePairWorksByItself(t *testing.T) {
	for _, inOrder := range []bool{true, false} {
		w := aPair(t, 2)
		for _, addr := range [][2]int{{1, 0}, {1, 1}} {
			w.nodes[1].moves(addr, inOrder)
			w.run(30 * time.Second)
			if w.nodes[1].n.formed {
				w.fail("node 2 takes the pair for formed before the path was heard")
			}
			if d := w.nodes[1].al.detail("ha.pair.unformed"); d == "" {
				w.fail("no alarm in between")
			}
			w.cut = [2][2]bool{{true, true}, {true, true}} // the good path is lost as well, in the time in between
			w.run(2 * time.Minute)
			if w.orders != 0 {
				w.fail("a healthy node was powered off")
			}
			w.cut = [2][2]bool{}
			w.run(10 * time.Second)
			w.nodes[0].moves(addr, inOrder)
			w.run(5 * time.Second) // starts, and one exchange
			for _, x := range w.nodes {
				if !x.n.formed || x.al.has("ha.pair.unformed") {
					w.fail("node %d does not know the pair after the exchange", x.id)
				}
			}
			w.run(10 * time.Second)
		}
		i := 0
		if w.nodes[1].vip.held {
			i = 1
		}
		w.nodes[i].powerOff()
		w.run(10 * time.Second)
		if !w.nodes[1-i].vip.held {
			w.fail("no automatic takeover after the change")
		}
	}
}

// A path that was proven and breaks stays proven, also over a start: the pair goes on as before.
func TestAProvenPathThatIsDownDoesNotHoldTheTakeoverBack(t *testing.T) {
	w := aPair(t, 4)
	w.cut[PathSecond] = [2]bool{true, true}
	w.run(time.Minute)
	w.nodes[1].moves(w.nodes[1].addr, true)
	w.run(time.Minute)
	if x := w.nodes[1]; !x.n.formed || x.al.has("ha.pair.unformed") || !x.al.has("ha.path.lost") {
		w.fail("not known with one path down: %q", x.al.detail("ha.pair.unformed"))
	}
	w.nodes[0].powerOff()
	w.run(10 * time.Second)
	if !w.nodes[1].vip.held || w.orders != 1 {
		w.fail("no automatic takeover, %d orders", w.orders)
	}
}

// A start of the service, of the machine, of both, on the same addresses: the record counts at once.
func TestAStartOnTheSameAddressesKeepsTheAutomaticTakeover(t *testing.T) {
	w := aPair(t, 3)
	for _, x := range []*worldNode{w.nodes[1], w.nodes[0], w.nodes[1]} { // a roll
		x.moves(x.addr, true)
		w.run(5 * time.Second)
		if w.orders != 0 || !x.n.formed {
			w.fail("node %d", x.id)
		}
	}
	w.nodes[0].powerOff()
	w.nodes[1].powerOff()
	w.run(time.Minute)
	w.nodes[0].on = true
	w.nodes[0].boot()
	if !w.nodes[0].n.formed {
		t.Fatal("not known at the start")
	}
	w.run(20 * time.Second)
	if !w.nodes[0].vip.held {
		w.fail("no takeover after a power failure")
	}
}

// Both services end at the same time, and only one goes to other addresses: the other hears that although it decides nothing more.
func TestTheLastWordOfAPeerIsHeardAtTheEnd(t *testing.T) {
	r := handNode(t, 1, true, &bmc{on: true})
	r.life.p = seenStandby()
	r.life.p.Role, r.life.p.Term = Active, 3
	r.run(10 * time.Second)
	must(t, r.n.Stop(context.Background()))
	r.n.lastLook()
	if !r.mem.formed {
		t.Fatal("forgotten without a reason")
	}
	r.life.p.Moves = true
	r.n.lastLook()
	if r.mem.formed {
		t.Error("the last word was not heard")
	}
}

// The real service says so in its last heartbeats when the file has other addresses than it runs on, and only then.
func TestTheServiceSaysAtItsEndThatItLeavesItsAddresses(t *testing.T) {
	for _, moves := range []bool{true, false} {
		p := newLoopPair(t, true)
		dir := t.TempDir()
		must(t, os.Chmod(dir, 0o700)) //nolint:gosec // a folder
		path := filepath.Join(dir, "runtime.json")
		writeSettings(t, path, settingsRuntime())
		p.svc[1].Settings = &Settings{Path: path, Loaded: settingsRuntime()}
		p.start(t, 0)
		p.start(t, 1)
		within(t, "a pair", func() bool { return p.role(0) == Active && p.role(1) == Standby })
		rt := settingsRuntime()
		if moves {
			rt.Link.Peer, rt.Second.Peer = netip.MustParseAddr("172.16.0.9"), netip.MustParseAddr("10.0.0.9")
		} else {
			rt.PolicyName = "promote"
		}
		writeSettings(t, path, rt)
		p.cancel[1]()
		for range p.done[1] {
		}
		time.Sleep(100 * time.Millisecond)
		p.crash(0) // its goroutine has ended: the record can be read
		if got := !p.svc[0].Node.Memory.Formed(); got != moves {
			t.Errorf("addresses changed %v: node 1 forgot %v", moves, got)
		}
	}
}

// Each of the two paths counts.
func TestOtherAddressesOnEitherPathAreSeenInTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.json")
	must(t, os.Chmod(filepath.Dir(path), 0o700)) //nolint:gosec // a folder
	s := &Settings{Path: path, Loaded: settingsRuntime()}
	for name, c := range map[string]struct {
		change func(*Runtime)
		other  bool
	}{
		"nothing":     {func(*Runtime) {}, false},
		"the policy":  {func(rt *Runtime) { rt.PolicyName = "promote" }, false},
		"link.peer":   {func(rt *Runtime) { rt.Link.Peer = netip.MustParseAddr("172.16.0.9") }, true},
		"second.peer": {func(rt *Runtime) { rt.Second.Peer = netip.MustParseAddr("10.0.0.9") }, true},
	} {
		rt := settingsRuntime()
		c.change(&rt)
		writeSettings(t, path, rt)
		if s.otherPaths() != c.other {
			t.Errorf("%s: %v", name, !c.other)
		}
	}
}

// lateWord is a tracker whose peer says after the last step of this node that it moves.
type lateWord struct {
	*Tracker
	vip *liveVIP
}

func (l lateWord) Peer(now time.Time) Peer {
	p := l.Tracker.Peer(now)
	p.Moves = l.vip.released.Load() > 1 // the first release is the start, the second the stop
	return p
}

func TestTheServiceHearsTheLastWordOfItsPeerAtItsEnd(t *testing.T) {
	p := newLoopPair(t, true)
	p.svc[1].Node.Peers = lateWord{p.svc[1].Runner.Tracker, p.vip[1]}
	p.start(t, 0)
	p.start(t, 1)
	within(t, "a pair", func() bool {
		return p.role(0) == Active && p.role(1) == Standby && p.svc[1].Node.Peers.Peer(time.Now()).Term == 1
	})
	p.cancel[1]()
	for range p.done[1] {
	}
	if p.svc[1].Node.Memory.Formed() {
		t.Error("not heard")
	}
}
