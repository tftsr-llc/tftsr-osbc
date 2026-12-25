// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"os"
	"strings"
	"testing"
	"time"
)

// New settings are never a reason to cut audio: the role is not handed over for them while calls would lose it, however long that takes.
func TestNewSettingsAreNotHandedOverWhileCallsWouldLoseTheirAudio(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	r.n.CallsUp = func() (int, bool) { return 5, true }
	r.n.SetPeerMedia(true, 2, 1)
	for i := 0; i < 600; i++ {
		done, err := r.n.ApplySettings(sum)
		if done || err == nil || !strings.Contains(err.Error(), `confirm with "2 CALLS LOSE THEIR AUDIO"`) || !strings.Contains(err.Error(), "1 of them emergency") {
			t.Fatalf("after %d s: %v %v", i, done, err)
		}
		if r.look(s, time.Second); r.n.State().Role != Active {
			t.Fatalf("after %d s the role was handed over", i)
		}
		r.n.SetPeerMedia(true, 2, 1)
	}
	found := false
	for _, c := range r.al.conds {
		found = found || strings.Contains(c.Detail, `"2 CALLS LOSE THEIR AUDIO"`)
	}
	if !found {
		t.Errorf("no alarm names the phrase: %+v", r.al.conds)
	}
	// the standby has them all again: it goes on by itself
	r.n.SetPeerMedia(true, 0, 0)
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	r.look(s, time.Second)
	if r.n.State().Role != Standby {
		t.Errorf("%+v", r.n.State())
	}
}

// A person who types the phrase lets the settings go on, also when the standby has started on new addresses of the HA link already.
func TestAPersonCanLetHeldSettingsGoOn(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	rt := settingsRuntime()
	rt.Link.Local = rt.Link.Local.Next().Next()
	sum := writeSettings(t, path, rt)
	for i := 0; i < 130; i++ {
		r.look(s, time.Second)
	}
	r.peers.p.OnLink = false // the standby is on the new address
	r.look(s, time.Second)
	r.n.SetPeerMedia(false, 0, 0)
	r.n.SetPeerCompares()
	if _, err := r.n.ApplySettings(sum); err == nil || !strings.Contains(err.Error(), SwitchoverPhrase(-1)) {
		t.Fatalf("%v", err)
	}
	if err := r.n.RequestSwitchover(); err == nil || !strings.Contains(err.Error(), SwitchoverPhrase(-1)) {
		t.Fatalf("%v", err)
	}
	if err := r.n.RequestSwitchoverConfirmed(SwitchoverPhrase(-1)); err != nil {
		t.Fatal(err)
	}
	r.look(s, time.Second)
	if r.n.State().Role != Standby {
		t.Errorf("%+v", r.n.State())
	}
}

// With no call up there is no audio to lose, and nobody is asked.
func TestNewSettingsOfAnIdlePairNeedNoPerson(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	r.n.CallsUp = func() (int, bool) { return 0, true }
	r.n.SetPeerCompares()
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	r.look(s, time.Second)
	if r.n.State().Role != Standby {
		t.Errorf("%+v", r.n.State())
	}
}

// The count of calls is as old as its last publication: it does not overrule a standby that says which calls it lacks.
func TestACountOfNoCallsDoesNotOverruleAStandbyThatLacksSome(t *testing.T) {
	r, _, _, sum := activeWithNewSettings(t)
	r.n.CallsUp = func() (int, bool) { return 0, true }
	r.n.SetPeerMedia(true, 1, 1)
	if _, err := r.n.ApplySettings(sum); err == nil {
		t.Fatal("handed over")
	}
}

// A hand-over that is held for a change of addresses leaves the pair on one heartbeat path: that is said at once, not after the usual wait.
func TestAHeldChangeOfAddressesIsAlarmedAtOnce(t *testing.T) {
	r, s, path := settingsRig(t)
	r.makeActive(t)
	rt := settingsRuntime()
	rt.Link.Local = rt.Link.Local.Next().Next()
	sum := writeSettings(t, path, rt)
	r.peers.p.OnLink = false
	r.n.CallsUp = func() (int, bool) { return 2, true }
	r.n.SetPeerCompares()
	r.look(s, time.Second)
	if _, err := r.n.ApplySettings(sum); err == nil {
		t.Fatal("handed over")
	}
	r.look(s, time.Second)
	found := false
	for _, c := range r.al.conds {
		found = found || c.ID == "ha.settings.pending" && strings.Contains(c.Detail, "one heartbeat path") && strings.Contains(c.Detail, "LOSE")
	}
	if !found {
		t.Errorf("%+v", r.al.conds)
	}
}

func TestSettingsThatCannotBeReadAreHeldForNobody(t *testing.T) {
	r, s, path, sum := activeWithNewSettings(t)
	r.n.SetPeerMedia(true, 2, 0)
	if _, err := r.n.ApplySettings(sum); err == nil {
		t.Fatal("handed over")
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.look(s, time.Second)
	if r.n.setHeld {
		t.Error("still held")
	}
}
