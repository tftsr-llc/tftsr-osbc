// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// A session of the media relay without a call record is in no count and in no comparison with the standby: while it carries audio, the role is not
// handed over without the phrase.
func TestASwitchoverAsksForSessionsWithoutACallRecord(t *testing.T) {
	for name, c := range map[string]struct {
		left    relay.Leftovers
		missing int
		phrase  string
		says    string
	}{
		"one, the standby has all calls": {relay.Leftovers{Sessions: 1}, 0, "1 CALL LOSES ITS AUDIO", "without a call record"},
		"beside calls the standby lacks": {relay.Leftovers{Sessions: 2}, 1, "3 CALLS LOSE THEIR AUDIO", "2 of them sessions"},
		"of an emergency call":           {relay.Leftovers{Sessions: 1, Emergency: 1}, 0, relay.ConfirmReleaseEmergency, "emergency"},
		"not known":                      {relay.Leftovers{Sessions: -1}, 0, "CALLS MAY LOSE THEIR AUDIO", "may lose"},
	} {
		r := activeRig(t)
		r.n.SetPeerMedia(true, c.missing, 0)
		r.n.Leftovers = func(context.Context) relay.Leftovers { return c.left }
		err := r.n.RequestSwitchover()
		if err == nil || !strings.Contains(err.Error(), `confirm with "`+c.phrase+`"`) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if r.n.switchAsked(r.now) {
			t.Errorf("%s: a refused request stands", name)
		}
		if err := r.n.RequestSwitchoverConfirmed("yes"); err == nil {
			t.Errorf("%s: any word confirms", name)
		}
		if err := r.n.RequestSwitchoverConfirmed(c.phrase); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The standby asks the active node over the link of the pair: the same check, and the same phrase.
func TestASwitchoverAskedByThePeerAsksForThemToo(t *testing.T) {
	r := activeRig(t)
	r.n.SetPeerMedia(true, 0, 0)
	r.n.Leftovers = func(context.Context) relay.Leftovers { return relay.Leftovers{Sessions: 1, Emergency: 1} }
	if err := r.n.RequestSwitchoverFromPeer(); err == nil || !strings.Contains(err.Error(), relay.ConfirmReleaseEmergency) {
		t.Fatalf("%v", err)
	}
	_ = r.step(switchPeerEvery)
	r.peers.p = seenStandby()
	if err := r.n.RequestSwitchoverFromPeerConfirmed(relay.ConfirmReleaseEmergency); err != nil {
		t.Fatal(err)
	}
}

// The relay is asked outside the lock of the node: a slow answer holds up no decision.
func TestTheRelayIsNotAskedUnderTheLockOfTheNode(t *testing.T) {
	r := activeRig(t)
	r.n.SetPeerMedia(true, 0, 0)
	r.n.Leftovers = func(ctx context.Context) relay.Leftovers {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no bound on the time")
		}
		done := make(chan struct{})
		go func() { r.n.State(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the node is locked while the relay is asked")
		}
		return relay.Leftovers{}
	}
	if err := r.n.RequestSwitchover(); err != nil {
		t.Fatal(err)
	}
}

// New settings wait while such a session carries audio, also with no call up and a standby that has every call; they go on when it is silent.
func TestNewSettingsWaitForSessionsWithoutACallRecord(t *testing.T) {
	r, s, _, sum := activeWithNewSettings(t)
	r.n.CallsUp = func() (int, bool) { return 0, true }
	r.n.SetPeerMedia(true, 0, 0)
	left := relay.Leftovers{Sessions: 1}
	r.n.Leftovers = func(context.Context) relay.Leftovers { return left }
	done, err := r.n.ApplySettings(sum)
	if done || err == nil || !strings.Contains(err.Error(), `confirm with "1 CALL LOSES ITS AUDIO"`) || !strings.Contains(err.Error(), "ha switchover anyway") {
		t.Fatalf("%v %v", done, err)
	}
	if r.look(s, time.Second); r.n.State().Role != Active {
		t.Fatal("handed over")
	}
	left = relay.Leftovers{}
	r.n.SetPeerMedia(true, 0, 0)
	if _, err := r.n.ApplySettings(sum); err != nil {
		t.Fatal(err)
	}
	r.look(s, time.Second)
	if r.n.State().Role != Standby {
		t.Errorf("%+v", r.n.State())
	}
}

// What the service of a node asks its relay: the sessions that the published listing of the dialogs does not have, and when the relay does not answer it is
// not known.
func TestTheServiceAsksItsOwnRelayAboutSessionsWithoutACallRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if got := relayLeftovers(ctx, "127.0.0.1:1", t.TempDir()+"/none", time.Now(), func(...string) ([]byte, error) { return nil, errors.New("no systemd") }); got != (relay.Leftovers{Sessions: -1}) {
		t.Errorf("%+v", got)
	}
}
