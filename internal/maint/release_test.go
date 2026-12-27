// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

var (
	shownCreated = time.Unix(1_700_000_000, 0)
	shown        = relay.SeenMark(shownCreated)
)

func relayMadeAt(at time.Time) func() (relay.Relay, error) {
	return func() (relay.Relay, error) {
		return &releaseRelay{sessions: map[string]bool{"lost@x": false}, made: at}, nil
	}
}

type releaseRelay struct {
	sessions map[string]bool // Call-ID: of an emergency call
	deleted  []string
	made     time.Time
	heard    time.Time
}

func (r *releaseRelay) List(context.Context) ([]string, error) {
	var out []string
	for id := range r.sessions {
		out = append(out, id)
	}
	return out, nil
}

func (r *releaseRelay) Query(_ context.Context, id string) (relay.Session, error) {
	sos, ok := r.sessions[id]
	if !ok {
		return relay.Session{}, errors.New("Unknown call-id")
	}
	if !r.made.IsZero() {
		return relay.Session{Created: r.made, Emergency: sos}, nil
	}
	if !r.heard.IsZero() {
		return relay.Session{Created: r.heard.Add(-time.Hour), LastPacket: r.heard, PacketKnown: true, Emergency: sos}, nil
	}
	return relay.Session{Created: shownCreated, LastPacket: shownCreated.Add(time.Minute), Emergency: sos}, nil
}

func (r *releaseRelay) Delete(_ context.Context, id string) error {
	r.deleted = append(r.deleted, id)
	delete(r.sessions, id)
	return nil
}

func (r *releaseRelay) Foreign(context.Context) (int, error) { return 0, nil }

// releaseRig is a rig whose signalling service holds a dialog of "held@x", and whose reaper lists "lost@x", "sos@x" and "held@x".
func releaseRig(t *testing.T) (*rig, *releaseRelay) {
	t.Helper()
	r := newRig(t)
	c := &calls{service: r.svc, dialogs: []dialog{{1, "held@x", 4}}, deafTo: map[string]bool{}, refuse: map[string]bool{}}
	r.h.RPC = c.rpc
	rl := &releaseRelay{sessions: map[string]bool{"lost@x": false, "sos@x": true, "held@x": false, "unlisted@x": false}}
	r.h.Relay = func() (relay.Relay, error) { return rl, nil }
	r.h.HeldFile = filepath.Join(t.TempDir(), "held.json")
	publish(t, r, r.h.Now())
	return r, rl
}

func publish(t *testing.T, r *rig, at time.Time) {
	t.Helper()
	old := shownCreated
	if err := relay.PublishHeld(r.h.HeldFile, relay.HeldList{Time: at, Sessions: []relay.HeldSession{
		{CallID: "lost@x", Created: old}, {CallID: "sos@x", Created: old, Emergency: true}, {CallID: "held@x", Created: old}}}); err != nil {
		t.Fatal(err)
	}
}

func TestOneRelaySessionIsReleasedByAPerson(t *testing.T) {
	r, rl := releaseRig(t)
	if _, err := r.h.ReleaseSession("lost@x", relay.ConfirmRelease, shown); err != nil {
		t.Fatal(err)
	}
	if _, err := r.h.ReleaseSession("sos@x", relay.ConfirmReleaseEmergency, shown); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rl.deleted, []string{"lost@x", "sos@x"}) {
		t.Errorf("%v", rl.deleted)
	}
}

func TestAReleaseThatTheHelperRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		id, phrase string
		change     func(*rig, *testing.T)
		says       string
	}{
		"a session with a dialog":      {"held@x", relay.ConfirmRelease, nil, "calls end"},
		"a session that is not listed": {"unlisted@x", relay.ConfirmRelease, nil, "not in the list"},
		"no phrase":                    {"lost@x", "", nil, relay.ConfirmRelease},
		"a 911 session":                {"sos@x", relay.ConfirmRelease, nil, "EMERGENCY"},
		"a stale list":                 {"lost@x", relay.ConfirmRelease, func(r *rig, t *testing.T) { publish(t, r, r.h.Now().Add(-time.Hour)) }, "no current list"},
		"the standby":                  {"lost@x", relay.ConfirmRelease, func(r *rig, t *testing.T) { r.pair(t); r.haStatus(t, "standby", time.Second) }, "active"},
		"a role that is not known":     {"lost@x", relay.ConfirmRelease, func(r *rig, t *testing.T) { r.pair(t) }, "active"},
		"no dialog listing":            {"lost@x", relay.ConfirmRelease, func(r *rig, _ *testing.T) { r.h.RPC = deadRPC }, "nothing was released"},
		"a Call-ID that is none":       {"a b", relay.ConfirmRelease, nil, "Call-ID"},
		"a session made anew":          {"lost@x", relay.ConfirmRelease, func(r *rig, _ *testing.T) { r.h.Relay = relayMadeAt(shownCreated.Add(time.Minute)) }, "not the session"},
	} {
		r, rl := releaseRig(t)
		if c.change != nil {
			c.change(r, t)
		}
		_, err := r.h.ReleaseSession(c.id, c.phrase, shown)
		if !errors.Is(err, applyspool.ErrRefused) || !strings.Contains(err.Error(), c.says) || len(rl.deleted) != 0 {
			t.Errorf("%s: %v %v", name, err, rl.deleted)
		}
	}
}

func TestTheActiveNodeOfAPairReleases(t *testing.T) {
	r, rl := releaseRig(t)
	r.pair(t)
	r.haStatus(t, "active", time.Second)
	if _, err := r.h.ReleaseSession("lost@x", relay.ConfirmRelease, shown); err != nil || len(rl.deleted) != 1 {
		t.Fatal(err, rl.deleted)
	}
}

func deadRPC(string, ...any) ([]any, error) { return nil, errors.New("no control socket") }

func TestTheHelperSaysWhatTheSessionsWithoutADialogCarry(t *testing.T) {
	r, rl := releaseRig(t)
	rl.sessions = map[string]bool{"held@x": false, "lost@x": false, "sos@x": true}
	rl.heard = r.h.Now()
	if l, err := r.h.Leftovers(); err != nil || l != (relay.Leftovers{Sessions: 2, Emergency: 1}) {
		t.Fatal(l, err)
	}
	r.h.Relay = func() (relay.Relay, error) { return nil, errors.New("no port") }
	if l, err := r.h.Leftovers(); err != nil || l.Sessions != -1 {
		t.Fatal(l, err)
	}
}
