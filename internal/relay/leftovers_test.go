// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"errors"
	"testing"
	"time"
)

// heard is a session whose relay said when its last packet came (zero: none ever did).
func heard(last time.Duration, emergency bool) Session {
	s := Session{Created: ago(10 * time.Hour), LastSignal: ago(10 * time.Hour), PacketKnown: true, Emergency: emergency}
	if last >= 0 {
		s.LastPacket = ago(last)
	}
	return s
}

func count(t *testing.T, rl Relay, dialogs map[string]bool) Leftovers {
	t.Helper()
	return CountLeftovers(context.Background(), rl, func(context.Context) (map[string]bool, error) {
		if dialogs == nil {
			return nil, errors.New("not listed")
		}
		return dialogs, nil
	}, ago(0))
}

// Audio at risk is what a session without a dialog carries while it had packets lately: not a silent one, and not one with a dialog, which is counted as a call.
func TestALeftoverSessionIsAtRiskWhileItHadPacketsRecently(t *testing.T) {
	for name, c := range map[string]struct {
		s    Session
		want Leftovers
	}{
		"talking":                     {heard(time.Second, false), Leftovers{Sessions: 1}},
		"just inside the window":      {heard(RecentAudio-time.Second, false), Leftovers{Sessions: 1}},
		"silent":                      {heard(RecentAudio+time.Second, false), Leftovers{}},
		"never a packet":              {heard(-1, false), Leftovers{}},
		"911 talking":                 {heard(time.Second, true), Leftovers{Sessions: 1, Emergency: 1}},
		"911 silent":                  {heard(time.Hour, true), Leftovers{}},
		"the last packet not said":    {Session{Created: ago(time.Hour)}, Leftovers{Sessions: 1}},
		"911, last packet not said":   {Session{Created: ago(time.Hour), Emergency: true}, Leftovers{Sessions: 1, Emergency: 1}},
		"times that do not agree":     {Session{Created: ago(time.Hour), LastPacket: ago(2 * time.Hour), PacketKnown: true}, Leftovers{Sessions: 1}},
		"a packet from the future":    {Session{Created: ago(time.Hour), LastPacket: ago(-time.Hour), PacketKnown: true}, Leftovers{Sessions: 1}},
		"no creation time in its age": {Session{PacketKnown: true}, Leftovers{Sessions: 1}},
	} {
		f := &fakeRelay{calls: map[string]Session{"x": c.s, "call": heard(time.Second, true)}}
		if got := count(t, f, map[string]bool{"call": true}); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// Whatever cannot be read is audio at risk.
func TestWhatCannotBeReadOfTheRelayIsAtRisk(t *testing.T) {
	calls := map[string]Session{"x": heard(time.Hour, false)}
	if got := count(t, &fakeRelay{listErr: errors.New("down")}, map[string]bool{}); got != (Leftovers{Sessions: -1}) {
		t.Errorf("list: %+v", got)
	}
	// a session that is listed and cannot be asked about
	if got := count(t, &fakeRelay{calls: calls, queryErr: errors.New("no")}, map[string]bool{}); got != (Leftovers{Sessions: 1}) {
		t.Errorf("query: %+v", got)
	}
	// one that has ended between the list and the question is not there any more
	if got := count(t, &endsOnQuery{fakeRelay{calls: map[string]Session{"x": heard(0, false)}}}, map[string]bool{}); got != (Leftovers{}) {
		t.Errorf("ended: %+v", got)
	}
	// with no list of the dialogs every session counts as one without
	if got := count(t, &fakeRelay{calls: map[string]Session{"x": heard(0, false), "y": heard(0, true)}}, nil); got != (Leftovers{Sessions: 2, Emergency: 1}) {
		t.Errorf("dialogs: %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := CountLeftovers(ctx, &fakeRelay{calls: calls}, func(context.Context) (map[string]bool, error) { return nil, nil }, ago(0)); got.Sessions != -1 {
		t.Errorf("out of time: %+v", got)
	}
}

type endsOnQuery struct{ fakeRelay }

func (e *endsOnQuery) Query(_ context.Context, id string) (Session, error) {
	delete(e.calls, id)
	return Session{}, errors.New("unknown call-id")
}

func TestTheQueryAnswerSaysWhetherTheLastPacketIsKnown(t *testing.T) {
	q := func(streams ...any) Session {
		s, err := parseSession(map[string]any{"created": int64(100), "tags": map[string]any{"a": map[string]any{"medias": []any{map[string]any{"streams": streams}}}}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	said, never := map[string]any{"last packet": int64(100)}, map[string]any{"last packet": int64(0)}
	if !q(said).PacketKnown || !q(never).PacketKnown || !q(said, never).PacketKnown {
		t.Error("a stream that gives its last packet is known")
	}
	for name, s := range map[string]Session{"no streams": q(), "a stream without it": q(said, map[string]any{}), "not a time": q(map[string]any{"last packet": "x"})} {
		if s.PacketKnown {
			t.Error(name)
		}
	}
}

// A listing that was published a while ago does not have the calls set up since: a session younger than it is such a call, not a leftover.
func TestASessionYoungerThanThePublishedListingIsNotALeftover(t *testing.T) {
	younger := Session{Created: ago(10 * time.Second), LastPacket: ago(time.Second), PacketKnown: true}
	older := Session{Created: ago(time.Hour), LastPacket: ago(time.Second), PacketKnown: true}
	f := &fakeRelay{calls: map[string]Session{"new": younger, "left": older}}
	listed := func(err error) func(context.Context) (map[string]bool, time.Time, error) {
		return func(context.Context) (map[string]bool, time.Time, error) {
			return map[string]bool{}, ago(30 * time.Second), err
		}
	}
	if got := CountLeftoversListed(context.Background(), f, listed(nil), ago(0)); got != (Leftovers{Sessions: 1}) {
		t.Errorf("%+v", got)
	}
	// a listing that cannot be read says nothing of when
	if got := CountLeftoversListed(context.Background(), f, listed(errors.New("stale")), ago(0)); got != (Leftovers{Sessions: 2}) {
		t.Errorf("unread: %+v", got)
	}
}

// A count that is cut short still says how many sessions it saw with audio: a forced upgrade waits for those.
func TestACountThatIsCutShortKeepsWhatItSaw(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rl := &cutRelay{fakeRelay: &fakeRelay{}, cancel: cancel}
	got := CountLeftovers(ctx, rl, func(context.Context) (map[string]bool, error) { return nil, nil }, time.Unix(1_800_000_000, 0))
	if got != (Leftovers{Sessions: -1, Known: 1}) {
		t.Fatalf("%+v", got)
	}
}

// cutRelay has three sessions; the time is over after the first was asked about.
type cutRelay struct {
	*fakeRelay
	cancel  func()
	queries int
}

func (c *cutRelay) List(context.Context) ([]string, error) { return []string{"a", "b", "c"}, nil }

func (c *cutRelay) Query(context.Context, string) (Session, error) {
	c.queries++
	if c.queries > 1 {
		c.cancel()
	}
	return Session{}, nil
}
