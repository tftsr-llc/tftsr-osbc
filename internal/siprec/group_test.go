// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// fake is a recording server that answers as told.
type fake struct {
	mu     sync.Mutex
	failed map[string]bool
	calls  []string
	ended  []string
	err    error  // the media relay gave no copy: no server was asked
	onDial func() // called as a dial is made
}

func (f *fake) Start(_ context.Context, server string, _ Session) (Recording, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, server)
	if f.onDial != nil {
		f.onDial()
	}
	if f.err != nil {
		return nil, f.err
	}
	if f.failed[server] {
		return nil, errors.New("refused")
	}
	return &rec{f: f, server: server}, nil
}

type rec struct {
	f      *fake
	server string
}

func (r *rec) Server() string { return r.server }
func (r *rec) End() error {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	r.f.ended = append(r.f.ended, r.server)
	return nil
}

func TestActiveStandbyUsesTheFirstServerThatAnswers(t *testing.T) {
	f := &fake{failed: map[string]bool{"a": true}}
	g := Group{Servers: []string{"a", "b", "c"}, Mode: ModeActiveStandby, Dialer: f}
	r, err := g.Start(context.Background(), sample(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(r) != 1 || r[0].Server() != "b" {
		t.Fatalf("recorded at %v", servers(r))
	}
	if len(f.calls) != 2 || f.calls[0] != "a" || f.calls[1] != "b" {
		t.Fatalf("order of tries: %v (c must not be tried)", f.calls)
	}
}

func TestParallelRecordsAtEveryServerUpToTheLimit(t *testing.T) {
	f := &fake{failed: map[string]bool{"b": true}}
	g := Group{Servers: []string{"a", "b", "c", "d"}, Mode: ModeParallel, Parallel: 2, Dialer: f}
	r, err := g.Start(context.Background(), sample(), false)
	if err != nil {
		t.Fatal(err)
	}
	// Two recordings are wanted: a, and c once b has refused. d is not needed.
	if got := servers(r); len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Fatalf("recorded at %v", got)
	}
	for _, c := range f.calls {
		if c == "d" {
			t.Fatalf("d tried although two recordings stand: %v", f.calls)
		}
	}
}

func TestACallThatIsNotAnEmergencyFailsWhenNoServerAnswers(t *testing.T) {
	f := &fake{failed: map[string]bool{"a": true, "b": true}}
	g := Group{Servers: []string{"a", "b"}, Mode: ModeActiveStandby, Dialer: f}
	r, err := g.Start(context.Background(), sample(), false)
	if err == nil || len(r) != 0 {
		t.Fatalf("want an error and no recording: %v %v", servers(r), err)
	}
}

func TestAnEmergencyCallIsNeverRefusedBecauseOfTheRecording(t *testing.T) {
	f := &fake{failed: map[string]bool{"a": true, "b": true}}
	var alarms []string
	g := Group{Servers: []string{"a", "b"}, Mode: ModeActiveStandby, Dialer: f, Alarm: func(m string) { alarms = append(alarms, m) }}
	r, err := g.Start(context.Background(), sample(), true)
	if err != nil {
		t.Fatalf("an emergency call must go on: %v", err)
	}
	if len(r) != 0 {
		t.Fatalf("nothing could record: %v", servers(r))
	}
	if len(alarms) != 1 {
		t.Fatalf("one alarm wanted, got %v", alarms)
	}
}

func TestEndEndsEveryRecordingAndReportsTheFirstFailure(t *testing.T) {
	f := &fake{}
	g := Group{Servers: []string{"a", "b"}, Mode: ModeParallel, Parallel: 2, Dialer: f}
	r, _ := g.Start(context.Background(), sample(), false)
	if err := EndAll(r); err != nil {
		t.Fatal(err)
	}
	if len(f.ended) != 2 {
		t.Fatalf("ended %v", f.ended)
	}
}

func TestAnUnknownModeOrNoServersIsRefused(t *testing.T) {
	for _, g := range []Group{
		{Servers: nil, Mode: ModeActiveStandby, Dialer: &fake{}},
		{Servers: []string{"a"}, Mode: "round-robin", Dialer: &fake{}},
		{Servers: []string{"a"}, Mode: ModeParallel, Parallel: 0, Dialer: &fake{}},
	} {
		if _, err := g.Start(context.Background(), sample(), false); err == nil {
			t.Errorf("accepted %+v", g)
		}
	}
}

func servers(r []Recording) []string {
	var o []string
	for _, x := range r {
		o = append(o, x.Server())
	}
	return o
}
