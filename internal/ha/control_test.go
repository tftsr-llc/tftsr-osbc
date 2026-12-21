// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeSwitch struct {
	err   error
	calls int
}

func (f *fakeSwitch) RequestSwitchover() error { f.calls++; return f.err }

func startControl(t *testing.T, uid int, n SwitchNode) string {
	t.Helper()
	p := sockPath(t)
	c := &Control{Socket: p, UID: uid, Node: n}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; i < 200; i++ {
		if _, err := os.Lstat(p); err == nil {
			return p
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the socket did not appear")
	return ""
}

func TestTheControlSocketAsksForASwitchover(t *testing.T) {
	asUID(t, 4242)
	f := &fakeSwitch{}
	p := startControl(t, 4242, f)
	if err := AskSwitchover(context.Background(), p, 4242); err != nil || f.calls != 1 {
		t.Fatalf("%v %d", err, f.calls)
	}
}

func TestTheControlSocketGivesTheReasonOfARefusal(t *testing.T) {
	asUID(t, 4242)
	f := &fakeSwitch{err: errors.New("the standby does not reach the gateway")}
	p := startControl(t, 4242, f)
	err := AskSwitchover(context.Background(), p, 4242)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "gateway") {
		t.Fatalf("%v", err)
	}
}

func TestTheControlSocketTakesNothingElse(t *testing.T) {
	asUID(t, 4242)
	f := &fakeSwitch{}
	p := startControl(t, 4242, f)
	_, err := LocalCall(context.Background(), p, 4242, []byte("reboot"), time.Second)
	var re *SyncRefused
	if !errors.As(err, &re) || f.calls != 0 {
		t.Fatalf("%v %d", err, f.calls)
	}
}

func TestTheControlSocketIsForTheManagementUserOnly(t *testing.T) {
	asUID(t, 1000)
	f := &fakeSwitch{}
	p := startControl(t, 4242, f)
	if err := AskSwitchover(context.Background(), p, 4242); err == nil || f.calls != 0 {
		t.Fatalf("%v %d", err, f.calls)
	}
}

type fakeStandby struct {
	fakeSwitch
	st State
}

func (f *fakeStandby) State() State { return f.st }

func TestAStandbyForwardsTheSwitchoverToTheActiveNode(t *testing.T) {
	asUID(t, 4242)
	f := &fakeStandby{st: State{Role: Standby, Ready: true}}
	forwarded := 0
	p := sockPath(t)
	c := &Control{Socket: p, UID: 4242, Node: f, Forward: func(context.Context) error { forwarded++; return nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, func() bool { return socketExists(p) })
	if err := AskSwitchover(context.Background(), p, 4242); err != nil || forwarded != 1 || f.calls != 0 {
		t.Fatalf("%v %d %d", err, forwarded, f.calls)
	}
	// the peer's refusal comes back as it is
	c.Forward = func(context.Context) error {
		return &SyncRefused{Reason: "peer: the standby says it is not ready to take over"}
	}
	err := AskSwitchover(context.Background(), p, 4242)
	var re *SyncRefused
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "not ready") {
		t.Fatalf("%v", err)
	}
	// a quiesced standby is told what to do and the peer is not bothered
	f.st.Quiesced = true
	forwarded = 0
	c.Forward = func(context.Context) error { forwarded++; return nil }
	err = AskSwitchover(context.Background(), p, 4242)
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "quiesced") || forwarded != 0 {
		t.Fatalf("%v %d", err, forwarded)
	}
}

func TestAnActiveNodeDoesNotForward(t *testing.T) {
	asUID(t, 4242)
	f := &fakeStandby{st: State{Role: Active, Ready: true}}
	forwarded := 0
	p := sockPath(t)
	c := &Control{Socket: p, UID: 4242, Node: f, Forward: func(context.Context) error { forwarded++; return nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, func() bool { return socketExists(p) })
	if err := AskSwitchover(context.Background(), p, 4242); err != nil || forwarded != 0 || f.calls != 1 {
		t.Fatalf("%v %d %d", err, forwarded, f.calls)
	}
}
