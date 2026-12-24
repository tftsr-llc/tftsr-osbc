// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// aRelay is a relay with sessions: its own, and the peer's.
type aRelay struct {
	mu           sync.Mutex
	own, foreign int
	ids          []string
	signal       map[string]int64
	made         map[string]int64 // when the session was made (4000 if it is not said)
	did          []string
	err          error
}

func (r *aRelay) CLI(_ context.Context, body string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return "", r.err
	}
	switch body {
	case "active":
		r.own, r.foreign = r.own+r.foreign, 0
	case "standby":
		r.own, r.foreign = 0, r.own+r.foreign
	case "list numsessions":
		return fmt.Sprintf("Current sessions own: %d\nCurrent sessions foreign: %d\n", r.own, r.foreign), nil
	default:
		return "", errors.New("unknown command")
	}
	r.did = append(r.did, body)
	return "Ok\n", nil
}

func (r *aRelay) List(context.Context) ([]string, error) { return slices.Clone(r.ids), r.err }

func (r *aRelay) Query(_ context.Context, id string) (relay.Session, error) {
	made := int64(4000)
	if v, ok := r.made[id]; ok {
		made = v
	}
	return relay.Session{Created: time.Unix(made, 0), LastSignal: time.Unix(r.signal[id], 0)}, nil
}

func (r *aRelay) Delete(_ context.Context, id string) error {
	r.did = append(r.did, "delete "+id)
	r.ids = slices.DeleteFunc(r.ids, func(s string) bool { return s == id })
	return nil
}

func (r *aRelay) took() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := strings.Join(r.did, ",")
	r.did = nil
	return s
}

func owner(r *aRelay) (*MediaOwner, *time.Time) {
	now := time.Unix(1000, 0)
	return &MediaOwner{CLI: r.CLI, Role: func() Role { return Standby }, Found: func(bool, string) {}, Logf: func(string, ...any) {}, Now: func() time.Time { return now }}, &now
}

func TestTheRelayFollowsTheRoleAndIsLeftAloneWhenItDoes(t *testing.T) {
	r := &aRelay{own: 2, foreign: 3}
	m, now := owner(r)
	for i, c := range []struct {
		role Role
		want string
	}{{Unknown, ""}, {Promoting, ""}, {Active, "active"}, {Active, ""}, {Promoting, ""}, {Standby, "standby"}, {Standby, ""}} {
		if err := m.settle(context.Background(), c.role); err != nil || r.took() != c.want {
			t.Errorf("%d: %v", i, err)
		}
	}
	// a database that came back gets all sessions, now and once more; a standby has nothing to tell
	m.Push()
	_ = m.settle(context.Background(), Standby)
	_ = m.settle(context.Background(), Active)
	if got := r.took(); got != "active" { // for the role, not for the push
		t.Errorf("%q", got)
	}
	m.Push()
	for i, c := range []struct {
		after time.Duration
		want  string
	}{{0, "active"}, {0, ""}, {PushAgain - time.Second, ""}, {time.Second, "active"}, {time.Hour, ""}} {
		*now = now.Add(c.after)
		if err := m.settle(context.Background(), Active); err != nil {
			t.Error(err)
		}
		if got := r.took(); got != c.want {
			t.Errorf("push %d: %q", i, got)
		}
	}
	// a push that fails is not forgotten
	m.Push()
	r.err = errors.New("no")
	if err := m.settle(context.Background(), Active); err == nil {
		t.Error("the error is lost")
	}
	r.err = nil
	if _ = m.settle(context.Background(), Active); r.took() != "active" {
		t.Error("the push was forgotten")
	}
}

func TestARelayThatDoesNotFollowIsAnAlarmAfterAWhileAndOneThatIsNotThereIsNone(t *testing.T) {
	m, now := owner(&aRelay{})
	ok, why := true, ""
	m.Found = func(o bool, w string) { ok, why = o, w }
	bad := errors.New("it said no")
	m.tell(Active, bad)
	*now = now.Add(mediaGrace - time.Second)
	if m.tell(Active, bad); !ok {
		t.Error("too soon")
	}
	*now = now.Add(time.Second)
	if m.tell(Active, bad); ok || !strings.Contains(why, "it said no") || !strings.Contains(why, "active") {
		t.Errorf("%v %q", ok, why)
	}
	if m.tell(Active, fmt.Errorf("dial: %w", syscall.ECONNREFUSED)); !ok {
		t.Error("no relay is the alarm of the relay")
	}
	m.tell(Active, bad)
	*now = now.Add(mediaGrace)
	if m.tell(Active, bad); ok {
		t.Error("not raised again")
	}
	if m.tell(Active, nil); !ok {
		t.Error("stays")
	}
}

func TestTheOwnerSeesAChangeOfRoleAtOnce(t *testing.T) {
	r := &aRelay{foreign: 4}
	m, _ := owner(r)
	m.Now = time.Now
	var mu sync.Mutex
	role := Standby
	m.Role = func() Role { mu.Lock(); defer mu.Unlock(); return role }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.Run(ctx) }()
	time.Sleep(3 * mediaLook)
	mu.Lock()
	role = Active
	mu.Unlock()
	start := time.Now()
	for r.took() != "active" {
		if time.Since(start) > 2*time.Second {
			t.Fatal("not taken over")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	m.GiveUp(context.Background())
	if got := r.took(); got != "standby" {
		t.Errorf("at the end: %q", got)
	}
}
