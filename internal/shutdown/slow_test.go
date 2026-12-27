// SPDX-License-Identifier: AGPL-3.0-only

package shutdown

import (
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// slowRelay makes the relay of the machine answer after `takes` of its clock, and looks at the status of the wait all that while.
func slowRelay(t *testing.T, m *sbc, takes time.Duration, during func()) (stale *int) {
	t.Helper()
	was := beat
	beat = time.Millisecond
	t.Cleanup(func() { beat = was })
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return m.now }
	m.env.Now = clock
	stale = new(int)
	m.env.Leftovers = func() relay.Leftovers {
		for range int(takes / time.Second) {
			mu.Lock()
			m.now = m.now.Add(time.Second)
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			if _, ok := ReadStatus(m.env.Root, clock()); !ok {
				*stale++
			}
		}
		if during != nil {
			during()
		}
		return m.left
	}
	return stale
}

// The relay may take 20 seconds and more, and a status counts for 10: it is written again all that while, so that a cancel finds the wait and a second
// wait takes its limit over.
func TestTheStatusStaysFreshWhileTheRelayIsAsked(t *testing.T) {
	m := newSBC(t, 0)
	m.left = relay.Leftovers{Sessions: 1}
	var fresh []bool
	m.each = func(time.Duration) {
		_, ok := ReadStatus(m.env.Root, m.now)
		fresh = append(fresh, ok)
	}
	stale := slowRelay(t, m, 25*time.Second, nil)
	if r, _ := m.wait(t, time.Minute); r.Outcome != Limit {
		t.Fatalf("%+v", r)
	}
	if *stale != 0 {
		t.Errorf("no fresh status %d times while the relay was asked", *stale)
	}
	for i, ok := range fresh {
		if !ok {
			t.Errorf("the status of step %d is stale when it is written", i)
		}
	}
}

// A cancel that comes while the relay is asked is obeyed: the wait does not end as drained over it.
func TestACancelWhileTheRelayIsAskedIsObeyed(t *testing.T) {
	m := newSBC(t, 0)
	n := 0
	slowRelay(t, m, 3*time.Second, func() {
		if n++; n == 2 { // the answer that would end the wait
			if err := Cancel(m.env.Root, m.env.Now()); err != nil {
				t.Error(err)
			}
		}
	})
	if r, _ := m.wait(t, time.Minute); r.Outcome != Cancelled || m.refused {
		t.Fatalf("%+v refused %v", r, m.refused)
	}
}

// The settle time is between the refusal and a look at the calls: an answer of the relay that takes long does not stand in for it, because a call
// admitted just before the refusal may be in the count only at a later look.
func TestASlowAnswerOfTheRelayIsNotTheSettleTime(t *testing.T) {
	m := newSBC(t, 0)
	was := beat
	beat = time.Hour // nothing else reads the clock while the fake moves it
	t.Cleanup(func() { beat = was })
	asked := 0
	m.env.Leftovers = func() relay.Leftovers {
		if asked++; asked == 2 {
			m.now = m.now.Add(20 * time.Second)
		}
		return relay.Leftovers{}
	}
	start := m.now
	var looked time.Duration
	m.env.Calls = func() int { looked = m.now.Sub(start); return 0 }
	r, took := m.wait(t, time.Minute)
	if r.Outcome != Drained || asked < 3 || looked < settle || took < looked {
		t.Fatalf("%+v after %s, asked %d times, the calls last looked at after %s", r, took, asked, looked)
	}
}

// The settle time starts when the refusal is in force, not when it is asked for: a refusal that takes long (the maintenance lock, a signalling service
// that answers late) does not stand in for it.
func TestASlowRefusalIsNotTheSettleTime(t *testing.T) {
	m := newSBC(t, 0)
	refuse := m.env.Refuse
	var inForce time.Time
	m.env.Refuse = func() error {
		if inForce.IsZero() {
			m.now = m.now.Add(20 * time.Second)
			inForce = m.now
		}
		return refuse()
	}
	var looked time.Time
	m.env.Calls = func() int { looked = m.now; return 0 }
	if r, _ := m.wait(t, time.Minute); r.Outcome != Drained || looked.Sub(inForce) < settle {
		t.Fatalf("%+v, the calls last looked at %s after the refusal was in force", r, looked.Sub(inForce))
	}
}

// A count of the calls may be taken at any moment of the asking, so a count that takes long to answer is not settle time either.
func TestASlowCountOfTheCallsIsNotTheSettleTime(t *testing.T) {
	m := newSBC(t, 0)
	start := m.now
	var asked time.Duration // when the last count was asked for
	n := 0
	m.env.Calls = func() int {
		asked = m.now.Sub(start)
		if n++; n == 2 {
			m.now = m.now.Add(20 * time.Second)
		}
		return 0
	}
	if r, _ := m.wait(t, time.Minute); r.Outcome != Drained || asked < settle {
		t.Fatalf("%+v, the calls last asked for after %s", r, asked)
	}
}
