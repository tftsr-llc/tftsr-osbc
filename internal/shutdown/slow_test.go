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
