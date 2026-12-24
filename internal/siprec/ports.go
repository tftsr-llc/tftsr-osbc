// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrPorts is returned when recording holds as many media ports as it may, or too few are free: the audio of calls comes before their recording.
var ErrPorts = errors.New("siprec: recording may take no more media ports")

// PortBudget is what recording may take of the media ports. The copy of a call needs as many ports as the call, and a relay with no free port gives a new call no
// audio, so recording stops first, for an emergency call too:
//
//   - it holds at most half of the ports: the 6,000 calls the SBC is made for need 24,000 of the 49,152, and always find them;
//   - it takes none that would leave fewer than a quarter free;
//   - for calls that are not emergency calls it stops earlier: at three quarters of what it may hold, and when it would leave fewer than three eighths free. The
//     emergency calls that come then are still recorded.
type PortBudget struct {
	// Total is how many ports the relay has.
	Total int
	// InUse counts the ports of the relay that are bound, those of calls and of recordings. Nil, or an error, and only what recording holds is judged.
	InUse func() (int, error)
	Now   func() time.Time

	mu     sync.Mutex
	held   map[string]int // by the tag of the copy
	sum    int
	used   int
	usedAt time.Time
	blind  bool // the last count failed
}

// inUseFor is how long a count of the ports is used: it is read from a table with a line for each.
const inUseFor = 2 * time.Second

// portsOf is what n streams take: a port for the RTP and one for the RTCP.
func portsOf(n int) int { return 2 * n }

// Max is the most recording may hold.
func (b *PortBudget) Max() int {
	if b == nil {
		return 0
	}
	return b.Total / 2
}

// Held is what recording holds.
func (b *PortBudget) Held() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sum
}

// Room says why no recording may be started now, or nil. A nil budget has no bound.
func (b *PortBudget) Room(emergency bool) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.room(portsOf(2), emergency)
}

// Unknown says that the ports in use could not be counted at the last look: only the bound on what recording holds is kept then.
func (b *PortBudget) Unknown() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.blind
}

func (b *PortBudget) room(n int, emergency bool) error {
	most, keep, kept := b.Total/2, b.Total/4, "a quarter is"
	if !emergency {
		most, keep, kept = most*3/4, b.Total*3/8, "three eighths are"
	}
	if b.sum+n > most {
		return fmt.Errorf("%w: it holds %d of the %d it may", ErrPorts, b.sum, most)
	}
	if b.InUse == nil {
		return nil
	}
	now := time.Now()
	if b.Now != nil {
		now = b.Now()
	}
	if b.usedAt.IsZero() || now.Sub(b.usedAt) >= inUseFor {
		used, err := b.InUse()
		b.blind = err != nil
		if err != nil {
			return nil //nolint:nilerr // ports that cannot be counted do not stop a recording: the bound on what recording holds stands
		}
		b.used, b.usedAt = used, now
	}
	if b.Total-b.used-n < keep {
		return fmt.Errorf("%w: %d of the %d are in use, and %s kept free for calls", ErrPorts, b.used, b.Total, kept)
	}
	return nil
}

// take reserves the ports of a copy.
func (b *PortBudget) take(tag string, n int) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.room(n, true); err != nil {
		return err
	}
	b.put(tag, n)
	b.used += n // until the next count
	return nil
}

// put sets what a tag holds. The caller holds b.mu.
func (b *PortBudget) put(tag string, n int) {
	if b.held == nil {
		b.held = map[string]int{}
	}
	b.sum += n - b.held[tag]
	if n == 0 {
		delete(b.held, tag)
		return
	}
	b.held[tag] = n
}

func (b *PortBudget) set(tag string, n int) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.put(tag, n)
}

func (b *PortBudget) free(tag string) { b.set(tag, 0) }

// split shares what a copy holds among its legs, which are taken away one by one.
func (b *PortBudget) split(tag string, legs []string) {
	if b == nil || len(legs) < 2 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.held[tag]
	if n == 0 {
		return
	}
	b.put(tag, 0)
	for _, l := range legs {
		b.put(l, n/len(legs))
	}
}
