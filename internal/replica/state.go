// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"sync"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
)

// stateBox holds the conditions for the reader that is not the goroutine of Step.
type stateBox struct {
	mu sync.Mutex
	c  []alarm.Condition
}

func (b *stateBox) set(c []alarm.Condition) {
	b.mu.Lock()
	b.c = c
	b.mu.Unlock()
}

func (b *stateBox) get() []alarm.Condition {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]alarm.Condition(nil), b.c...)
}
