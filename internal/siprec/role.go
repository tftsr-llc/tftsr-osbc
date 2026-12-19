// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"sync"
	"time"
)

// RoleTTL is how long a word about the role is believed. The management service, which reads the HA role, repeats it every few seconds.
const RoleTTL = 30 * time.Second

// A Role says whether this node of a pair is the standby. The list of marked calls is copied to both nodes, but only the active node carries the media, so only
// it records. The word comes from the management service (the one program allowed to speak to the control interface); a node that has not been told, or
// whose word is old, is not taken for a standby: a recording that is lost is worse than one that is doubled.
type Role struct {
	Now func() time.Time

	mu      sync.Mutex
	standby bool
	at      time.Time
}

func (r *Role) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Set records what the management service said.
func (r *Role) Set(standby bool) {
	r.mu.Lock()
	r.standby, r.at = standby, r.now()
	r.mu.Unlock()
}

// Standby is true only while a recent word says so.
func (r *Role) Standby() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.standby && r.now().Sub(r.at) <= RoleTTL
}
