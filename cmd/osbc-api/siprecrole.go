// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"time"
)

// siprecRoleEvery is how often the recording service is told the role of the node (its word is believed for siprec.RoleTTL).
const siprecRoleEvery = 5 * time.Second

// pushRecordingRole tells the recording service, once, whether this node is the standby of a pair. Only a node of a pair with a siprec section says anything;
// a node whose role cannot be read says nothing, and the service takes a node that has not been heard of for a standby that is not.
func pushRecordingRole(ctx context.Context, enabled func() bool, role func() (string, error), set func(ctx context.Context, standby bool) error) {
	if !enabled() {
		return
	}
	r, err := role()
	if err != nil {
		return
	}
	_ = set(ctx, r == "standby")
}

// runRecordingRole repeats pushRecordingRole until ctx ends.
func runRecordingRole(ctx context.Context, enabled func() bool, role func() (string, error), set func(ctx context.Context, standby bool) error) {
	t := time.NewTicker(siprecRoleEvery)
	defer t.Stop()
	for {
		pushRecordingRole(ctx, enabled, role, set)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
