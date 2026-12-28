// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"slices"
	"time"
)

// A leftover is a session without a dialog: its call is in no count of calls (the signalling service was restarted, or the node took the calls over),
// while its audio may still run. What would cut live audio therefore asks the relay, at the time it is done, about those that had packets lately.

// RecentAudio is how lately a leftover must have had a packet to count as live audio. The relay gives whole seconds, and it is asked at the time of
// the action, so nothing else is allowed for.
const RecentAudio = 2 * time.Minute

// Leftovers are the leftovers that carry audio, or may: Sessions of them (-1: not known), Emergency of them of an emergency call as far as they are
// marked (NoMarkWarning).
type Leftovers struct {
	Sessions  int `json:"sessions"`
	Emergency int `json:"emergency,omitempty"`
	// Known is set when Sessions is -1: how many sessions with audio were counted before the count was cut short. A forced upgrade waits for these.
	Known int `json:"known,omitempty"`
}

// CountLeftovers asks the relay about every session that has no dialog. A session counts when its last packet came less than RecentAudio before now,
// and when that is not known: it cannot be asked about, it does not say, or its times do not agree. A relay whose sessions cannot all be gone through
// in the time of ctx gives -1. The sessions are listed before the dialogs, so that a call set up meanwhile is not taken for a leftover; a listing of
// dialogs that fails leaves every session one.
func CountLeftovers(ctx context.Context, rl Relay, dialogs func(context.Context) (map[string]bool, error), now time.Time) Leftovers {
	return CountLeftoversListed(ctx, rl, func(ctx context.Context) (map[string]bool, time.Time, error) {
		held, err := dialogs(ctx)
		return held, time.Time{}, err
	}, now)
}

// CountLeftoversListed is CountLeftovers with a listing of the dialogs that was made at `at` (the published one, not asked now): a session that was
// created after it is of a call set up since, which has a dialog that the listing cannot name. A zero time says that the listing is of now.
func CountLeftoversListed(ctx context.Context, rl Relay, listing func(context.Context) (ids map[string]bool, at time.Time, err error), now time.Time) Leftovers {
	unknown := Leftovers{Sessions: -1}
	ids, err := rl.List(ctx)
	if err != nil || len(ids) >= listLimit {
		return unknown
	}
	if len(ids) == 0 {
		return Leftovers{}
	}
	held, at, err := listing(ctx)
	if err != nil {
		held, at = nil, time.Time{}
	}
	var l Leftovers
	var failed []string
	for _, id := range ids {
		if held[id] {
			continue
		}
		s, err := query(ctx, rl, id)
		if ctx.Err() != nil {
			return Leftovers{Sessions: -1, Emergency: l.Emergency, Known: l.Sessions}
		}
		if err != nil {
			failed = append(failed, id)
			continue
		}
		if !at.IsZero() && s.Created.After(at) && s.plausible(now) {
			continue
		}
		if s.PacketKnown && !s.Created.IsZero() && s.plausible(now) && (s.LastPacket.IsZero() || now.Sub(s.LastPacket) >= RecentAudio) {
			continue
		}
		l.Sessions++
		if s.Emergency {
			l.Emergency++
		}
	}
	if len(failed) == 0 {
		return l
	}
	// one that ended between the list and the question is gone
	still, err := rl.List(ctx)
	if err != nil {
		return Leftovers{Sessions: -1, Emergency: l.Emergency, Known: l.Sessions}
	}
	for _, id := range failed {
		if slices.Contains(still, id) {
			l.Sessions++
		}
	}
	return l
}
