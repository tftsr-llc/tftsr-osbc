// SPDX-License-Identifier: AGPL-3.0-only

package maint

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

// releaseBudget bounds what one release asks of the media relay.
const releaseBudget = 20 * time.Second

// ReleaseSession releases one relay session that has no dialog, because a person asks and typed the phrase (internal/relay, held.go): its audio is cut
// if it is in use, and it is the only way to free its ports without a restart of the relay. The session must be in the list of those the reaper does not
// release by itself; the signalling service is asked now whether it holds a dialog of the call; a node of a pair must be the active one. Whatever
// cannot be read refuses the release, and so does another session than the person saw (seen, a relay.SeenMark). It returns when the last media
// packet of the released session had come (zero: never).
func (h *Helper) ReleaseSession(callID, phrase, seen string) (time.Time, error) {
	var none time.Time
	if !relay.ValidCallID(callID) {
		return none, refusal{"that is no Call-ID"}
	}
	if err := h.activeOrSingle(); err != nil {
		return none, err
	}
	held := h.HeldFile
	if held == "" {
		held = filepath.Join(h.Root, relay.HeldFile)
	}
	list, err := relay.ReadHeld(held, h.Now())
	if err != nil {
		return none, refusal{"there is no current list of the sessions that stay (is osbc-reaper.timer running, and are the calls listed?): nothing was released"}
	}
	s, ok := list.Find(callID)
	if !ok {
		return none, refusal{"that session is not in the list of those without a dialog that stay (a call the SBC holds is ended with calls end): nothing was released"}
	}
	if s.Emergency && phrase != relay.ConfirmReleaseEmergency {
		return none, refusal{relay.EmergencyWarning + " Nothing was released. To release it all the same, confirm with \"" + relay.ConfirmReleaseEmergency + "\""}
	}
	if h.Relay == nil {
		return none, errors.New("this helper does not reach the media relay")
	}
	rl, err := h.Relay()
	if err != nil {
		return none, fmt.Errorf("maint: the media relay: %w", err)
	}
	if c, ok := rl.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), releaseBudget)
	defer cancel()
	released, err := relay.Release(ctx, rl, h.dialogIDs, callID, phrase, seen)
	if errors.Is(err, relay.ErrNotReleased) {
		return none, refusal{strings.TrimPrefix(err.Error(), "relay: ")}
	}
	return released.LastPacket, err
}

// Leftovers says how many sessions of the media relay without a dialog carry audio now, for the management service, which does not reach the relay: it
// asks before a change that would restart the relay. What cannot be read is -1 sessions.
func (h *Helper) Leftovers() (relay.Leftovers, error) {
	open := h.Relay
	if open == nil {
		open = func() (relay.Relay, error) { return nil, errors.New("this helper does not reach the media relay") }
	}
	return sigstatus.LeftoverAudio(context.Background(), h.Run, h.RPC, open, h.Now()), nil
}

// dialogIDs are the Call-IDs of the dialogs the signalling service holds now, checked to be the whole listing.
func (h *Helper) dialogIDs(context.Context) (map[string]bool, error) {
	d, err := sigstatus.CollectDialogs(h.RPC, h.Now())
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(d.CallIDs))
	for _, id := range d.CallIDs {
		out[id] = true
	}
	return out, nil
}

// activeOrSingle says nil on a single SBC, and on a node of a pair that says, in a fresh status of its own, that it is the active one. A release on the
// standby would take the session from the call of the active node.
func (h *Helper) activeOrSingle() error {
	_, err := os.Lstat(filepath.Join(h.Root, PairFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	no := refusal{"this SBC is a node of a pair and is not known to be the active one: release the session on the active node"}
	if err != nil || h.HAOwner == nil {
		return no
	}
	uid, err := h.HAOwner()
	if err != nil || uid < 0 {
		return no
	}
	st, _, err := ha.ReadNodeMaxAge(filepath.Join(h.Root, haStatusFile), h.Now(), uid, maxRoleAge)
	if err != nil || st.Role != "active" {
		return no
	}
	return nil
}
