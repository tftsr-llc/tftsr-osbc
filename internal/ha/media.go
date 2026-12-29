// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// MediaRelayAddr is the control port of the media relay of a node whose configuration does not name another one.
const MediaRelayAddr = "127.0.0.1:22222"

// MediaOwner keeps the media relay of this node in step with the node's role (docs/HA-REPLICATION.md, "Who owns the media sessions").
//
// A relay owns the sessions it made, and holds those it loaded from the session database as the peer's ("foreign"). For a session of the peer it runs no timer, a
// delete with a delay is never carried out, nothing is written to the peer, and a write of the peer replaces the session, whatever this node has added to it (the
// copies of a recording). So the active node's relay has to own every session, and the standby's none: a standby that owns sessions would write and delete them
// in the database of the node that serves the calls. The relay has a command for each, which does all sessions at once.
type MediaOwner struct {
	// CLI sends a command to the relay's command line and returns its answer.
	CLI  func(ctx context.Context, body string) (string, error)
	Role func() Role
	// Found is told whether the relay has the sessions as the role wants them, and why not.
	Found func(ok bool, why string)
	Logf  func(format string, args ...any)
	Now   func() time.Time

	mu    sync.Mutex
	push  []time.Time // when all sessions are to be written to the peer again
	since time.Time   // since when the relay is not as it should be
}

const (
	mediaLook    = 100 * time.Millisecond // how often the role is looked at: a standby must have given its sessions up before anything writes one
	mediaCheck   = time.Second            // how often the relay is asked while the role stays: a relay that started again has loaded sessions of both kinds
	mediaRetry   = time.Second            // after a failure
	mediaCount   = 3 * time.Second        // for the count of the sessions
	mediaCommand = 60 * time.Second       // for the command: it writes every session to the peer (6,000 in 3 to 6 s on an x86-64 test VM)
	mediaGrace   = 30 * time.Second       // how long the relay may be another way before it is an alarm
	// PushAgain is when the sessions are written once more to a database that came back: the relay leaves one that failed alone for 15 s (redis-disable-time).
	PushAgain = 20 * time.Second
)

// NewMediaOwner is the MediaOwner of the relay at addr.
func NewMediaOwner(addr string, role func() Role, found func(bool, string), logf func(string, ...any)) *MediaOwner {
	client := &relay.Client{Addr: addr, TCP: true, Timeout: mediaCommand}
	return &MediaOwner{Role: role, Found: found, Logf: logf, Now: time.Now, CLI: client.CLI}
}

// sessionCounts are the sessions the relay owns and those it holds for the peer. The relay's list of sessions is never asked for on its command line: it comes as
// one string, and one of more than 99,999 bytes ends the relay (docs/SDP-LIMITS.md).
func sessionCounts(ctx context.Context, cli func(context.Context, string) (string, error)) (own, foreign int, err error) {
	ctx, cancel := context.WithTimeout(ctx, mediaCount)
	defer cancel()
	return relay.Counts(ctx, cli)
}

// Push asks for all sessions to be written to the peer's database, now and after PushAgain: that database was empty, or away.
func (m *MediaOwner) Push() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now()
	m.push = []time.Time{now, now.Add(PushAgain)}
}

// takePush says whether a push is due, and forgets it. On a node that is not active none is ever due: it has nothing to tell.
func (m *MediaOwner) takePush(active bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !active {
		m.push = nil
		return false
	}
	due := false
	for len(m.push) > 0 && !m.Now().Before(m.push[0]) {
		m.push, due = m.push[1:], true
	}
	return due
}

// settle makes the relay's sessions what the role wants. It does nothing when they are.
func (m *MediaOwner) settle(ctx context.Context, role Role) error {
	if role != Active && role != Standby {
		return nil // on the way to one of them
	}
	push := m.takePush(role == Active)
	own, foreign, err := sessionCounts(ctx, m.CLI)
	if err != nil {
		if push {
			m.Push()
		}
		return err
	}
	cmd, wrong := "active", foreign
	if role == Standby {
		cmd, wrong = "standby", own
	}
	if wrong == 0 && (!push || own == 0) {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, mediaCommand)
	defer cancel()
	start := m.Now()
	if _, err := m.CLI(cctx, cmd); err != nil {
		if push {
			m.Push()
		}
		return err
	}
	if wrong > 0 {
		m.Logf("osbc-ha: the media relay is %s: %d sessions changed hands in %s", cmd, wrong, m.Now().Sub(start).Round(time.Millisecond))
	} else {
		m.Logf("osbc-ha: %d media sessions were written to the peer again in %s", own, m.Now().Sub(start).Round(time.Millisecond))
	}
	return nil
}

// tell reports what settle found. A relay that is not there is no news of this service (media.relay.down is), and a failure has to last to be one.
func (m *MediaOwner) tell(role Role, err error) {
	now := m.Now()
	if err == nil || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, context.Canceled) {
		m.since = time.Time{}
		m.Found(true, "")
		return
	}
	if m.since.IsZero() {
		m.since = now
	}
	if now.Sub(m.since) >= mediaGrace {
		m.Found(false, fmt.Sprintf("this node is %s and its media relay does not take the command for it: %v", roleName(role), err))
	}
}

// Run keeps the relay in step until ctx is done. It takes no part in the decisions of the node, and nothing of the node waits for it.
func (m *MediaOwner) Run(ctx context.Context) {
	t := time.NewTicker(mediaLook)
	defer t.Stop()
	log := &rateLog{logf: m.Logf, now: m.Now}
	was, next := Unknown, time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		role := m.Role()
		if role == was && m.Now().Before(next) {
			continue
		}
		err := m.settle(ctx, role)
		m.tell(role, err)
		next = m.Now().Add(mediaCheck)
		if err != nil {
			next = m.Now().Add(mediaRetry)
			if !errors.Is(err, syscall.ECONNREFUSED) && ctx.Err() == nil {
				log.err(fmt.Errorf("the media relay: %w", err))
			}
		}
		was = role
	}
}

// GiveUp makes the sessions the peer's when the service ends after it handed the role over: nobody else would, and the relay runs on.
func (m *MediaOwner) GiveUp(ctx context.Context) {
	if err := m.settle(ctx, Standby); err != nil && !errors.Is(err, syscall.ECONNREFUSED) {
		m.Logf("osbc-ha: the media relay did not give its sessions up: %s", oneLine(err.Error()))
	}
}
