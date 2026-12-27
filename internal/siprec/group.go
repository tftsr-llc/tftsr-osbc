// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// The ways a group of recording servers is used.
const (
	// ModeActiveStandby records at the first server that answers; the others are tried in order only when it does not.
	ModeActiveStandby = "active-standby"
	// ModeParallel records at several servers at once, up to Group.Parallel of them, taken in order.
	ModeParallel = "parallel"
)

// ErrNoServer is returned when no recording server answered and the call is not one that goes on without a recording.
var ErrNoServer = errors.New("siprec: no recording server answered")

// Recording is one recording session standing at one server.
type Recording interface {
	Server() string
	End() error
}

// Dialer opens a recording session at a server (an INVITE of RFC 7866).
type Dialer interface {
	Start(ctx context.Context, server string, s Session) (Recording, error)
}

// Group is the ordered list of recording servers and how it is used.
type Group struct {
	Servers  []string
	Mode     string
	Parallel int
	Dialer   Dialer
	// Alarm is told when an emergency call goes on without a recording.
	Alarm func(msg string)
}

// Start opens the recording of a session. A call that is not an emergency call needs at least one recording and gets an error without one. An emergency
// call is never held up by the recording: when no server answers, it goes on with no recording, and the alarm says so (fail open).
func (g Group) Start(ctx context.Context, s Session, emergency bool) ([]Recording, error) {
	out, err := g.start(ctx, s)
	if emergency && goesOn(err) {
		g.unrecorded(s.CallID, err)
		return nil, nil
	}
	return out, err
}

// goesOn says whether an emergency call with this error goes on with no recording, and the alarm says so: not when there is nothing to record.
func goesOn(err error) bool {
	return !nothingToRecord(err) && (errors.Is(err, ErrNoServer) || ofTheRelay(err))
}

func (g Group) unrecorded(callID string, why error) {
	if g.Alarm != nil {
		g.Alarm(fmt.Sprintf("emergency call %s goes on without a recording: %v", callID, why))
	}
}

// start opens the recording of a session.
func (g Group) start(ctx context.Context, s Session) ([]Recording, error) {
	want := 1
	switch g.Mode {
	case ModeActiveStandby:
	case ModeParallel:
		if g.Parallel < 1 {
			return nil, errors.New("siprec: parallel recording needs a count of at least 1")
		}
		want = g.Parallel
	default:
		return nil, fmt.Errorf("siprec: unknown mode %q", g.Mode)
	}
	if len(g.Servers) == 0 || g.Dialer == nil {
		return nil, errors.New("siprec: no recording server")
	}
	var out []Recording
	var last error
	for _, srv := range g.Servers {
		if len(out) >= want {
			break
		}
		r, err := g.Dialer.Start(ctx, srv, s)
		if err != nil {
			last = err
			if ofTheRelay(err) {
				break
			}
			continue
		}
		out = append(out, r)
	}
	if len(out) > 0 {
		return out, nil
	}
	if ofTheRelay(last) {
		return nil, last
	}
	return nil, fmt.Errorf("%w: %w", ErrNoServer, last)
}

// EndAll ends every recording at once (each may wait for its server) and returns the first error, in the order of the recordings.
func EndAll(rs []Recording) error {
	errs := make([]error, len(rs))
	var wg sync.WaitGroup
	for i, r := range rs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = r.End()
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
