// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"fmt"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The parts of the store that the console of the SBC uses (docs/CONSOLE.md).

// MayCommit says why a commit of c by a person would be refused before anything of it is applied (nil: it would not). A command that has more to do than the commit asks it first.
func (s *Store) MayCommit(c config.Config) error {
	if err := s.checkCandidate(c); err != nil {
		return err
	}
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	if err := s.haReady(c); err != nil {
		return err
	}
	if _, err := s.fenceReady(c); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Pending != nil || s.st.Intent != nil {
		return ErrPending
	}
	if err := s.standbyGateLocked(c, false); err != nil {
		return err
	}
	if s.frozenLocked() {
		return ErrFrozen
	}
	return s.stepGateLocked(c)
}

// SameNetwork says whether two configurations make the same network of the host.
func SameNetwork(a, b config.Config) bool { return sameInterfaces(a, b) }

// revertedNote is the note of the version that takes back a commit nobody confirmed.
const revertedNote = "commit of version %d not confirmed in time: reverted"

// Reverted are the versions that were taken back because nobody confirmed them.
func Reverted(vs []Version) (out []int) {
	for _, v := range vs {
		var n int
		if _, err := fmt.Sscanf(v.Note, revertedNote, &n); err == nil && v.Actor == "system" {
			out = append(out, n)
		}
	}
	return out
}

// RevertNow takes back the commit that waits for its confirmation, as if its time were over, or puts right a change that did not come to its end.
func (s *Store) RevertNow(opts ...Option) error {
	s.mu.Lock()
	switch {
	case s.st.Intent != nil: // a change that did not come to its end: tick puts the services back on the recorded configuration
		s.retryAt = time.Time{}
	case s.st.Pending == nil:
		s.mu.Unlock()
		return ErrNoPending
	default:
		p := *s.st.Pending
		p.Deadline = time.Time{}
		s.st.Pending, s.retryAt = &p, time.Time{}
	}
	s.mu.Unlock()
	if !s.tick(opts...) {
		if err := s.RevertError(); err != nil {
			return err
		}
		return ErrPending
	}
	return s.RevertError()
}

// ReadUnfinished says whether a change was started and is not recorded, read beside the service that owns the store: the services of the host may run it, and the management
// service puts them back on what is recorded (Tick).
func ReadUnfinished(dir string) (bool, error) {
	s := &Store{dir: dir}
	if err := s.load(); err != nil {
		return false, err
	}
	return s.st.Intent != nil, nil
}

// ReadPending is the commit that waits for its confirmation, read beside the service that owns the store (nil: none).
func ReadPending(dir string) (*Pending, error) {
	s := &Store{dir: dir}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s.st.Pending, nil
}
