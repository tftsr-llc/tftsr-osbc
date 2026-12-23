// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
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

// RevertNow takes back the commit that waits for its confirmation, as if its time were over.
func (s *Store) RevertNow() error {
	s.mu.Lock()
	if s.st.Pending == nil {
		s.mu.Unlock()
		return ErrNoPending
	}
	p := *s.st.Pending
	p.Deadline = time.Time{}
	s.st.Pending, s.retryAt = &p, time.Time{}
	s.mu.Unlock()
	if !s.Tick() {
		if err := s.RevertError(); err != nil {
			return err
		}
		return ErrPending
	}
	return s.RevertError()
}

// ReadPending is the commit that waits for its confirmation, read beside the service that owns the store (nil: none).
func ReadPending(dir string) (*Pending, error) {
	s := &Store{dir: dir}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s.st.Pending, nil
}
