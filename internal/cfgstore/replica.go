// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The standby's side of the replication of the configuration (docs/HA-REPLICATION.md). While a node is the standby of its pair, the shared part of its
// configuration is the active node's: a change that touches it is refused, and the active node's offer is staged and applied when it says so. What
// is the node's own (its interfaces, its ha id, paths and BMC) stays editable here.

// The errors of the standby.
var (
	ErrStandby    = errors.New("cfgstore: this node is the standby of the pair")
	ErrNotStandby = errors.New("cfgstore: this node is not the standby of its pair")

	errNotStaged = errors.New("cfgstore: that version is not staged on this node")
	errCandidate = errors.New("cfgstore: this node has a candidate of its own: commit or discard it first")
)

const standbyHint = "change the shared part of the configuration (trunks, routes, TLS, listen, relay, virtual addresses, HA policy) on the active node of the pair"

// SetStandby sets the question that says whether this node is the standby. It is asked with the store's lock held, so it must be quick and must not call
// the store. With none set (a node that is not in a pair) the node is never the standby.
func (s *Store) SetStandby(f func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.standby = f
}

// SetAlarmAdopter sets what takes the alarm state of the active node ("alarms" requests): it is given the state as the active node sent it and refuses what is
// not right with an error whose text begins "alarm: ". With none set the request is not known.
func (s *Store) SetAlarmAdopter(f func(doc []byte) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.adopter = f
}

// adoptAlarms hands the alarm state to the adopter if this node is the standby.
func (s *Store) adoptAlarms(doc []byte) error {
	s.mu.Lock()
	f := s.adopter
	standby := s.isStandbyLocked()
	s.mu.Unlock()
	switch {
	case f == nil:
		return errors.New("the request is of a kind this node does not know")
	case !standby:
		return ErrNotStandby
	}
	return f(doc)
}

func (s *Store) isStandbyLocked() bool { return s.standby != nil && s.standby() }

// standbyGateLocked refuses a configuration that changes the shared part of what this node holds (the running one; the staged one only for the commit that ApplyStaged makes of it, not for an operator) while the node is the standby. A node that has no configuration yet is free to make its first. The caller holds s.mu.
func (s *Store) standbyGateLocked(c config.Config, allowStaged bool) error {
	if !s.isStandbyLocked() {
		return nil
	}
	if s.run == nil && s.st.StagedShared == "" {
		return nil
	}
	sh, _, err := config.Split(c)
	if err != nil {
		return err
	}
	d := sh.Digest()
	if allowStaged && d != "" && d == s.st.StagedShared {
		return nil
	}
	if s.run != nil {
		rs, _, err := config.Split(*s.run)
		if err != nil {
			return err
		}
		if rs.Digest() == d {
			return nil
		}
	}
	return fmt.Errorf("%w; %s", ErrStandby, standbyHint)
}

// runsSharedLocked says whether the running configuration has the shared part with this digest.
func (s *Store) runsSharedLocked(digest string) bool {
	if s.run == nil {
		return false
	}
	sh, _, err := config.Split(*s.run)
	return err == nil && sh.Digest() == digest
}

// Staged is the digest of the shared part that waits to be applied.
func (s *Store) Staged() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.StagedShared, s.st.StagedShared != ""
}

// Stage takes the active node's offer: the shared part as the document the active node sent, and the digest it says it has. It is refused unless this node is
// the standby, the document is a shared part (and nothing more), its digest is the one given, and, joined with this node's own part, it is a configuration that
// passes the same validation as any commit. It does not apply anything. A second offer replaces the first.
func (s *Store) Stage(doc []byte, digest string) error {
	if !validDigest(digest) {
		return errors.New("cfgstore: the digest of an offer is 64 hexadecimal digits")
	}
	sh, err := config.ParseShared(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if sh.Digest() != digest {
		return fmt.Errorf("%w: the digest does not match the document", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isStandbyLocked() {
		return ErrNotStandby
	}
	if s.run == nil {
		return errors.New("cfgstore: this node has no configuration of its own yet (its interfaces and its HA values are set on this node first)")
	}
	if s.st.StagedShared == digest {
		return nil
	}
	if s.runsSharedLocked(digest) {
		return nil // what already runs is not staged: an offer of it again (the active node makes sure from time to time) changes nothing
	}
	_, local, err := config.Split(*s.run)
	if err != nil {
		return err
	}
	c, err := config.Join(sh, local)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := s.checkCandidate(c); err != nil {
		return err
	}
	d, err := s.writeDoc(c)
	if err != nil {
		return err
	}
	prev := s.st
	s.st.Staged, s.st.StagedShared = d, digest
	if err := s.saveLocked(); err != nil {
		s.st = prev
		return err
	}
	s.sweepLocked()
	return nil
}

// ApplyStaged makes the staged version run, if it is the one with this shared digest, with this node's own part as it is now. Its candidate is made and
// committed in one step; a node with a candidate of its own is refused (it is not overwritten). If the apply fails nothing changes and the version stays staged.
// A repeated call for a version that already runs is not an error: the active node may not have heard the answer.
func (s *Store) ApplyStaged(actor, digest string) error {
	s.mu.Lock()
	if !s.isStandbyLocked() { // after a failover an apply that comes late is not the new active node's to take
		s.mu.Unlock()
		return ErrNotStandby
	}
	if s.runsSharedLocked(digest) { // checked first: what already runs is not applied again, whatever else is staged or edited
		s.mu.Unlock()
		return nil
	}
	if s.st.StagedShared != digest {
		s.mu.Unlock()
		return errNotStaged
	}
	if s.cand != nil {
		s.mu.Unlock()
		return errCandidate
	}
	if s.run == nil {
		s.mu.Unlock()
		return errors.New("cfgstore: this node has no configuration of its own yet")
	}
	staged, err := s.readDoc(s.st.Staged)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	sh, _, err := config.Split(staged)
	if err == nil && sh.Digest() != digest {
		err = errors.New("cfgstore: the staged document is not the one its digest names")
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	_, local, err := config.Split(*s.run)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	c, err := config.Join(sh, local) // this node's own part as it is now, not as it was when the offer came
	if err == nil {
		err = s.checkCandidate(c)
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	rev, err := s.setLocked(actor, c)
	if err == nil {
		s.stagingRev = rev
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	_, err = s.Commit(actor, rev, 0)
	s.mu.Lock()
	s.stagingRev = 0
	s.mu.Unlock()
	if err != nil {
		_ = s.DiscardCandidate(actor, rev)
		return err
	}
	return s.dropStagedIf(digest) // not an offer that came while this one was applied
}

// DropStaged forgets the staged version: a node that becomes the active one does not apply an offer that was never confirmed.
func (s *Store) DropStaged() error { return s.dropStagedIf("") }

// dropStagedIf forgets the staged version if it is the one with this shared digest (any, if digest is empty).
func (s *Store) dropStagedIf(digest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Staged == "" || (digest != "" && s.st.StagedShared != digest) {
		return nil
	}
	prev := s.st
	s.st.Staged, s.st.StagedShared = "", ""
	if err := s.saveLocked(); err != nil {
		s.st = prev
		return err
	}
	s.sweepLocked()
	return nil
}

type replicaMsg struct {
	Op     string          `json:"op"`
	Digest string          `json:"digest"`
	Shared json.RawMessage `json:"shared,omitempty"`
	Alarms json.RawMessage `json:"alarms,omitempty"`
}

// ReplicaHandler is what answers the active node's requests as they come from the HA program: an offer (the shared part and its digest) is staged, an apply
// (the digest) makes the staged version run. The answer is {"status": "staged"} or {"status": "applied"}; a refusal is an error whose text goes back to the
// active node, so it says why and nothing more.
func ReplicaHandler(s *Store, actor string, logf func(format string, args ...any)) func(ctx context.Context, req []byte) ([]byte, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return func(_ context.Context, req []byte) ([]byte, error) {
		var m replicaMsg
		dec := json.NewDecoder(bytes.NewReader(req))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return nil, errors.New("the request is not a replication request")
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, errors.New("the request has data after its document")
		}
		var status string
		var err error
		switch m.Op {
		case "offer":
			status, err = "staged", s.Stage(m.Shared, m.Digest)
		case "apply":
			if !validDigest(m.Digest) {
				return nil, errors.New("the digest is 64 hexadecimal digits")
			}
			status, err = "applied", s.ApplyStaged(actor, m.Digest)
		case "alarms":
			if len(m.Alarms) == 0 {
				return nil, errors.New("an alarms request holds the alarm state")
			}
			if err := s.adoptAlarms(m.Alarms); err != nil {
				if errors.Is(err, ErrNotStandby) || strings.HasPrefix(err.Error(), "alarm: ") || err.Error() == "the request is of a kind this node does not know" {
					return nil, err
				}
				logf("replication: the alarm state: %v", err)
				return nil, errors.New("the alarm state was not taken (see the standby's log)")
			}
			return json.Marshal(map[string]string{"status": "adopted"})
		default:
			return nil, errors.New("the request is of a kind this node does not know")
		}
		if err != nil {
			return nil, replicaReason(err, logf)
		}
		return json.Marshal(map[string]string{"status": status})
	}
}

// replicaReason is what the active node is told of a refusal: the reasons that are the node's to give (the configuration is not acceptable, the node is
// not the standby, nothing is staged ...). What the host said (paths, the output of the applier) stays in this node's log.
func replicaReason(err error, logf func(string, ...any)) error {
	for _, known := range []error{ErrInvalid, ErrStandby, ErrNotStandby, errNotStaged, errCandidate, ErrPending, ErrConflict, ErrBusy} {
		if errors.Is(err, known) {
			return err
		}
	}
	logf("replication: %v", err)
	return errors.New("the change failed on the standby (see its log)")
}
