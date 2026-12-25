// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/tftsr-llc/tftsr-osbc/internal/buildinfo"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// The standby's side of the replication of the configuration (docs/HA-REPLICATION.md). While a node is the standby of its pair, the shared part of its
// configuration is the active node's: a change that touches it is refused, and the active node's offer is staged and applied when it says so. What
// is the node's own (its interfaces, its ha id, paths and BMC) stays editable here.

// The errors of the standby.
var (
	ErrStandby = errors.New("cfgstore: this node is the standby of the pair")
	// ErrFrozen refuses a change while this node, or the pair, is upgraded (internal/freeze). A commit that waits can still be confirmed, and goes back by itself.
	ErrFrozen     = errors.New("cfgstore: the configuration is frozen while the SBC is upgraded")
	ErrNotStandby = errors.New("cfgstore: this node is not the standby of its pair")

	// errUnknownKind is the answer to a request that nothing on this node takes. A node of another release looks for this text.
	errUnknownKind = errors.New("the request is of a kind this node does not know")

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

// SetFrozen sets the question that says whether changes are refused because of an upgrade; paired says whether the running configuration has a pair. It is asked as
// the one of SetStandby.
func (s *Store) SetFrozen(f func(paired bool) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frozen = f
}

func (s *Store) frozenLocked() bool {
	return s.frozen != nil && s.frozen(s.run != nil && s.run.HA != nil)
}

// PeerNews is what the two nodes tell each other of their releases: Own is this node's, told to the active node with every answer; Heard takes the release of an offer.
type PeerNews interface {
	Own() (release string, upgrading bool)
	Heard(release string, upgrading bool)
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

// SetAuthAdopter sets what takes the users, API tokens and sessions of the active node ("auth" requests, which are accepted only in the sealed class): it is
// given the document as the active node sent it and refuses what is not right with an error whose text begins "auth: ". With none set the request is not known.
func (s *Store) SetAuthAdopter(f func(doc []byte) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authAdopter = f
}

// SetSSHKeysAdopter sets what takes the SSH keys of the users of the active node ("sshkeys" requests), as SetAuthAdopter does for the users.
func (s *Store) SetSSHKeysAdopter(f func(doc []byte) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sshAdopter = f
}

func (s *Store) adoptSSHKeys(doc []byte) error {
	s.mu.Lock()
	f := s.sshAdopter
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

// adoptAuth hands the document of users to the adopter if this node is the standby.
func (s *Store) adoptAuth(doc []byte) error {
	s.mu.Lock()
	f := s.authAdopter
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

// SetCDRAdopter sets what takes the records of calls of the active node ("cdr" requests, which are accepted only in the sealed class: the numbers are personal data).
// It refuses what is not right with an error whose text begins "cdr: ". With none set the request is not known.
func (s *Store) SetCDRAdopter(f func(recs []cdr.Record) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cdrAdopter = f
}

// adoptCDR hands the records to the adopter if this node is the standby.
func (s *Store) adoptCDR(recs []cdr.Record) error {
	s.mu.Lock()
	f := s.cdrAdopter
	standby := s.isStandbyLocked()
	s.mu.Unlock()
	switch {
	case f == nil:
		return errUnknownKind
	case !standby:
		return ErrNotStandby
	}
	return f(recs)
}

// SetCDRHistory sets what answers the questions of the active node about its history of calls ("cdrlack": which of these records does this node lack) and what takes the ones it
// sends then ("cdrold"). Both are accepted as "cdr" requests are (SetCDRAdopter). With none set the requests are not known.
func (s *Store) SetCDRHistory(lack func(marks []cdr.Mark) ([]bool, error), old func(recs []cdr.Record) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cdrLack, s.cdrOldAdopter = lack, old
}

// SetCDRSource sets what the active node is told of the records that this node made itself, when this node is the standby: own gives the marks of the next part of them, the newest first ("cdrown";
// from the start when it is true, none at the end), and give the records of the marks, as many as an answer holds ("cdrgive"). With none set the requests are not known.
func (s *Store) SetCDRSource(own func(start bool) ([]cdr.Mark, error), give func(marks []cdr.Mark) ([]cdr.Record, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cdrOwn, s.cdrGive = own, give
}

// cdrSource is what SetCDRSource set, if this node is the standby.
func (s *Store) cdrSource() (own func(bool) ([]cdr.Mark, error), give func([]cdr.Mark) ([]cdr.Record, error), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.cdrOwn == nil || s.cdrGive == nil:
		return nil, nil, errUnknownKind
	case !s.isStandbyLocked():
		return nil, nil, ErrNotStandby
	}
	return s.cdrOwn, s.cdrGive, nil
}

func (s *Store) lackCDR(marks []cdr.Mark) ([]bool, error) {
	s.mu.Lock()
	f := s.cdrLack
	standby := s.isStandbyLocked()
	s.mu.Unlock()
	switch {
	case f == nil:
		return nil, errUnknownKind
	case !standby:
		return nil, ErrNotStandby
	}
	return f(marks)
}

func (s *Store) adoptOldCDR(recs []cdr.Record) error {
	s.mu.Lock()
	f := s.cdrOldAdopter
	standby := s.isStandbyLocked()
	s.mu.Unlock()
	switch {
	case f == nil:
		return errUnknownKind
	case !standby:
		return ErrNotStandby
	}
	return f(recs)
}

// SetRelease sets the release this node runs (empty: a development build, which takes every offer).
func (s *Store) SetRelease(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.release = v
}

// SetCallsAdopter sets what takes the count of dialogs the active node holds ("calls" requests). It refuses what is not right with an error whose text begins "calls: ".
func (s *Store) SetCallsAdopter(f func(n int) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.callsAdopter = f
}

// adoptCalls hands the count of dialogs to the adopter if this node is the standby.
func (s *Store) adoptCalls(n int) error {
	s.mu.Lock()
	f := s.callsAdopter
	standby := s.isStandbyLocked()
	s.mu.Unlock()
	switch {
	case f == nil:
		return errors.New("the request is of a kind this node does not know")
	case !standby:
		return ErrNotStandby
	}
	return f(n)
}

// The maintenance commands of the active node to its standby ("maint" requests).
const (
	MaintQuiesce = "quiesce"
	MaintResume  = "resume"
)

// SetMaintAdopter sets what carries out a maintenance command of the active node (MaintQuiesce with the answer code, or MaintResume with code 0) on this node, which
// must be the standby. It refuses with an error whose text begins "maint: " so that the reason is told to the active node as it is. With none set the request is not
// known.
func (s *Store) SetMaintAdopter(f func(action string, code int) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maintAdopter = f
}

// adoptMaint hands the command to the adopter if this node is the standby (checked now, and again by the helper, which reads the role of the HA service itself).
func (s *Store) adoptMaint(action string, code int) error {
	s.mu.Lock()
	f := s.maintAdopter
	standby := s.isStandbyLocked()
	s.mu.Unlock()
	switch {
	case f == nil:
		return errors.New("the request is of a kind this node does not know")
	case !standby:
		return ErrNotStandby
	}
	return f(action, code)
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
	v, err := s.Commit(actor, rev, 0)
	s.mu.Lock()
	s.stagingRev = 0
	s.mu.Unlock()
	switch {
	case err != nil && v.N != 0: // the version runs, only its record could not be saved (the staged document stays: the next offer is what runs, and is answered without a change)
		s.clearReplicaFail()
		s.emit(Event{Kind: "replica.applied", Detail: map[string]string{"shared": digest, "version": strconv.Itoa(v.N), "state_saved": "false"}})
		return err
	case err != nil && uncertain(err): // the outcome is not known: the candidate stays, as the store settles it
		s.tellReplicaFailed("replica.uncertain", digest, err)
		return err
	case err != nil:
		_ = s.DiscardCandidate(actor, rev)
		s.tellReplicaFailed("replica.failed", digest, err)
		return err
	}
	s.clearReplicaFail()
	s.emit(Event{Kind: "replica.applied", Detail: map[string]string{"shared": digest, "version": strconv.Itoa(v.N)}})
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
	// Auth is the document of users, API tokens and sessions ("auth"); it is secret and comes only in the sealed class.
	Auth json.RawMessage `json:"auth,omitempty"`
	// SSHKeys are the SSH keys of the users ("sshkeys"); they say who may log in, so they come only in the sealed class.
	SSHKeys json.RawMessage `json:"ssh_keys,omitempty"`
	// CDR is a batch of the records of calls ("cdr", and "cdrold" for the history this node said it lacks); secret (numbers), it comes only in the sealed class.
	CDR json.RawMessage `json:"cdr,omitempty"`
	// Marks name records of calls of the active node ("cdrlack", cdr.MarkBytes): it asks which of them this node lacks. In "cdrgive" they name records of this node.
	Marks []byte `json:"marks,omitempty"`
	// Start says that the marks of this node's own records are asked for from the newest on ("cdrown"), and not the next part of them.
	Start bool `json:"start,omitempty"`
	// Release is the release the active node runs ("offer"); empty from a node of before this field.
	Release string `json:"release,omitempty"`
	// Dialogs is the count of dialogs of the active node ("calls"); nil when the request has none.
	Dialogs *int `json:"dialogs,omitempty"`
	// Action and Code are a maintenance command of the active node ("maint"): MaintQuiesce with the SIP answer code, or MaintResume with none.
	Action string `json:"action,omitempty"`
	Code   *int   `json:"code,omitempty"`
}

// ReplicaAnswer is the answer of the standby. A node of before Release and Upgrading leaves them out, and one that asks reads no more than the status.
type ReplicaAnswer struct {
	Status    string `json:"status"`
	Release   string `json:"release,omitempty"`
	Upgrading bool   `json:"upgrading,omitempty"`
	// Lack answers "cdrlack": a bit for each mark (cdr.LackBytes).
	Lack []byte `json:"lack,omitempty"`
	// Marks answers "cdrown" (cdr.MarkBytes), and CDR "cdrgive".
	Marks []byte       `json:"marks,omitempty"`
	CDR   []cdr.Record `json:"cdr,omitempty"`
}

// cdrBatch reads the records of a request, as if the sender were hostile.
func cdrBatch(doc json.RawMessage) ([]cdr.Record, error) {
	if len(doc) == 0 {
		return nil, errors.New("a request with records of calls holds the records")
	}
	var recs []cdr.Record
	rd := json.NewDecoder(bytes.NewReader(doc))
	rd.DisallowUnknownFields()
	if err := rd.Decode(&recs); err != nil || len(recs) > cdr.MaxBatchRecords {
		return nil, errors.New("cdr: the records are not a list of records, or too many")
	}
	return recs, nil
}

// cdrReason is what the active node is told of a failure with the records of calls: the reasons that are the request's fault. What the host said stays in this node's log.
func cdrReason(err error, logf func(string, ...any)) error {
	if errors.Is(err, ErrNotStandby) || strings.HasPrefix(err.Error(), "cdr: ") || errors.Is(err, errUnknownKind) {
		return err
	}
	logf("replication: the records of calls: %v", err)
	return errors.New("the records of calls were not taken (see the standby's log)")
}

// ReplicaHandler is what answers the active node's requests as they come from the HA program: an offer (the shared part and its digest) is staged, an apply
// (the digest) makes the staged version run. The answer is {"status": "staged"} or {"status": "applied"}; a refusal is an error whose text goes back to the
// active node, so it says why and nothing more.
//
// news, when it is not nil, puts this node's release and whether it is being upgraded into each answer.
func ReplicaHandler(s *Store, actor string, logf func(format string, args ...any), news PeerNews) func(ctx context.Context, req []byte) ([]byte, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	answer := func(status string) ([]byte, error) {
		a := ReplicaAnswer{Status: status}
		if news != nil {
			a.Release, a.Upgrading = news.Own()
		}
		return json.Marshal(a)
	}
	return func(_ context.Context, req []byte) ([]byte, error) {
		// the first byte tells how the request came: the sealed class is put there by osbc-ha alone, for a frame it decrypted (internal/ha/sealed.go)
		sealed := len(req) > 0 && req[0] == ha.SealedClass
		if sealed {
			req = req[1:]
		}
		var m replicaMsg
		dec := json.NewDecoder(bytes.NewReader(req))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return nil, errors.New("the request is not a replication request")
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, errors.New("the request has data after its document")
		}
		if sealedOp := m.Op == "auth" || m.Op == "sshkeys" || m.Op == "cdr" || m.Op == "cdrold" || m.Op == "cdrlack" || m.Op == "cdrown" || m.Op == "cdrgive"; sealed != sealedOp {
			if sealedOp {
				return nil, errors.New(m.Op + ": this data is accepted only in an encrypted frame")
			}
			return nil, errors.New("the request is not in the form it should be")
		}
		var status string
		var err error
		switch m.Op {
		case "auth":
			if len(m.Auth) == 0 {
				return nil, errors.New("an auth request holds the document of users")
			}
			if err := s.adoptAuth(m.Auth); err != nil {
				if errors.Is(err, ErrNotStandby) || strings.HasPrefix(err.Error(), "auth: ") || err.Error() == "the request is of a kind this node does not know" {
					return nil, err
				}
				logf("replication: the users: %v", err)
				return nil, errors.New("the users were not taken (see the standby's log)")
			}
			return answer("adopted")
		case "sshkeys":
			if len(m.SSHKeys) == 0 {
				return nil, errors.New("an sshkeys request holds the keys")
			}
			if err := s.adoptSSHKeys(m.SSHKeys); err != nil {
				if errors.Is(err, ErrNotStandby) || strings.HasPrefix(err.Error(), "auth: ") || err.Error() == "the request is of a kind this node does not know" {
					return nil, err
				}
				logf("replication: the SSH keys: %v", err)
				return nil, errors.New("the SSH keys were not taken (see the standby's log)")
			}
			return answer("adopted")
		case "cdr":
			recs, err := cdrBatch(m.CDR)
			if err != nil {
				return nil, err
			}
			if err := s.adoptCDR(recs); err != nil {
				return nil, cdrReason(err, logf)
			}
			return answer("adopted")
		case "cdrold":
			recs, err := cdrBatch(m.CDR)
			if err != nil {
				return nil, err
			}
			if err := s.adoptOldCDR(recs); err != nil {
				return nil, cdrReason(err, logf)
			}
			return answer("adopted")
		case "cdrlack":
			if len(m.Marks) == 0 {
				return nil, errors.New("a cdrlack request holds the marks of records")
			}
			marks, err := cdr.ParseMarks(m.Marks)
			if err != nil {
				return nil, err
			}
			lack, err := s.lackCDR(marks)
			if err != nil {
				return nil, cdrReason(err, logf)
			}
			return json.Marshal(ReplicaAnswer{Status: "told", Lack: cdr.LackBytes(lack)})
		case "cdrown", "cdrgive":
			own, give, err := s.cdrSource()
			if err != nil {
				return nil, cdrReason(err, logf)
			}
			a := ReplicaAnswer{Status: "told"}
			if m.Op == "cdrown" {
				var marks []cdr.Mark
				if marks, err = own(m.Start); err == nil {
					a.Marks = cdr.MarkBytes(marks)
				}
			} else {
				var marks []cdr.Mark
				if marks, err = cdr.ParseMarks(m.Marks); err == nil && (len(marks) == 0 || len(marks) > cdr.MaxBatchRecords) {
					err = errors.New("cdr: a cdrgive request holds the marks of the records of one batch")
				}
				if err == nil {
					a.CDR, err = give(marks)
				}
			}
			if err != nil {
				return nil, cdrReason(err, logf)
			}
			return json.Marshal(a)
		case "offer":
			s.mu.Lock()
			own := s.release
			s.mu.Unlock()
			if err := buildinfo.CompatiblePeer(own, m.Release); err != nil {
				if errors.Is(err, buildinfo.ErrFarRelease) {
					return nil, errors.New("release: the active node runs a release more than one release away from this node's: upgrade the nodes one after the other")
				}
				return nil, errors.New("release: a release of the pair is not three numbers (X.Y.Z)")
			}
			if news != nil {
				news.Heard(m.Release, false) // an active node is never the one that is upgraded
			}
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
			return answer("adopted")
		case "calls":
			if m.Dialogs == nil {
				return nil, errors.New("a calls request holds the count of dialogs")
			}
			if err := s.adoptCalls(*m.Dialogs); err != nil {
				if errors.Is(err, ErrNotStandby) || strings.HasPrefix(err.Error(), "calls: ") || err.Error() == "the request is of a kind this node does not know" {
					return nil, err
				}
				logf("replication: the count of dialogs: %v", err)
				return nil, errors.New("the count of dialogs was not taken (see the standby's log)")
			}
			return answer("adopted")
		case "maint":
			code := 0
			switch {
			case m.Action == MaintQuiesce && m.Code != nil && *m.Code >= 100 && *m.Code <= 699:
				code = *m.Code
			case m.Action == MaintResume && m.Code == nil:
			default:
				return nil, errors.New("a maint request is a quiesce with the answer code, or a resume")
			}
			if err := s.adoptMaint(m.Action, code); err != nil {
				if errors.Is(err, ErrNotStandby) {
					logf("replication: the peer asked this node, which is not the standby, to %s: refused", m.Action)
				}
				if errors.Is(err, ErrNotStandby) || strings.HasPrefix(err.Error(), "maint: ") || err.Error() == "the request is of a kind this node does not know" {
					return nil, err
				}
				logf("replication: the maintenance command: %v", err)
				return nil, errors.New("maint: the command failed on the standby (see its log)")
			}
			return answer("done")
		default:
			return nil, errors.New("the request is of a kind this node does not know")
		}
		if err != nil {
			return nil, replicaReason(err, logf)
		}
		return answer(status)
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

// The failures of versions from the active node are told once for each digest and reason, and at most once a minute whatever they are (a faulty or hostile active
// node can offer a new version every few seconds); what was left untold is counted in the next record.
const (
	replicaFailEvery  = time.Minute
	replicaFailRepeat = time.Hour
)

func (s *Store) clearReplicaFail() {
	s.mu.Lock()
	s.lastReplicaFail = "" // the one-a-minute limit and the count of what was left untold stay: a version that works does not make the next failure free
	s.mu.Unlock()
}

// tellReplicaFailed tells that a version taken from the active node could not be made to run (kind says whether it is known that it did not). A change that is only
// waiting (another is being applied) is not told. The reason is the applier's own text as one line of printable text, as for the failures of a revert.
func (s *Store) tellReplicaFailed(kind, digest string, err error) {
	for _, wait := range []error{ErrBusy, ErrPending, ErrConflict} {
		if errors.Is(err, wait) {
			return
		}
	}
	why := clip(err.Error())
	key := kind + " " + digest + " " + why
	now := s.now()
	s.mu.Lock()
	gap := now.Sub(s.lastFailAt)
	if (key == s.lastReplicaFail && gap < replicaFailRepeat) || (!s.lastFailAt.IsZero() && gap < replicaFailEvery) {
		s.suppressedFails++
		s.mu.Unlock()
		return
	}
	d := map[string]string{"shared": digest, "reason": why}
	if s.suppressedFails > 0 {
		d["suppressed"] = strconv.Itoa(s.suppressedFails)
	}
	s.lastReplicaFail, s.lastFailAt, s.suppressedFails = key, now, 0
	s.mu.Unlock()
	s.emit(Event{Kind: kind, Detail: d})
}

// printable makes s one line of printable text of valid UTF-8: whatever is not is a question mark.
func printable(s string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "?") {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}
