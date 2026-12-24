// SPDX-License-Identifier: AGPL-3.0-only

// Package replica is the active node's side of the replication of the configuration (docs/HA-REPLICATION.md): it offers the shared part of what runs to the
// standby, through the relay of osbc-ha, and tells it to apply.
package replica

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/alarm"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// The alarms of the replication.
const (
	BehindID  = "ha.replica.behind"
	RefusedID = "ha.replica.refused"
	// OffID is raised by a node that is in a pair but does not replicate (see cmd/osbc-api).
	OffID = "ha.replica.off"
)

// IDs are the alarms this package decides.
func IDs() []string { return append([]string{BehindID, RefusedID, OffID}, CallIDs()...) }

// The times: the first retry comes after retryMin and each failure doubles the wait up to retryMax; a standby that has not taken what runs for BehindAfter is behind.
const (
	retryMin    = 5 * time.Second
	retryMax    = time.Minute
	BehindAfter = time.Minute
	// Tick is how often the owner of a Sender calls Step.
	Tick = 5 * time.Second

	// ReofferEvery is how often what the standby holds is made sure of again: the sender knows only what it sent, and a standby may have been rebuilt, restored or
	// reverted since. An offer of what the standby already runs changes nothing there (the store answers it without staging or applying).
	ReofferEvery = 5 * time.Minute

	// HoldUnknown is how long a role that is not known leaves the sender's state as it is.
	HoldUnknown = 30 * time.Second

	maxDetail = 300
)

// The relay of osbc-ha says what kind of failure it is by the start of the reason: the peer's own answer, or no answer from the peer.
const (
	PeerPrefix        = ha.RelayPeerPrefix
	UnreachablePrefix = ha.RelayUnreachablePrefix
)

// Sender pushes the shared part of the running configuration to the standby while this node is the active one. Step is called by one goroutine; Conditions may be
// called from another.
type Sender struct {
	// Running is the running configuration of this node, if there is one.
	Running func() (config.Config, bool)
	// Role is the role of this node as osbc-ha says it now (a status that is not fresh is an error, and then nothing is pushed).
	Role func() (string, error)
	// Call sends a request to the standby through the relay and returns the answer.
	Call func(ctx context.Context, req []byte) ([]byte, error)
	// Release is the release this node runs, told to the standby with every offer (it refuses a peer more than one release away); empty: not told.
	Release string
	// Heard is told what the standby says of itself with each answer: its release and whether it is being upgraded. Nil: nobody asks.
	Heard func(release string, upgrading bool)
	// Alarms is the alarm state to tell the standby (the acknowledgements and the next number); nil sends none.
	Alarms func() alarm.ReplicaState
	// Calls gives the count of dialogs this node holds, as published, and whether it is known; the active node tells it to the standby (CallWatch). Nil: not told.
	Calls func() (int, bool)
	// Auth gives the document of the users, API tokens and sessions to tell the standby (secret: it is sent only in the sealed class) and what to call once the
	// standby has taken it; nil sends none.
	Auth func() (doc []byte, sent func(), err error)
	// SSHKeys gives the document of the SSH keys of the users; nil keeps them out. They are sent once the standby has the users.
	SSHKeys func() ([]byte, error)
	// CDR gives the records of calls that ended at or after the time (Unix seconds), oldest first, at most max, that this node made (not the ones it took from the
	// other node); the active node tells them to the standby, one batch at a time, in the sealed class. Nil: not told.
	CDR func(afterEnd int64, max int) ([]cdr.Record, error)
	// Settings tells this node's HA service that the standby holds the configuration that runs, whose HA settings have the sum: the service then hands the role
	// over and starts again if it runs on other settings (internal/ha/settings.go). done: it runs on them. Nil: not told, and new settings wait.
	Settings func(ctx context.Context, run config.Config, sum string) (done bool, err error)
	// Settled says that no change of the configuration is being made or waits for its confirmation: until then the standby is not offered it (it may go back by itself)
	// and the HA service is told nothing. Nil: always.
	Settled func() bool
	// CallsMissing says why the standby must not restart its signalling service yet ("" when it may): this node lost calls in its own restart, and the standby
	// holds the copies it gives back. Nil: never.
	CallsMissing func() string
	Now          func() time.Time
	Logf         func(format string, args ...any)

	noRelease bool      // the standby refused an offer with a release (it is of the release before the field): offers go without it while this node stays active
	acked     string    // the shared digest the standby has taken
	ackedAt   time.Time // when
	tried     string    // the digest of the last attempt
	dirty     time.Time // since when what runs differs from what the standby has taken
	next      time.Time // not before
	tries     int
	refused   string
	lastFail  string
	state     stateBox

	unknownSince time.Time         // since when the role has been unknown
	alarmSent    string            // the alarm state the standby was last told (as sent)
	alarmAt      time.Time         // when
	alarmNext    time.Time         // not before, after a failure
	alarmFail    bool              // a failure was logged and no send has worked since
	authSent     [sha256.Size]byte // the digest of the document of users the standby was last told (the document itself is not kept)
	authHave     bool
	authAt       time.Time
	authNext     time.Time // not before, after a failure
	authFail     bool
	sshSent      [sha256.Size]byte
	sshAt        time.Time // when the standby last took the SSH keys; zero: it has not
	sshNext      time.Time
	sshFail      bool
	callsNext    time.Time // the count of dialogs is told again not before
	callsFail    bool      // a failure was logged and no send has worked since
	cdrAfter     int64     // the end time (Unix seconds) the next batch is asked from; 0: from the oldest
	cdrNext      time.Time // not before, after a failure
	cdrFail      bool
	setSum       string           // the settings of what runs
	setDone      string           // the settings the HA service said it runs on
	setNext      time.Time        // it is told again not before
	setFail      string           // the last refusal that was logged
	cdrTold      map[string]int64 // the identifiers told that ended inside the window of the next batch, with their end times
}

// Step makes one attempt, if there is something to push and it is time.
func (s *Sender) Step(ctx context.Context) {
	now := s.Now()
	role, err := s.Role()
	if err != nil || role == "unknown" {
		s.setDone = "" // the HA service may have started again, on other settings
		// the status is not current (osbc-ha restarting, a slow disk): for a short while nothing is done and nothing is forgotten, so that what the standby holds, the
		// time it has been behind and the back-off stay; only a role that stays unknown is forgotten as one that is not active
		if s.unknownSince.IsZero() {
			s.unknownSince = now
		}
		if now.Sub(s.unknownSince) < HoldUnknown {
			return
		}
	} else {
		s.unknownSince = time.Time{}
	}
	run, ok := s.Running()
	if err == nil && role == "active" && ok && run.HA != nil {
		defer s.pushCDR(ctx)
		defer s.pushSSHKeys(ctx) // after the users they belong to
		defer s.pushAuth(ctx)
		defer s.pushAlarms(ctx)
		defer s.pushCalls(ctx)
	} else {
		s.callsNext, s.callsFail = time.Time{}, false
		s.alarmSent, s.alarmAt, s.alarmNext, s.alarmFail = "", time.Time{}, time.Time{}, false
		s.authSent, s.authHave, s.authAt, s.authNext, s.authFail = [sha256.Size]byte{}, false, time.Time{}, time.Time{}, false
		s.sshSent, s.sshAt, s.sshNext, s.sshFail = [sha256.Size]byte{}, time.Time{}, time.Time{}, false
	}
	if err != nil || role != "active" || !ok || run.HA == nil {
		// not the active node of a pair: nothing to push, nothing to alarm on; and what the other node holds is not known when this node is active again
		s.acked, s.tried, s.dirty, s.next, s.tries, s.refused, s.lastFail, s.noRelease = "", "", time.Time{}, time.Time{}, 0, "", "", false
		s.setDone, s.setNext, s.setFail = "", time.Time{}, ""
		s.publish(now)
		return
	}
	s.noteSettings(run)
	sh, _, err := config.Split(run)
	if err != nil {
		s.fail(now, "the shared part could not be made", false)
		return
	}
	d := sh.Digest()
	if d == s.acked && now.Sub(s.ackedAt) < ReofferEvery {
		s.dirty, s.refused, s.lastFail, s.tries = time.Time{}, "", "", 0
		s.publish(now)
		s.tellSettings(ctx, now, run)
		return
	}
	if d != s.tried {
		s.next, s.tries = time.Time{}, 0 // what is new is not held back by the failures of what was old
	}
	s.tried = d
	if s.dirty.IsZero() {
		s.dirty = now
	}
	if now.Before(s.next) {
		s.publish(now)
		return
	}
	if s.Settled != nil && !s.Settled() {
		if d == s.acked {
			s.dirty = time.Time{} // only the time to make sure of it again came
		}
		s.lastFail = "the last change of the configuration is still being made or waits for its confirmation, and is offered to the standby after it"
		s.publish(now)
		return
	}
	if s.CallsMissing != nil {
		if why := s.CallsMissing(); why != "" {
			s.lastFail = why
			s.publish(now)
			return
		}
	}
	doc, err := json.Marshal(sh)
	if err != nil {
		s.fail(now, "the shared part could not be made", false)
		return
	}
	offer := map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(doc)}
	if s.Release != "" && !s.noRelease {
		offer["release"] = s.Release
	}
	err = s.send(ctx, offer)
	var re *ha.SyncRefused
	if _, sent := offer["release"]; err != nil && sent && errors.As(err, &re) && re.Reason == PeerPrefix+"the request is not a replication request" {
		// a standby of the release before this field refuses a document with a field it does not know: it cannot check the release, and takes the offer without it
		s.noRelease = true
		delete(offer, "release")
		err = s.send(ctx, offer)
	}
	if err != nil {
		s.failWith(now, err)
		if d == s.acked && s.refused == "" {
			// the standby took this configuration and is only not reached now: new addresses of the link cut it off until this node's service has taken them
			s.tellSettings(ctx, now, run)
		}
		return
	}
	// the role is read again: an apply is the active node's word, and a node that has lost the role since the offer says nothing
	if role, err := s.Role(); err != nil || role != "active" {
		s.publish(now)
		return
	}
	if d != s.acked {
		s.acked = "" // from here on the standby may run either: an apply whose answer is lost may have been made
	}
	if err := s.send(ctx, map[string]any{"op": "apply", "digest": d}); err != nil {
		s.failWith(now, err)
		return
	}
	s.acked, s.ackedAt, s.dirty, s.refused, s.lastFail, s.tries = d, s.Now(), time.Time{}, "", "", 0 // the time it answered: an apply takes seconds
	s.publish(now)
}

const (
	// settingsAfter is how long after the standby took the configuration the HA service of this node is told: the standby starts again on the same change
	// first, and says it is not ready while it does.
	settingsAfter = 15 * time.Second
	// settingsRetry is how long after an answer that was not "done" it is told again: a request for a switchover stands for 30 s.
	settingsRetry = 35 * time.Second
)

// noteSettings works out the settings of what runs, and forgets that the HA service runs on them when they are others than the last ones it said that of.
func (s *Sender) noteSettings(run config.Config) {
	if s.Settings == nil {
		return
	}
	s.setSum = ""
	if rt, err := ha.RuntimeFrom(run); err == nil { // a configuration that runs always makes one
		s.setSum, _ = rt.Sum()
	}
	if s.setDone != s.setSum {
		s.setDone = ""
	}
}

// tellSettings tells the HA service of this node that the standby holds what runs, until it says that it runs on the settings of it.
func (s *Sender) tellSettings(ctx context.Context, now time.Time, run config.Config) {
	if s.Settings == nil || now.Sub(s.ackedAt) < settingsAfter || (s.Settled != nil && !s.Settled()) {
		return
	}
	sum := s.setSum
	if sum == "" || sum == s.setDone {
		return
	}
	if now.Before(s.setNext) {
		return
	}
	s.setNext = now.Add(settingsRetry)
	done, err := s.Settings(ctx, run, sum)
	if err != nil {
		if why := clean(err.Error()); why != s.setFail {
			s.setFail = why
			s.Logf("replica: the HA service does not take its new settings yet: %s", why)
		}
		return
	}
	s.setFail = ""
	if done {
		s.setDone, s.setNext = sum, time.Time{}
	}
}

// alarmRetry is how long after a failed send of the alarm state the next try is made. That a node cannot be reached is the configuration's alarm to raise; a
// failure to tell the alarm state raises none of its own.
const alarmRetry = 15 * time.Second

// pushAlarms tells the standby the alarm state when it changed, or after ReofferEvery.
func (s *Sender) pushAlarms(ctx context.Context) {
	if s.Alarms == nil {
		return
	}
	now := s.Now()
	if now.Before(s.alarmNext) {
		return
	}
	doc, err := json.Marshal(s.Alarms())
	if err != nil {
		return
	}
	if string(doc) == s.alarmSent && now.Sub(s.alarmAt) < ReofferEvery {
		return
	}
	// the role is read again: what is told is the active node's word
	if role, err := s.Role(); err != nil || role != "active" {
		return
	}
	if err := s.send(ctx, map[string]any{"op": "alarms", "alarms": json.RawMessage(doc)}); err != nil {
		s.alarmNext = now.Add(alarmRetry)
		if !s.alarmFail {
			s.Logf("replica: the alarm state could not be told to the standby: %s", clean(err.Error()))
		}
		s.alarmFail = true
		return
	}
	s.alarmSent, s.alarmAt, s.alarmNext, s.alarmFail = string(doc), now, time.Time{}, false
}

// authRetry is how long after a failed send of the users the next try is made.
const authRetry = 15 * time.Second

// pushAuth tells the standby the users, API tokens and sessions when they changed, or after ReofferEvery. The document is secret: it goes only in the sealed
// class (encrypted by osbc-ha), and neither it nor anything from it is logged. A failure raises no alarm of its own (the push of the configuration alarms for a
// standby that cannot be reached) and is logged once, with the reason the standby gave.
func (s *Sender) pushAuth(ctx context.Context) {
	if s.Auth == nil {
		return
	}
	now := s.Now()
	if now.Before(s.authNext) {
		return
	}
	doc, sent, err := s.Auth()
	if err != nil {
		s.authNext = now.Add(authRetry)
		if !s.authFail {
			s.Logf("replica: the users could not be made ready to tell the standby: %s", clean(err.Error()))
		}
		s.authFail = true
		return
	}
	sum := sha256.Sum256(doc)
	if s.authHave && sum == s.authSent && now.Sub(s.authAt) < ReofferEvery {
		return
	}
	if role, err := s.Role(); err != nil || role != "active" {
		return
	}
	b, err := json.Marshal(map[string]any{"op": "auth", "auth": json.RawMessage(doc)})
	if err == nil {
		_, err = s.Call(ctx, append([]byte{ha.SealedClass}, b...))
	}
	if err != nil {
		s.authNext = now.Add(authRetry)
		if !s.authFail {
			s.Logf("replica: the users could not be told to the standby: %s", clean(err.Error()))
		}
		s.authFail = true
		return
	}
	s.authSent, s.authHave, s.authAt, s.authNext, s.authFail = sum, true, now, time.Time{}, false
	if sent != nil {
		sent()
	}
}

// sshRetry is how long after a refusal of the SSH keys they are offered again: a standby of a release without them refuses every time.
const sshRetry = time.Minute

// pushSSHKeys tells the standby the SSH keys of the users when they changed, or after ReofferEvery, in the sealed class. defer runs it before pushAuth, so it waits until the
// users were taken: a key of a user the standby does not know opens nothing there.
func (s *Sender) pushSSHKeys(ctx context.Context) {
	if s.SSHKeys == nil || !s.authHave {
		return
	}
	now := s.Now()
	if now.Before(s.sshNext) {
		return
	}
	doc, err := s.SSHKeys()
	sum := sha256.Sum256(doc)
	if err == nil {
		if !s.sshAt.IsZero() && sum == s.sshSent && now.Sub(s.sshAt) < ReofferEvery {
			return
		}
		if role, rerr := s.Role(); rerr != nil || role != "active" {
			return
		}
		var b []byte
		if b, err = json.Marshal(map[string]any{"op": "sshkeys", "ssh_keys": json.RawMessage(doc)}); err == nil {
			_, err = s.Call(ctx, append([]byte{ha.SealedClass}, b...))
		}
	}
	if err != nil {
		s.sshNext = now.Add(sshRetry)
		if !s.sshFail {
			s.Logf("replica: the SSH keys of the users could not be told to the standby (a standby of an earlier release does not know them): %s", clean(err.Error()))
		}
		s.sshFail = true
		return
	}
	s.sshSent, s.sshAt, s.sshNext, s.sshFail = sum, now, time.Time{}, false
}

// pushCalls tells the standby how many dialogs this node holds, every CallsEvery. A failure raises no alarm of its own (the push of the configuration alarms for a
// standby that cannot be reached) and is logged once.
func (s *Sender) pushCalls(ctx context.Context) {
	if s.Calls == nil {
		return
	}
	now := s.Now()
	if now.Before(s.callsNext) {
		return
	}
	n, ok := s.Calls()
	if !ok || n < 0 || n > MaxCalls {
		return
	}
	if role, err := s.Role(); err != nil || role != "active" {
		return
	}
	s.callsNext = now.Add(CallsEvery)
	ctx, cancel := context.WithTimeout(ctx, CallsEvery) // a count that is late is dropped: it would be taken for a current one
	defer cancel()
	if err := s.send(ctx, map[string]any{"op": "calls", "dialogs": n}); err != nil {
		if !s.callsFail {
			s.Logf("replica: the count of dialogs could not be told to the standby: %s", clean(err.Error()))
		}
		s.callsFail = true
		return
	}
	s.callsFail = false
}

func (s *Sender) send(ctx context.Context, m map[string]any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	res, err := s.Call(ctx, b)
	if err != nil {
		return err
	}
	var a struct {
		Release   string `json:"release"`
		Upgrading bool   `json:"upgrading"`
	}
	if s.Heard != nil && json.Unmarshal(res, &a) == nil {
		s.Heard(a.Release, a.Upgrading)
	}
	return nil
}

func (s *Sender) failWith(now time.Time, err error) {
	var re *ha.SyncRefused
	if errors.As(err, &re) && strings.HasPrefix(re.Reason, PeerPrefix) {
		why := strings.TrimPrefix(re.Reason, PeerPrefix)
		// a standby that is busy, or whose answer did not come in time, has not refused anything
		if !temporary(why) {
			s.fail(now, why, true)
			return
		}
	}
	if s.Logf != nil {
		s.Logf("replication: %v", err) // what the host said stays in the log
	}
	s.fail(now, "the standby could not be reached or did not answer in time", false)
}

func (s *Sender) fail(now time.Time, why string, refused bool) {
	if len(why) > maxDetail {
		why = why[:maxDetail]
	}
	if refused {
		s.refused, s.lastFail = why, ""
	} else {
		s.refused, s.lastFail = "", why
	}
	wait := retryMin << min(s.tries, 8)
	if wait > retryMax || wait <= 0 {
		wait = retryMax
	}
	s.tries++
	s.next = now.Add(wait)
	s.publish(now)
}

// Conditions are the alarms that are true now.
func (s *Sender) Conditions() []alarm.Condition { return s.state.get() }

func (s *Sender) publish(now time.Time) {
	var c []alarm.Condition
	if s.refused != "" {
		c = append(c, alarm.Condition{ID: RefusedID, Detail: "the standby refused the configuration: " + clean(s.refused)})
	}
	if !s.dirty.IsZero() && now.Sub(s.dirty) > BehindAfter && s.refused == "" {
		d := "the standby could not be made sure of for " + now.Sub(s.dirty).Truncate(time.Second).String()
		if s.lastFail != "" {
			d += ": " + clean(s.lastFail)
		}
		c = append(c, alarm.Condition{ID: BehindID, Detail: d})
	}
	s.state.set(c)
}

// clean keeps a reason from the other node to printable ASCII.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

// Run calls Step every Tick until ctx is done.
func (s *Sender) Run(ctx context.Context) {
	t := time.NewTicker(Tick)
	defer t.Stop()
	for {
		s.Step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// temporary says whether a reason that came from the peer is a condition that passes (a busy node, an answer that did not come in time, a service that is not
// there for the moment, a change being applied): the beginnings are the exact words of the relay, the sync server and the store, so that a refusal that only
// has such a word inside it (a trunk called "busy-carrier") is still a refusal.
func temporary(why string) bool {
	for _, p := range []string{"busy: ", "timed out: the outcome is not known", "the management service of the standby ", "cfgstore: a configuration change is being applied", "cfgstore: the candidate was changed by someone else"} {
		if strings.HasPrefix(why, p) {
			return true
		}
	}
	return false
}

// cdrOverlap is how far back each batch starts from the last end time told: a record is written to the store a moment after it ended, and the standby drops
// what it has by identifier. The identifiers told inside that window are kept, so nothing is told twice.
const cdrOverlap = 2

// pushCDR tells the standby one batch of the records of calls that ended since the last one told. The records are PII, so they go only in the sealed class. A failure
// raises no alarm of its own (the push of the configuration alarms for a standby that cannot be reached) and is logged once; the cursor is kept only in memory: a
// sender that restarts begins at the oldest record again, and the standby drops what it has.
func (s *Sender) pushCDR(ctx context.Context) {
	if s.CDR == nil {
		return
	}
	now := s.Now()
	if now.Before(s.cdrNext) {
		return
	}
	recs, err := s.CDR(s.cdrAfter, cdr.MaxBatchRecords+len(s.cdrTold))
	if err != nil {
		s.cdrNext = now.Add(authRetry)
		if !s.cdrFail {
			s.Logf("replica: the records of calls could not be read to tell the standby: %s", clean(err.Error()))
		}
		s.cdrFail = true
		return
	}
	var out []cdr.Record
	for _, r := range recs {
		if _, told := s.cdrTold[r.ID]; !told && r.SourceNode == "" { // what came from the other node goes back to nobody
			out = append(out, r)
		}
	}
	batch := cdr.Batch(out)
	if len(batch) == 0 && len(out) > 0 {
		batch = out[:1] // never happens for a record the store wrote (a line is shorter than a batch); it must not stop the rest
		if _, err := json.Marshal(batch); err != nil {
			batch = nil
		}
	}
	if len(batch) == 0 {
		return
	}
	if role, err := s.Role(); err != nil || role != "active" {
		return
	}
	doc, err := json.Marshal(batch)
	if err == nil {
		var b []byte
		b, err = json.Marshal(map[string]any{"op": "cdr", "cdr": json.RawMessage(doc)})
		if err == nil {
			_, err = s.Call(ctx, append([]byte{ha.SealedClass}, b...))
		}
	}
	if err != nil {
		s.cdrNext = now.Add(authRetry)
		if !s.cdrFail {
			s.Logf("replica: the records of calls could not be told to the standby: %s", clean(err.Error()))
		}
		s.cdrFail = true
		return
	}
	s.cdrFail = false
	if s.cdrTold == nil {
		s.cdrTold = map[string]int64{}
	}
	for _, r := range batch {
		s.cdrTold[r.ID] = r.EndTime.Unix()
	}
	if next := batch[len(batch)-1].EndTime.Unix() - cdrOverlap; next > s.cdrAfter {
		s.cdrAfter = next
	}
	for id, e := range s.cdrTold { // what ended before the window is not asked for again
		if e < s.cdrAfter {
			delete(s.cdrTold, id)
		}
	}
}
