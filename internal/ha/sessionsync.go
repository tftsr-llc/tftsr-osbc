// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// SessionSync sees to it that the standby's media relay can carry every call that is up (docs/HA-REPLICATION.md, "Every session on both nodes").
//
// A relay that is sent a session it cannot load, because a leftover of an ended call holds the port, says so in its own log and nowhere else: the call would have no
// audio after a takeover. So the active node writes the list of its sessions to the peer's database every few seconds, and the standby compares it with what its
// relay holds: it releases what the active node does not have any more, has the relay load again what is missing, and raises an alarm for what stays missing.
type SessionSync struct {
	Relay interface {
		List(ctx context.Context) ([]string, error)
		Query(ctx context.Context, callID string) (relay.Session, error)
		Delete(ctx context.Context, callID string) error
		CLI(ctx context.Context, body string) (string, error)
	}
	Own, Peer netip.AddrPort // the two databases: the relay reads this node's own and writes the peer's
	Password  string
	Role      func() Role
	// Push makes the active node's relay write all its sessions again (MediaOwner.Push).
	Push func()
	// Dialogs are the calls this node knows of, or an error when that is not known.
	Dialogs func() (KnownCalls, error)
	// Kept is told how many sessions that the active node does not have stay here, because nothing proves that their calls have ended.
	Kept func(n int)
	// Found is told how many calls that are up would have no audio after a takeover, and how many of them are emergency calls or may be.
	// Nothing is compared while no active node lists its sessions, and at the first list.
	Found func(compared bool, missing, emergency int)
	// PeerFound is told, on the active node, what the standby reported of the same; known is false when it reported nothing in the last half minute.
	PeerFound func(known bool, missing, emergency int)
	// PeerCompares is told, on the active node, that the standby is of a release that compares but has nothing to report yet.
	PeerCompares func()
	Logf         func(format string, args ...any)
	Now          func() time.Time

	seq      string          // of the last list that was compared
	compared bool            // two lists have been compared: what is found can be reported
	seenAt   time.Time       // when it came
	left     map[string]bool // what the list before had not and the relay had
	lacked   map[string]bool // and the other way round
	lost     int             // the missing calls of the last round
	tries    map[string]int  // the rounds in which a call was missing
	next     int             // where the look for old versions goes on
	pushedAt time.Time
	pushWait time.Duration
	sent     uint64
	kept     int // the sessions that stayed in doubt, as last said
	// on the active node: the sessions its relay held at the last look, and those it has ended whose text is still in this node's own database
	heldHere, ended map[string]bool
}

// KnownCalls is what the signalling service of a node lists: the calls it holds a dialog of, since when it has run, and of when the listing is.
type KnownCalls struct {
	IDs       map[string]bool
	Since, At time.Time
}

const (
	syncEvery    = 5 * time.Second
	syncTime     = 10 * time.Second // for one round
	syncListKey  = "osbc-sessions"  // the list, in database 0 (the relay's sessions are in database 1)
	syncWantKey  = "osbc-sessions-wanted"
	syncLackKey  = "osbc-sessions-missing" // how many calls the standby lacks, and how many of them may be emergency calls
	syncNotYet   = "?"                     // in syncLackKey: this standby compares, and cannot say yet
	syncLife     = "30"                    // seconds: a list that is older says nothing
	syncStale    = 60 * time.Second
	syncPushWait = 20 * time.Second // between two times that everything is written again; doubled each time, so that a session that cannot be had costs little
	syncPushMost = 10 * time.Minute // the longest it gets, and the time without a wish after which it is short again
	syncTryMost  = 12               // rounds between two attempts to load a call that does not load (a minute)
	syncLook     = 200              // sessions whose version is looked at in one round
	syncMost     = 2000             // changes made in one round
	sessionDBNum = "1"
)

// Run compares every syncEvery until ctx is done.
func (s *SessionSync) Run(ctx context.Context) {
	t := time.NewTicker(syncEvery)
	defer t.Stop()
	log := &rateLog{logf: s.Logf, now: s.Now}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.Round(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, syscall.ECONNREFUSED) {
			log.err(fmt.Errorf("the media sessions of the pair: %w", err))
		}
	}
}

// Round is one comparison.
func (s *SessionSync) Round(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, syncTime)
	defer cancel()
	switch s.Role() {
	case Active:
		return s.tell(ctx)
	case Standby:
		s.heldHere, s.ended = nil, nil
		err := s.compare(ctx)
		if err != nil || !s.compared { // this node cannot say now what it lacks: what it said before is not to be believed
			s.withdraw(ctx)
		}
		return err
	}
	return nil
}

// withdraw takes back what this standby reported to the active node, and leaves in its place that it cannot say now.
func (s *SessionSync) withdraw(ctx context.Context) {
	if peer, err := dialDB(ctx, s.Peer, s.Password); err == nil {
		_, _ = peer.do("SET", syncLackKey, syncNotYet, "EX", syncLife)
		peer.close()
	}
}

func (s *SessionSync) forget() {
	s.seq, s.compared, s.left, s.lacked, s.lost, s.seenAt, s.tries = "", false, nil, nil, 0, time.Time{}, nil
	s.Found(false, 0, 0)
	s.Kept(0)
}

// tell writes the list of this node's sessions to the peer, and all sessions again when the peer asked for it.
func (s *SessionSync) tell(ctx context.Context) error {
	if _, foreign, err := sessionCounts(ctx, s.Relay.CLI); err != nil || foreign > 0 {
		s.heldHere, s.ended = nil, nil
		return err // not all are this node's yet: the list would not say what it has to
	}
	ids, err := s.Relay.List(ctx)
	if err != nil {
		return err
	}
	if s.lost > 0 { // this node took over with calls missing: they are named once, those that have come since are not
		held, n := map[string]bool{}, 0
		for _, id := range ids {
			held[id] = true
		}
		for id := range s.lacked {
			if !held[id] {
				n++
			}
		}
		if n > 0 {
			s.Logf("osbc-ha: %d calls had no session in the media relay of this node when it became active: they have no audio", n)
		}
	}
	s.forget()
	known, knownErr := s.Dialogs()
	s.cleanOwn(ctx, ids, known, knownErr)
	if db, err := dialDB(ctx, s.Own, s.Password); err == nil {
		n, err := db.do("DEL", syncWantKey)
		report, _, _ := db.get(syncLackKey)
		db.close()
		if report == syncNotYet && s.PeerCompares != nil {
			s.PeerCompares()
		}
		s.PeerFound(readLack(report))
		since := s.Now().Sub(s.pushedAt)
		if s.pushedAt.IsZero() || since > 2*syncPushMost {
			s.pushWait = 0
		}
		if err == nil && n == int64(1) && since >= s.pushWait {
			s.pushedAt, s.pushWait = s.Now(), min(max(2*s.pushWait, syncPushWait), syncPushMost)
			s.Push()
		}
	}
	db, err := dialDB(ctx, s.Peer, s.Password)
	if err != nil {
		return nil //nolint:nilerr // the probe of the peer's database has its own alarm
	}
	defer db.close()
	s.sent++
	head := strconv.FormatInt(s.Now().UnixNano(), 36) + "." + strconv.FormatUint(s.sent, 36)
	since, at, lines := int64(0), int64(0), ids
	if knownErr == nil && !known.Since.IsZero() {
		since, at = known.Since.Unix(), known.At.Unix()
		for id := range known.IDs {
			lines = append(lines, "\t"+id) // a Call-ID holds no tab
		}
	}
	_, err = db.do("SET", syncListKey, fmt.Sprintf("%s %d %d\n%s", head, since, at, strings.Join(lines, "\n")), "EX", syncLife)
	return err
}

// cleanOwn removes from this node's own database the text of a session that its relay held and has ended: the relay deletes it in the other node's database only,
// and a node that is started again would load it from here, as a session whose call nothing can prove to be ended. Only the text goes, never a session, and only
// when no dialog holds the call and the signalling service has run since before the session was made (else it would not hold a dialog of a call that is up).
func (s *SessionSync) cleanOwn(ctx context.Context, ids []string, known KnownCalls, knownErr error) {
	held := make(map[string]bool, len(ids))
	for _, id := range ids {
		held[id] = true
	}
	if s.ended == nil {
		s.ended = map[string]bool{}
	}
	for id := range s.heldHere {
		if !held[id] && len(s.ended) < syncMost {
			s.ended[id] = true
		}
	}
	s.heldHere = held
	if knownErr != nil || known.Since.IsZero() || len(s.ended) == 0 {
		return
	}
	db, err := dialDB(ctx, s.Own, s.Password)
	if err != nil {
		return
	}
	defer db.close()
	if _, err := db.do("SELECT", sessionDBNum); err != nil {
		return
	}
	for id := range s.ended {
		switch {
		case held[id]:
		case known.IDs[id]:
			continue
		default:
			text, found, err := db.get(id)
			if err != nil {
				return
			}
			if found && createdOf(text).After(known.Since.Add(relay.ProofMargin)) {
				if _, err := db.do("DEL", id); err != nil {
					return
				}
			}
		}
		delete(s.ended, id)
	}
}

// readLack reads the report of the standby.
func readLack(s string) (known bool, missing, emergency int) {
	a, b, _ := strings.Cut(s, " ")
	missing, err := strconv.Atoi(a)
	emergency, err2 := strconv.Atoi(b)
	if err != nil || err2 != nil || missing < 0 || emergency < 0 || emergency > missing {
		return false, 0, 0
	}
	return true, missing, emergency
}

// compare looks at the active node's list. Only what two lists in a row say is taken: a call begins and ends between one look and the next.
func (s *SessionSync) compare(ctx context.Context) error {
	db, err := dialDB(ctx, s.Own, s.Password)
	if err != nil {
		return err
	}
	defer db.close()
	val, ok, err := db.get(syncListKey)
	if err != nil {
		return err
	}
	head, rest, _ := strings.Cut(val, "\n")
	seq, times, _ := strings.Cut(head, " ")
	if !ok || seq == s.seq {
		if !s.seenAt.IsZero() && s.Now().Sub(s.seenAt) > syncStale {
			s.forget() // no active node tells anything: what is known is of no call that is up
		}
		return nil
	}
	have, err := s.Relay.List(ctx)
	if err != nil {
		return err
	}
	if _, err := db.do("SELECT", sessionDBNum); err != nil {
		return err
	}
	keys, err := db.keys()
	if err != nil {
		return err
	}
	theirs, held, left, lacked := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	their := KnownCalls{IDs: map[string]bool{}}
	since, at, _ := strings.Cut(times, " ")
	their.Since, their.At = listTime(since), listTime(at)
	for _, id := range strings.Split(rest, "\n") {
		if dialog, ok := strings.CutPrefix(id, "\t"); ok {
			their.IDs[dialog] = true
		} else if id != "" {
			theirs[id] = true
		}
	}
	for _, id := range have {
		held[id] = true
	}
	for _, id := range append(have, keys...) { // a session in the relay, or one that a start of the relay would load
		if !theirs[id] {
			left[id] = true
		}
	}
	for id := range theirs {
		if !held[id] {
			lacked[id] = true
		}
	}
	old, err := s.older(ctx, db, have, theirs)
	if err != nil {
		return err
	}
	for _, id := range old { // it holds the call, in a version that is no longer the one that is up
		lacked[id] = true
	}
	missing := both(lacked, s.lacked)
	if err := s.release(ctx, db, both(left, s.left), held, their); err != nil {
		return err
	}
	emergency, wanted, tries := 0, false, map[string]int{}
	for i, id := range missing {
		n := s.tries[id] + 1
		tries[id] = n
		if i >= syncMost {
			emergency++ // not looked at
			continue
		}
		load := db.writeAgain
		if n >= syncTryMost && n%syncTryMost != 0 || n < syncTryMost && n&(n-1) != 0 { // the 1st, 2nd, 4th and 8th round, and then one in a minute
			load = db.get
		}
		text, there, err := load(id)
		if err != nil {
			return err
		}
		wanted = wanted || !there
		if !there || strings.Contains(text, relay.EmergencyLabel) { // one that was never written here may be one
			emergency++
		}
	}
	compared := s.seq != "" // one list says nothing yet
	if compared {
		if peer, err := dialDB(ctx, s.Peer, s.Password); err == nil {
			if wanted {
				_, _ = peer.do("SET", syncWantKey, "1", "EX", syncLife)
			}
			_, _ = peer.do("SET", syncLackKey, fmt.Sprintf("%d %d", len(missing), emergency), "EX", syncLife)
			peer.close()
		}
	}
	if len(missing) != s.lost {
		s.Logf("osbc-ha: %d of the %d calls that are up are not in the media relay of this node (%d emergency calls among them, or not known)", len(missing), len(theirs), emergency)
	}
	s.seq, s.seenAt, s.left, s.lacked, s.lost, s.tries = seq, s.Now(), left, lacked, len(missing), tries
	s.compared = compared
	s.Found(compared, len(missing), emergency)
	return nil
}

var lastSignalRe = regexp.MustCompile(`last_signal(?:([0-9]{1,2}):|":")([0-9]{10,20})`)

// lastSignal is the second of the last signalling in the text of a session. The relay writes the text in its own form, where a value has its length in front and the
// next one follows at once, or as JSON.
func lastSignal(text string) (int64, bool) {
	m := lastSignalRe.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	digits := m[2]
	if m[1] != "" {
		n, err := strconv.Atoi(m[1])
		if err != nil || n > len(digits) {
			return 0, false
		}
		digits = digits[:n]
	}
	us, err := strconv.ParseInt(digits, 10, 64)
	return us / 1e6, err == nil
}

// older looks at some of the sessions, others in each round, and returns those the relay holds in an older version than the database has: the relay keeps the version
// it had when a new one cannot be loaded, and the call would have its audio on ports that are no longer the right ones.
func (s *SessionSync) older(ctx context.Context, db *sessionDB, have []string, theirs map[string]bool) ([]string, error) {
	have = slices.Clone(have)
	slices.Sort(have)
	var ids, out []string
	for id := range s.lacked { // one that was found before is looked at in every round
		if _, ok := slices.BinarySearch(have, id); ok && len(ids) < syncLook {
			ids = append(ids, id)
		}
	}
	for i := range min(syncLook, len(have)) {
		ids = append(ids, have[(s.next+i)%len(have)])
	}
	s.next += syncLook
	if s.next >= len(have) {
		s.next = 0
	}
	for _, id := range ids {
		if !theirs[id] || slices.Contains(out, id) {
			continue
		}
		text, ok, err := db.get(id)
		if err != nil {
			return nil, err
		}
		at, known := lastSignal(text)
		if !ok || !known {
			continue
		}
		if q, err := s.Relay.Query(ctx, id); err == nil && q.LastSignal.Unix() < at {
			out = append(out, id)
		}
	}
	return out, nil
}

// release takes away what the active node does not have any more: the session in the relay, and its text in the database, which a start of the relay would load. No
// call is dropped but by a person or a BYE, so only a session whose call is proven to be ended goes: neither node holds a dialog of it, and both signalling services
// have run since before it was made and have listed their calls since, so that the one that set the call up would hold its dialog if it were up. What a dialog holds
// stays, also when another call needs its port; what is in doubt stays and is counted (Kept).
func (s *SessionSync) release(ctx context.Context, db *sessionDB, ids []string, held map[string]bool, their KnownCalls) error {
	if len(ids) == 0 {
		s.Kept(0)
		return nil
	}
	own, err := s.Dialogs()
	known := err == nil && !own.Since.IsZero() && !own.At.IsZero() && !their.Since.IsZero() && !their.At.IsZero()
	var after, before time.Time // a session made between these is one that both services would hold a dialog of
	if known {
		after, before = own.Since, own.At
		if their.Since.After(after) {
			after = their.Since
		}
		if their.At.Before(before) {
			before = their.At
		}
		after, before = after.Add(relay.ProofMargin), before.Add(-relay.ProofMargin)
	}
	n, kept := 0, 0
	for _, id := range ids {
		if own.IDs[id] || their.IDs[id] {
			continue
		}
		var made time.Time
		if known {
			if held[id] {
				q, err := s.Relay.Query(ctx, id)
				if err != nil {
					kept++
					continue
				}
				made = q.Created
			} else {
				text, _, err := db.get(id)
				if err != nil {
					return err
				}
				made = createdOf(text)
			}
		}
		if !known || !made.After(after) || !made.Before(before) {
			kept++
			continue
		}
		if n >= syncMost {
			continue
		}
		if s.Role() != Standby {
			return nil
		}
		if _, err := db.do("DEL", id); err != nil {
			return err
		}
		if held[id] {
			if err := s.Relay.Delete(ctx, id); err != nil {
				return err
			}
		}
		n++
	}
	if n > 0 {
		s.Logf("osbc-ha: %d media sessions of calls that have ended, which the active node does not have any more, were released", n)
	}
	if kept != s.kept {
		s.Logf("osbc-ha: %d media sessions that the active node does not have stay: nothing proves that their calls have ended", kept)
	}
	s.kept = kept
	s.Kept(kept)
	return nil
}

var createdRe = regexp.MustCompile(`created(?:([0-9]{1,2}):|":")([0-9]{10,20})`)

// createdOf is when the session of this text was made: the earliest of the times of creation in it (of the call, and of its sides), zero when there is none.
func createdOf(text string) time.Time {
	var out time.Time
	for _, m := range createdRe.FindAllStringSubmatch(text, -1) {
		digits := m[2]
		if m[1] != "" {
			n, err := strconv.Atoi(m[1])
			if err != nil || n > len(digits) {
				continue
			}
			digits = digits[:n]
		}
		if us, err := strconv.ParseInt(digits, 10, 64); err == nil {
			if t := time.UnixMicro(us); out.IsZero() || t.Before(out) {
				out = t
			}
		}
	}
	return out
}

// listTime is a time in the head of the list (zero: it says none).
func listTime(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

func both(a, b map[string]bool) []string {
	var out []string
	for id := range a {
		if b[id] {
			out = append(out, id)
		}
	}
	return out
}
