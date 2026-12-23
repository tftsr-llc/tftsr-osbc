// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"syscall"
	"time"
)

// Replication of the users, the API tokens and the login sessions between the two nodes of a pair (docs/HA-REPLICATION.md, "The users and sessions").
//
// The active node owns the users and the API tokens: it alone changes them (a change on the standby is refused with ErrStandby), and what it holds is sent to
// the standby whole, as one document, whenever it changes and now and then. The standby takes the document in place of its own users and tokens. After a
// failover the node that took over is the owner, and the other node takes its document.
//
// Sessions are replicated by the same document: a session is the hash of its token, the user, the epoch of the user's record it was made under, and its end. A
// node that takes a document keeps the sessions it made itself since it last told the other node (they are "pending"), and replaces the rest by the document's. A
// session is good only while its epoch is the user's: a new password, a reset or a deletion changes it, so the sessions of the old state cannot be revived by
// a stale copy. The document holds secrets (the password hashes, the hashes of tokens and sessions): it never leaves the node unencrypted (internal/ha, sealed.go).
const (
	// MaxSyncUsers, MaxSyncTokens, MaxSyncSessions and MaxTombstones bound the document, so that it fits a frame of the transport (ha.MaxSyncFrame): a
	// store is refused more users or tokens than these, and the newest sessions are sent.
	MaxSyncUsers    = 200
	MaxSyncTokens   = 1000
	MaxSyncSessions = 1000
	MaxTombstones   = 200
	tombstoneKeep   = 90 * 24 * time.Hour
	maxRevoked      = 5000
	maxRev          = 1 << 53 // a revision is a count; a bigger one is a way to wedge the store
)

var (
	// ErrStandby is the answer to a change of users or API tokens on the standby of a pair: the active node's are the pair's.
	ErrStandby = errors.New("auth: this node is the standby of the pair")
	// ErrStaleSync is a document older than one already taken from the same run of the sender.
	// ErrNotStandby is a document given to a node that is not the standby.
	ErrNotStandby = errors.New("auth: this node is not the standby of the pair")
	ErrStaleSync  = errors.New("auth: the document is older than one already taken")

	epochRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	idRe    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	hashRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type tomb struct {
	Name string    `json:"name"`
	Rev  uint64    `json:"rev"`
	At   time.Time `json:"at"`
}

// SyncExt is the identity of a single sign-on session in the document.
type SyncExt struct {
	Name  string `json:"name"`
	Realm string `json:"realm"`
	Role  Role   `json:"role"`
}

// SyncSession is a login session in the document: the hash of its token, never the token.
type SyncSession struct {
	Hash    string    `json:"hash"`
	User    string    `json:"user"`
	Epoch   string    `json:"epoch,omitempty"`
	Expires time.Time `json:"expires"`
	Ext     *SyncExt  `json:"ext,omitempty"`
}

// Sync is the document the active node sends: all of it is secret.
type Sync struct {
	Inc      string        `json:"inc"` // names the run of the sender: the numbers of one run are in order, those of another are not compared
	Rev      uint64        `json:"rev"`
	Users    []user        `json:"users"`
	Tombs    []tomb        `json:"tombs"`
	Tokens   []apiToken    `json:"tokens"`
	Sessions []SyncSession `json:"sessions"`
}

// AdoptResult says what taking a document did, for the audit log (never a hash).
type AdoptResult struct {
	Changed  bool     // the users, the tokens or the tombstones changed
	Dropped  []string // users this node had and the document did not
	SetAside int      // how many of them nobody had deleted (the document has no tombstone of them)
	Kept     bool     // the store with those users was copied to the file .dropped now (it is written once: a file from an earlier time has not these users)
	Users    int
	Tokens   int
	Sessions int
}

// Joined says whose the users of this node are, and what the users of the pair did to the accounts it had of its own: when a document last took their place, how
// many users were set aside that nobody had deleted, and, the first time, how many of the same name are the active node's now. A user is another one when it was
// made at another time: a new password or role is a change of the same user. A time of zero has nothing to tell.
type Joined struct {
	At       time.Time `json:"at"`
	SetAside int       `json:"set_aside"`
	Replaced int       `json:"replaced"`
	Kept     bool      `json:"kept"`          // those set aside are in the file .dropped
	Own      bool      `json:"own,omitempty"` // this store never had the users of a pair
}

// Joined is nil when that is not known: a store of a release before the note, until its users are sent or taken.
func (s *Store) Joined() *Joined {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.joined == nil {
		return nil
	}
	j := *s.joined
	return &j
}

// joinedFile is the note beside the store. It is not in the store itself, which an older release refuses when it finds a field it does not know (a rollback).
func joinedFile(path string) string { return path + ".joined" }

// readJoined reads the note. One that is there and cannot be read says only that users were taken: it never keeps the store from opening.
func readJoined(path string) *Joined {
	f, err := os.OpenFile(joinedFile(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the service's own directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &Joined{}
	}
	defer func() { _ = f.Close() }()
	var j Joined
	if json.NewDecoder(io.LimitReader(f, 4096)).Decode(&j) != nil || j.SetAside < 0 || j.Replaced < 0 {
		return &Joined{}
	}
	return &j
}

// noteJoined remembers what taking the document did to the users of this node, when that is news: the first document ever, or one that sets a user aside whom
// nobody deleted (this node was joined to another pair, or both nodes changed users while they did not hear each other). The caller holds s.mu. A note that
// cannot be written is only kept until the restart: it must not keep the users of the pair from being taken.
func (s *Store) noteJoined(before map[string]*user, res AdoptResult) {
	j := Joined{At: s.wall().UTC(), SetAside: res.SetAside, Kept: res.Kept}
	first := s.joined == nil || s.joined.Own
	if !first && j.SetAside == 0 {
		return
	}
	if first {
		for name, u := range s.users {
			if old, ok := before[name]; ok && !old.Created.Equal(u.Created) {
				j.Replaced++
			}
		}
	}
	s.setJoined(j)
}

func (s *Store) setJoined(j Joined) {
	s.joined = &j
	if b, err := json.Marshal(j); err == nil {
		_ = writeFile(joinedFile(s.path), append(b, '\n'))
	}
}

func newEpoch() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// SetStandby sets the question that says whether this node is the standby of a pair. It is asked with the store's lock held, so it must be quick and must not
// call the store. With none set (a node that is not in a pair, a host command) changes are never refused.
func (s *Store) SetStandby(f func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.standby = f
}

func (s *Store) refuseOnStandby() error {
	s.mu.Lock()
	f := s.standby
	s.mu.Unlock()
	if f != nil && f() {
		return ErrStandby
	}
	return nil
}

func (s *Store) standbyNowLocked() bool { return s.standby != nil && s.standby() }

// stamp gives the revision of a change that was made (its snapshot is sn): the users that changed take it, the users that are gone leave a tombstone, a user that is
// back loses its tombstone. The caller holds s.mu.
func (s *Store) stamp(sn snapshot) {
	s.rev++
	now := s.wall()
	for name, u := range s.users {
		if old, ok := sn.users[name]; !ok || old != *u {
			u.Rev = s.rev
		}
		delete(s.tombs, name)
	}
	for name := range sn.users {
		if _, ok := s.users[name]; !ok {
			s.tombs[name] = tomb{Name: name, Rev: s.rev, At: now}
		}
	}
	s.pruneTombs(now)
}

func (s *Store) pruneTombs(now time.Time) {
	for k, tb := range s.tombs {
		if now.Sub(tb.At) > tombstoneKeep {
			delete(s.tombs, k)
		}
	}
	for len(s.tombs) > MaxTombstones {
		var oldK string
		var oldR uint64
		for k, tb := range s.tombs {
			if oldK == "" || tb.Rev < oldR {
				oldK, oldR = k, tb.Rev
			}
		}
		delete(s.tombs, oldK)
	}
}

func (s *Store) pruneRevoked() {
	now := s.now()
	for h, end := range s.revoked {
		if !end.After(now) {
			delete(s.revoked, h)
		}
	}
	for len(s.revoked) > maxRevoked {
		var oldK string
		var oldE time.Time
		for k, e := range s.revoked {
			if oldK == "" || e.Before(oldE) {
				oldK, oldE = k, e
			}
		}
		delete(s.revoked, oldK)
	}
}

// Export is the document of what this node holds, to be sent to the other node of its pair.
func (s *Store) Export() (Sync, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.incarn == "" {
		e, err := newEpoch()
		if err != nil {
			return Sync{}, err
		}
		s.incarn = e
	}
	doc := s.document()
	if len(doc.Users) > MaxSyncUsers || len(doc.Tokens) > MaxSyncTokens {
		return Sync{}, errors.New("auth: there are more users or tokens than a pair replicates")
	}
	now := s.now()
	x := Sync{Inc: s.incarn, Rev: s.rev, Users: doc.Users, Tombs: doc.Tombstone, Tokens: []apiToken{}, Sessions: []SyncSession{}}
	if x.Tombs == nil {
		x.Tombs = []tomb{}
	}
	for _, t := range doc.Tokens {
		if t.Expires.After(now) {
			x.Tokens = append(x.Tokens, t)
		}
	}
	type withSeq struct {
		SyncSession
		seq uint64
	}
	var ss []withSeq
	for h, se := range s.sessions {
		if !se.expires.After(now) {
			continue
		}
		e := SyncSession{Hash: h, User: se.user, Epoch: se.epoch, Expires: se.expires}
		if se.ext != nil {
			e.Ext = &SyncExt{Name: se.ext.Name, Realm: se.ext.Realm, Role: se.ext.Role}
		} else if u, ok := s.users[se.user]; !ok || u.Epoch != se.epoch {
			continue
		}
		ss = append(ss, withSeq{e, se.seq})
	}
	sort.Slice(ss, func(i, j int) bool { return ss[i].seq > ss[j].seq })
	if len(ss) > MaxSyncSessions {
		ss = ss[:MaxSyncSessions]
	}
	for _, e := range ss {
		x.Sessions = append(x.Sessions, e.SyncSession)
	}
	return x, nil
}

// MarkSent notes that the other node has taken x: its sessions are no longer ones that only this node knows, and the users of this node are the pair's.
func (s *Store) MarkSent(x Sync) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range x.Sessions {
		if se, ok := s.sessions[e.Hash]; ok {
			se.pending = false
		}
	}
	if s.joined == nil || s.joined.Own {
		s.setJoined(Joined{})
	}
}

// ParseSync reads a document strictly: no unknown field and nothing after it.
func ParseSync(doc []byte) (Sync, error) {
	var x Sync
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&x); err != nil {
		return Sync{}, errors.New("auth: the document is not in the form it should be")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Sync{}, errors.New("auth: the document has data after it")
	}
	return x, nil
}

func hexLen(s string, min, max int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) >= min && len(b) <= max
}

// check reads a document and makes the maps it would put in place; it changes nothing. Errors say what kind of thing is wrong, never its value.
func (s *Store) checkSync(x Sync, now time.Time) (users map[string]*user, tokens map[string]*apiToken, tombs map[string]tomb, sessions []SyncSession, err error) {
	if !epochRe.MatchString(x.Inc) {
		return nil, nil, nil, nil, invalid("the document does not name its sender's run")
	}
	if x.Rev > maxRev {
		return nil, nil, nil, nil, invalid("the revision of the document is not one")
	}
	if len(x.Users) > MaxSyncUsers || len(x.Tokens) > MaxSyncTokens || len(x.Sessions) > MaxSyncSessions || len(x.Tombs) > MaxTombstones {
		return nil, nil, nil, nil, invalid("the document has more users, tokens or sessions than a pair replicates")
	}
	users, tokens, tombs = map[string]*user{}, map[string]*apiToken{}, map[string]tomb{}
	admin := false
	for i := range x.Users {
		u := x.Users[i]
		if checkName(u.Name) != nil || !u.Role.Valid() || u.Iter < MinIterations || u.Iter > MaxIterations || u.Rev == 0 || u.Rev > x.Rev || !epochRe.MatchString(u.Epoch) {
			return nil, nil, nil, nil, invalid("a user in the document is not valid")
		}
		if !hexLen(u.Salt, 16, 64) || !hexLen(u.Hash, sha512.Size, sha512.Size) {
			return nil, nil, nil, nil, invalid("the password hash of a user in the document is not valid")
		}
		if _, dup := users[u.Name]; dup {
			return nil, nil, nil, nil, invalid("a user is in the document twice")
		}
		admin = admin || u.Role == RoleAdmin
		users[u.Name] = &u
	}
	if !admin {
		return nil, nil, nil, nil, invalid("the document has no administrator")
	}
	for _, tb := range x.Tombs {
		if checkName(tb.Name) != nil || tb.Rev == 0 || tb.Rev > x.Rev {
			return nil, nil, nil, nil, invalid("a tombstone in the document is not valid")
		}
		if _, dup := tombs[tb.Name]; dup {
			return nil, nil, nil, nil, invalid("a tombstone is in the document twice")
		}
		if u, live := users[tb.Name]; live && u.Rev <= tb.Rev {
			return nil, nil, nil, nil, invalid("a deleted user is in the document")
		}
		tombs[tb.Name] = tb
	}
	ids := map[string]bool{}
	for i := range x.Tokens {
		t := x.Tokens[i]
		owner, ok := users[t.Owner]
		if !ok || !hashRe.MatchString(t.Hash) || !idRe.MatchString(t.ID) || !t.Role.Valid() || !owner.Role.Includes(t.Role) || !tokenNameRe.MatchString(t.Name) {
			return nil, nil, nil, nil, invalid("a token in the document is not valid")
		}
		if !t.Expires.After(t.Created) || t.Expires.Sub(t.Created) > MaxAPITokenTTL || t.Created.After(now.Add(5*time.Minute)) {
			return nil, nil, nil, nil, invalid("a token in the document has a lifetime that no token can have")
		}
		if _, dup := tokens[t.Hash]; dup || ids[t.ID] {
			return nil, nil, nil, nil, invalid("a token is in the document twice")
		}
		ids[t.ID] = true
		if !t.Expires.After(now) {
			continue // over: not kept
		}
		tokens[t.Hash] = &t
	}
	seen := map[string]bool{}
	for _, e := range x.Sessions {
		if !hashRe.MatchString(e.Hash) || seen[e.Hash] {
			return nil, nil, nil, nil, invalid("a session in the document is not valid")
		}
		seen[e.Hash] = true
		if e.Ext != nil {
			ext := External{Name: e.Ext.Name, Realm: e.Ext.Realm, Role: e.Ext.Role}
			if ext.check() != nil || e.User != ext.Name {
				return nil, nil, nil, nil, invalid("a single sign-on session in the document is not valid")
			}
		} else if checkName(e.User) != nil {
			return nil, nil, nil, nil, invalid("a session in the document is not valid")
		}
		sessions = append(sessions, e)
	}
	return users, tokens, tombs, sessions, nil
}

// Adopt makes the document of the active node this node's: its users, tokens and tombstones replace this node's own, and its sessions replace this node's, except
// the ones this node made and has not told the other. A document that cannot be right (no administrator, a bad record, over the caps, older than one already taken
// from the same run) is refused whole and nothing changes. The users this node had that the document has not are listed in the result, and when there is one that nobody
// deleted the store as it was is kept once in a file of its own (`.dropped`, mode 0600) before they go.
func (s *Store) Adopt(x Sync) (AdoptResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.standbyNowLocked() && s.standby != nil {
		return AdoptResult{}, ErrNotStandby // checked here under the lock: a node promoted since the request was let in keeps its own users
	}
	now := s.now()
	users, tokens, tombs, sessions, err := s.checkSync(x, now)
	if err != nil {
		return AdoptResult{}, err
	}
	if x.Inc == s.lastInc && x.Rev < s.lastRev {
		return AdoptResult{}, ErrStaleSync
	}
	res := AdoptResult{Users: len(users), Tokens: len(tokens)}
	for name := range s.users {
		if _, ok := users[name]; !ok {
			res.Dropped = append(res.Dropped, name)
			if _, deleted := tombs[name]; !deleted {
				res.SetAside++
			}
		}
	}
	sort.Strings(res.Dropped)
	before := s.users
	cur := s.document()
	next := document{Version: storeVersion, Users: []user{}, Tokens: []apiToken{}}
	for _, u := range users {
		next.Users = append(next.Users, *u)
	}
	for _, t := range tokens {
		next.Tokens = append(next.Tokens, *t)
	}
	for _, tb := range tombs {
		next.Tombstone = append(next.Tombstone, tb)
	}
	sort.Slice(next.Users, func(i, j int) bool { return next.Users[i].Name < next.Users[j].Name })
	sort.Slice(next.Tokens, func(i, j int) bool { return next.Tokens[i].ID < next.Tokens[j].ID })
	sort.Slice(next.Tombstone, func(i, j int) bool { return next.Tombstone[i].Name < next.Tombstone[j].Name })
	cur.Revision = 0
	a, _ := json.Marshal(cur)
	b, _ := json.Marshal(next)
	res.Changed = !bytes.Equal(a, b)
	if res.Changed {
		sn := s.snap()
		if res.SetAside > 0 { // a deleted user is not kept, and does not use up the one copy
			if res.Kept, err = s.keepDropped(); err != nil {
				return AdoptResult{}, err
			}
		}
		s.users, s.tokens, s.tombs = users, tokens, tombs
		if x.Rev > s.rev {
			s.rev = x.Rev
		}
		if err := s.save(); err != nil {
			s.restore(sn)
			if res.Kept {
				_ = os.Remove(s.path + ".dropped") // nothing was set aside: the next try makes it again
			}
			return AdoptResult{}, err
		}
	} else if x.Rev > s.rev {
		s.rev = x.Rev
	}
	s.noteJoined(before, res)
	// sessions: the document's, those made here since this node last told the other, and none that were ended here
	kept := map[string]*session{}
	for h, se := range s.sessions {
		if !se.pending {
			continue
		}
		if se.ext == nil {
			if u, ok := s.users[se.user]; !ok || u.Epoch != se.epoch {
				continue
			}
		}
		kept[h] = se
	}
	s.pruneRevoked()
	old := s.sessions
	s.sessions = kept
	for i := len(sessions) - 1; i >= 0; i-- { // the document lists the newest first
		e := sessions[i]
		if _, ok := kept[e.Hash]; ok {
			continue
		}
		if _, ended := s.revoked[e.Hash]; ended || !e.Expires.After(now) {
			continue
		}
		se := &session{user: e.User, expires: minTime(e.Expires, s.wall().Add(SessionTTL))}
		if e.Ext != nil {
			se.ext = &External{Name: e.Ext.Name, Realm: e.Ext.Realm, Role: e.Ext.Role}
		} else {
			u, ok := s.users[e.User]
			if !ok || u.Epoch != e.Epoch {
				continue // a session of the old state of a user
			}
			se.epoch = e.Epoch
		}
		if prev, ok := old[e.Hash]; ok {
			se.seq = prev.seq
		} else {
			s.nextSeq++
			se.seq = s.nextSeq
		}
		s.sessions[e.Hash] = se
	}
	res.Sessions = len(s.sessions)
	s.lastInc, s.lastRev = x.Inc, x.Rev
	return res, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// keepDropped writes the store as it is now to a file of its own, once, so that users set aside by the first sync of a pair can be read by the operator who needs
// them (mode 0600 in the store's own folder, like the store). It says whether it wrote it. The caller holds s.mu.
func (s *Store) keepDropped() (bool, error) {
	b, err := json.MarshalIndent(s.document(), "", "  ")
	if err != nil {
		return false, fmt.Errorf("auth: %w", err)
	}
	f, err := os.OpenFile(s.path+".dropped", os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the service's own directory
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("auth: the users this node had could not be kept before they are replaced: %w", err)
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(s.path + ".dropped")
		return false, fmt.Errorf("auth: the users this node had could not be kept before they are replaced: %w", err)
	}
	return true, nil
}
