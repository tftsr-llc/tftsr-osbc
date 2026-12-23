// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Lockout, token and storage bounds.
//
// A login attempt is counted when it starts, not when it fails, so attempts made in parallel cannot all pass before the first failure is
// noted. Three counters apply to every attempt: MaxFailures per user name and source address together (so a stranger failing from
// their own address does not lock the real user out), MaxSourceFailures per source address, and MaxNameFailures per user name from all
// sources (a distributed guess). The attempt that reaches a limit still runs; the next ones, for LockDuration from then on, are refused
// without a check, and attempts made during a lock do not extend it. A successful login by the right user from a source clears that
// name-and-source count. Counts are kept in memory: restarting the service lifts every lock, which is the break-glass for a locked
// administrator (the host's operator can restart it; nobody on the network can).
const (
	MaxFailures       = 5
	MaxSourceFailures = 20
	MaxNameFailures   = 100
	LockDuration      = 15 * time.Minute

	SessionTTL         = time.Hour
	MaxAPITokenTTL     = 365 * 24 * time.Hour
	MaxSessionsPerUser = 20
	MaxTokensPerUser   = 50
	maxSessions        = 10000
	maxTrackers        = 50000
	maxKey             = 64
	maxTokenLen        = 128
	maxConcurrentHash  = 8 // password derivations at once: more wait, so a flood cannot take every CPU
	// MaxConcurrentPerSource is how many logins or password changes from one address may run at once; one more is refused, so one
	// account cannot keep every hashing slot busy.
	MaxConcurrentPerSource = 4
	// MaxAttemptsPerMinute is how many logins or password changes, whatever their outcome, one address may start in a minute.
	MaxAttemptsPerMinute = 60

	sessionPrefix = "s_"
	apiPrefix     = "osbc_"
	storeVersion  = 1
)

var tokenNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Principal is who a request is.
type Principal struct {
	Name       string
	Role       Role
	Kind       string // "session", "api" or "system"
	TokenID    string // the API token's id, empty for a session
	MustChange bool   // the user has to change the password before anything else
	Realm      string // "" for a local user, "oidc" or "ldap" for a user who signed in through single sign-on (docs/SSO.md)
}

// System is the principal of the installer and of the commands run on the host by its operator (the first administrator, a reset of a
// forgotten password): whoever can run them already owns the machine.
var System = Principal{Name: "system", Role: RoleAdmin, Kind: "system"}

// UserInfo is what a listing shows of a user: nothing secret.
type UserInfo struct {
	Name            string    `json:"name"`
	Role            Role      `json:"role"`
	MustChange      bool      `json:"must_change_password"`
	Created         time.Time `json:"created"`
	PasswordChanged time.Time `json:"password_changed"`
}

// TokenInfo is what a listing shows of an API token: never the token.
type TokenInfo struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Owner   string    `json:"owner"`
	Role    Role      `json:"role"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

type user struct {
	Name       string    `json:"name"`
	Role       Role      `json:"role"`
	Salt       string    `json:"salt"`
	Hash       string    `json:"hash"`
	Iter       int       `json:"iter"`
	MustChange bool      `json:"must_change"`
	Created    time.Time `json:"created"`
	Changed    time.Time `json:"changed"`
	// Rev is the revision of the store at the last change of this user; Epoch changes whenever the user's sessions must end (a new password, a new
	// user of the same name): a session holds the epoch it was made under and is good only while it is the user's. Both are replicated (sync.go).
	Rev   uint64 `json:"rev,omitempty"`
	Epoch string `json:"epoch,omitempty"`
}

type apiToken struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Owner   string    `json:"owner"`
	Role    Role      `json:"role"`
	Hash    string    `json:"hash"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

type document struct {
	Version   int        `json:"version"`
	Revision  uint64     `json:"revision,omitempty"`
	Users     []user     `json:"users"`
	Tokens    []apiToken `json:"tokens"`
	Tombstone []tomb     `json:"tombstones,omitempty"`
}

type session struct {
	user    string
	seq     uint64 // the order sessions were started in
	expires time.Time
	ext     *External // set for a user of single sign-on, who is not in the user store
	epoch   string    // the epoch of the user's record when the session was made (local users)
	pending bool      // made here and not yet told to the other node of the pair (sync.go)
}

// tracker counts the attempts of one key inside the window and holds its lock.
type tracker struct {
	times []time.Time
	until time.Time
}

// Store holds the users, the API tokens (on disk) and the sessions (in memory only).
type Store struct {
	mu       sync.Mutex
	path     string
	lock     *os.File
	iter     int
	now      func() time.Time
	users    map[string]*user
	tokens   map[string]*apiToken // by the SHA-256 of the token
	sessions map[string]*session  // by the SHA-256 of the token
	nextSeq  uint64
	byPair   map[string]*tracker // user name and source
	bySource map[string]*tracker
	byName   map[string]*tracker
	maxTrack int
	running  map[string]int // logins and changes in progress, by source
	rate     map[string][]time.Time
	dummy    user
	sem      chan struct{}
	extSem   chan struct{} // slots for checks made by a provider (LDAP)
	checks   atomic.Int64
	external map[string]*ExternalInfo // the users of single sign-on seen since the service started, by name

	// replication of the users, tokens and sessions to the other node of a pair (sync.go)
	rev     uint64          // revision of the users and tokens: every change takes the next number
	tombs   map[string]tomb // users that were deleted, by name
	standby func() bool     // says whether this node is the standby: changes of users and tokens are the active node's
	incarn  string          // names this run of the store in what it sends
	lastInc string          // the incarnation of the last document taken and its revision
	lastRev uint64
	revoked map[string]time.Time // sessions ended here that the active node may still list, until they would have expired
	joined  *Joined              // whose the users are and what the pair did to this node's own; nil when not known

	sshKeys []SSHKey // the SSH keys of the users (sshkeys.go), those of users that are gone too
	sshRev  uint64

	// beforeVerified runs between the password check and the final step of a login (tests change the password there).
	beforeVerified func()
}

// NewStore opens (creating it when it does not exist) the store at path, with the standard hashing cost. One process owns the store at a
// time: a second NewStore on the same path fails until the first one is closed.
func NewStore(path string) (*Store, error) { return open(path, DefaultIterations) }

// NewStoreCost is NewStore with another hashing cost (MinIterations to MaxIterations). Production uses NewStore; tests use a low cost so
// that hundreds of logins do not take minutes.
func NewStoreCost(path string, iterations int) (*Store, error) { return open(path, iterations) }

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

func open(path string, iter int) (*Store, error) {
	if iter < MinIterations || iter > MaxIterations {
		return nil, errors.New("auth: the hashing cost is out of range")
	}
	s := &Store{path: path, iter: iter, now: time.Now,
		users: map[string]*user{}, tokens: map[string]*apiToken{}, sessions: map[string]*session{},
		byPair: map[string]*tracker{}, bySource: map[string]*tracker{}, byName: map[string]*tracker{},
		external: map[string]*ExternalInfo{}, tombs: map[string]tomb{}, revoked: map[string]time.Time{}, running: map[string]int{}, rate: map[string][]time.Time{}, maxTrack: maxTrackers, sem: make(chan struct{}, maxConcurrentHash), extSem: make(chan struct{}, 4)}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 || !ownedByUs(fi) {
		return nil, fmt.Errorf("auth: %s must be a real directory, owned by the service and closed to others (mode 0700)", dir)
	}
	lk, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the service's own directory
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	if err := syscall.Flock(int(lk.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits an int
		_ = lk.Close()
		return nil, fmt.Errorf("auth: another process owns the store: %w", err)
	}
	s.lock = lk
	fail := func(err error) (*Store, error) {
		_ = s.Close()
		return nil, err
	}
	if s.dummy, err = s.newHash("a dummy password for names that do not exist"); err != nil {
		return fail(err)
	}
	s.joined = readJoined(path)
	s.loadSSHKeys()
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the service's own directory
	if errors.Is(err, os.ErrNotExist) {
		s.setJoined(Joined{Own: true}) // a new store: what is made here is this node's own
		return s, nil
	}
	if err != nil {
		return fail(fmt.Errorf("auth: the store: %w (a link is refused)", err))
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat() // the checks are made on the file that was opened
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ownedByUs(fi) {
		return fail(fmt.Errorf("auth: %s must be a regular file, owned by the service and closed to others (mode 0600)", path))
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return fail(fmt.Errorf("auth: %w", err))
	}
	if err := s.load(b); err != nil {
		return fail(err)
	}
	return s, nil
}

// Close releases the store: another process may then open it.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

// wall is the time as the wall clock shows it, with no monotonic reading: what is kept in the store or compared with the file after a
// restart (a user's dates, a token's or a session's end) must mean the same to a process that slept through a suspend and to one that has
// just started. The windows of locks, rates and budgets keep the monotonic reading.
func (s *Store) wall() time.Time { return s.now().Round(0) }

// Checks is how many password derivations logins and password changes have made (tests and the status page use it).
func (s *Store) Checks() int { return int(s.checks.Load()) }

func (s *Store) load(b []byte) error {
	var doc document
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("auth: the store is not valid: %w", err)
	}
	if dec.More() {
		return errors.New("auth: the store has trailing data")
	}
	if doc.Version != storeVersion {
		return fmt.Errorf("auth: the store is version %d, this build reads %d", doc.Version, storeVersion)
	}
	for i := range doc.Users {
		u := doc.Users[i]
		if err := checkName(u.Name); err != nil || !u.Role.Valid() || u.Iter < MinIterations || u.Iter > MaxIterations {
			return fmt.Errorf("auth: user %q in the store is not valid", u.Name)
		}
		salt, e1 := hex.DecodeString(u.Salt)
		hash, e2 := hex.DecodeString(u.Hash)
		if e1 != nil || e2 != nil || len(salt) < 16 || len(hash) != sha512.Size {
			return fmt.Errorf("auth: the password hash of user %q in the store is not valid", u.Name)
		}
		if _, dup := s.users[u.Name]; dup {
			return fmt.Errorf("auth: user %q is in the store twice", u.Name)
		}
		if u.Epoch == "" { // a store of before the replication: its users get a revision and an epoch now
			e, err := newEpoch()
			if err != nil {
				return err
			}
			u.Epoch = e
		} else if !epochRe.MatchString(u.Epoch) {
			return fmt.Errorf("auth: the epoch of user %q in the store is not valid", u.Name)
		}
		s.users[u.Name] = &u
	}
	s.rev = doc.Revision
	for i := range doc.Users {
		if u := s.users[doc.Users[i].Name]; u.Rev == 0 {
			s.rev++
			u.Rev = s.rev
		}
	}
	for _, tb := range doc.Tombstone {
		if err := checkName(tb.Name); err != nil || tb.Rev == 0 {
			return fmt.Errorf("auth: a tombstone in the store is not valid")
		}
		s.tombs[tb.Name] = tb
	}
	ids := map[string]bool{}
	for i := range doc.Tokens {
		t := doc.Tokens[i]
		owner, ok := s.users[t.Owner]
		h, err := hex.DecodeString(t.Hash)
		if !ok || err != nil || len(h) != sha256.Size || !t.Role.Valid() || !owner.Role.Includes(t.Role) || !tokenNameRe.MatchString(t.Name) || t.ID == "" {
			return fmt.Errorf("auth: API token %q in the store is not valid", t.ID)
		}
		if !t.Expires.After(t.Created) || t.Expires.Sub(t.Created) > MaxAPITokenTTL {
			return fmt.Errorf("auth: API token %q in the store has a lifetime that no token can have", t.ID)
		}
		if _, dup := s.tokens[t.Hash]; dup || ids[t.ID] {
			return fmt.Errorf("auth: API token %q is in the store twice", t.ID)
		}
		ids[t.ID] = true
		s.tokens[t.Hash] = &t
	}
	return nil
}

// snapshot copies what a change touches, so a change that cannot be saved is undone.
type snapshot struct {
	users  map[string]user
	tokens map[string]apiToken
	tombs  map[string]tomb
	rev    uint64
}

func (s *Store) snap() snapshot {
	sn := snapshot{users: map[string]user{}, tokens: map[string]apiToken{}, tombs: map[string]tomb{}, rev: s.rev}
	for k, tb := range s.tombs {
		sn.tombs[k] = tb
	}
	for k, u := range s.users {
		sn.users[k] = *u
	}
	for k, t := range s.tokens {
		sn.tokens[k] = *t
	}
	return sn
}

func (s *Store) restore(sn snapshot) {
	s.users, s.tokens, s.tombs, s.rev = map[string]*user{}, map[string]*apiToken{}, sn.tombs, sn.rev
	for k, u := range sn.users {
		s.users[k] = &u
	}
	for k, t := range sn.tokens {
		s.tokens[k] = &t
	}
}

// change runs fn on the state and saves it; if fn fails or the save fails the state is put back. The caller holds s.mu.
func (s *Store) change(fn func() error) error {
	if s.standbyNowLocked() {
		return ErrStandby // the gate again, under the lock: a change made while the node turned into the standby would be overwritten
	}
	sn := s.snap()
	if err := fn(); err != nil {
		s.restore(sn)
		return err
	}
	s.stamp(sn)
	if err := s.save(); err != nil {
		s.restore(sn)
		return err
	}
	return nil
}

// document is what the store keeps in its file. The caller holds s.mu.
func (s *Store) document() document {
	doc := document{Version: storeVersion, Revision: s.rev, Users: []user{}, Tokens: []apiToken{}}
	for _, u := range s.users {
		doc.Users = append(doc.Users, *u)
	}
	for _, t := range s.tokens {
		doc.Tokens = append(doc.Tokens, *t)
	}
	for _, tb := range s.tombs {
		doc.Tombstone = append(doc.Tombstone, tb)
	}
	sort.Slice(doc.Users, func(i, j int) bool { return doc.Users[i].Name < doc.Users[j].Name })
	sort.Slice(doc.Tokens, func(i, j int) bool { return doc.Tokens[i].ID < doc.Tokens[j].ID })
	sort.Slice(doc.Tombstone, func(i, j int) bool { return doc.Tombstone[i].Name < doc.Tombstone[j].Name })
	return doc
}

func (s *Store) save() error {
	b, err := json.MarshalIndent(s.document(), "", "  ")
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	return writeFile(s.path, append(b, '\n'))
}

// writeFile puts b in place of the file at path (mode 0600), whole or not at all.
func writeFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".auth-*")
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	name := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auth: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auth: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auth: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	done = true
	if d, err := os.Open(dir); err == nil { //nolint:gosec // the store's own directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ---- passwords -----------------------------------------------------------------------------------

func pbkdf2Hash(pw string, iter int, saltHex string) (string, error) {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return "", err
	}
	h, err := pbkdf2.Key(sha512.New, pw, salt, iter, sha512.Size)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h), nil
}

func (s *Store) newHash(pw string) (user, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return user{}, fmt.Errorf("auth: %w", err)
	}
	sh := hex.EncodeToString(salt)
	h, err := pbkdf2Hash(pw, s.iter, sh)
	if err != nil {
		return user{}, fmt.Errorf("auth: %w", err)
	}
	return user{Salt: sh, Hash: h, Iter: s.iter}, nil
}

// matches reports whether pw is the password behind the hash in u. It always does the whole derivation.
func matches(u user, pw string) bool {
	want, err := hex.DecodeString(u.Hash)
	if err != nil || u.Iter < MinIterations || u.Iter > MaxIterations {
		return false
	}
	got, err := pbkdf2Hash(pw, u.Iter, u.Salt)
	if err != nil {
		return false
	}
	gb, _ := hex.DecodeString(got)
	return subtle.ConstantTimeCompare(gb, want) == 1
}

// derive runs a password check under the limit on how many run at once.
func (s *Store) derive(u user, pw string) bool {
	s.sem <- struct{}{}
	defer func() { <-s.sem }()
	s.checks.Add(1)
	return matches(u, pw)
}

// ---- attempts and locks --------------------------------------------------------------------------

func capKey(k string) string {
	if len(k) > maxKey {
		return k[:maxKey]
	}
	return k
}

// prune drops the attempts that left the window and the lock that ended.
func (s *Store) prune(t *tracker) {
	now := s.now()
	cut := now.Add(-LockDuration)
	i := 0
	for i < len(t.times) && !t.times[i].After(cut) {
		i++
	}
	t.times = t.times[i:]
	if !t.until.IsZero() && !now.Before(t.until) {
		t.until = time.Time{}
		t.times = nil // a lock that ended starts the count again
	}
}

func (s *Store) lockedNow(t *tracker) bool { return t != nil && s.now().Before(t.until) }

// room makes space for one more key in m by dropping trackers that hold no lock; false when every slot holds a lock (fail closed: a new
// key is then refused rather than a lock forgotten).
func (s *Store) room(m map[string]*tracker) bool {
	if len(m) < s.maxTrack {
		return true
	}
	for k, t := range m {
		s.prune(t)
		if len(t.times) == 0 && t.until.IsZero() {
			delete(m, k)
		}
	}
	for k, t := range m {
		if len(m) < s.maxTrack {
			break
		}
		if !s.lockedNow(t) {
			delete(m, k)
		}
	}
	return len(m) < s.maxTrack
}

type reservation struct {
	ts                    time.Time
	pairKey, srcKey, name string
}

type counter struct {
	m     map[string]*tracker
	key   string
	limit int
}

func (s *Store) counters(r reservation) []counter {
	return []counter{{s.byPair, r.pairKey, MaxFailures}, {s.bySource, r.srcKey, MaxSourceFailures}, {s.byName, r.name, MaxNameFailures}}
}

// reserve counts an attempt in the three trackers at once, or refuses it (ErrLocked) when any of them is locked. The caller holds s.mu.
func (s *Store) reserve(name, source string) (reservation, error) {
	name, source = strings.ToLower(capKey(name)), capKey(source)
	r := reservation{ts: s.now(), pairKey: name + "|" + source, srcKey: source, name: name}
	for _, c := range s.counters(r) {
		t := c.m[c.key]
		if t != nil {
			s.prune(t)
		}
		if s.lockedNow(t) {
			return reservation{}, ErrLocked
		}
		if t == nil && !s.room(c.m) {
			return reservation{}, ErrLocked
		}
	}
	for _, c := range s.counters(r) {
		t := c.m[c.key]
		if t == nil {
			t = &tracker{}
			c.m[c.key] = t
		}
		t.times = append(t.times, r.ts)
		if len(t.times) >= c.limit {
			t.until = r.ts.Add(LockDuration)
		}
	}
	return r, nil
}

// succeed takes a successful attempt back out: the name-and-source count starts again, and the attempt does not count toward the source
// and name limits (or toward a lock it would have been the last to cause).
func (s *Store) succeed(r reservation) {
	delete(s.byPair, r.pairKey)
	for _, c := range s.counters(r)[1:] {
		t := c.m[c.key]
		if t == nil {
			continue
		}
		for i := len(t.times) - 1; i >= 0; i-- {
			if t.times[i].Equal(r.ts) {
				t.times = append(t.times[:i], t.times[i+1:]...)
				break
			}
		}
		if len(t.times) < c.limit && t.until.Equal(r.ts.Add(LockDuration)) {
			t.until = time.Time{}
		}
		if len(t.times) == 0 && t.until.IsZero() {
			delete(c.m, c.key)
		}
	}
}

// begin counts a login or password change in progress from a source; the caller holds s.mu and calls the returned function (without
// s.mu) when it ends.
func (s *Store) begin(source string) (func(), error) {
	key := capKey(source)
	if s.running[key] >= MaxConcurrentPerSource {
		return nil, ErrBusy
	}
	now := s.now()
	recent := s.rate[key][:0]
	for _, t := range s.rate[key] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= MaxAttemptsPerMinute {
		s.rate[key] = recent
		return nil, ErrRateLimited
	}
	if _, known := s.rate[key]; !known && len(s.rate) >= s.maxTrack {
		for k, ts := range s.rate { // make room: drop the addresses that have been quiet for a minute
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Minute {
				delete(s.rate, k)
			}
		}
		if len(s.rate) >= s.maxTrack {
			return nil, ErrRateLimited
		}
	}
	s.rate[key] = append(recent, now)
	s.running[key]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.running[key]--; s.running[key] <= 0 {
			delete(s.running, key)
		}
	}, nil
}

// ---- login ---------------------------------------------------------------------------------------

// Login checks a user name and password from a source address (the real client address, without a port). A wrong password and an
// unknown name give the same error and take about the same time; while too many logins have failed it gives ErrLocked without checking.
func (s *Store) Login(name, password, source string) (Principal, error) {
	p, _, err := s.login(name, password, source, false)
	return p, err
}

// LoginSession is Login that also starts the session, in the same step: a password changed while the check ran gives no session.
func (s *Store) LoginSession(name, password, source string) (Principal, string, error) {
	return s.login(name, password, source, true)
}

func (s *Store) login(name, password, source string, wantSession bool) (Principal, string, error) {
	s.mu.Lock()
	end, err := s.begin(source)
	if err != nil {
		s.mu.Unlock()
		return Principal{}, "", err
	}
	defer end()
	res, err := s.reserve(name, source)
	if err != nil {
		s.mu.Unlock()
		return Principal{}, "", err
	}
	u, ok := s.users[name]
	cand := s.dummy
	if ok {
		cand = *u
	}
	iter := s.iter
	s.mu.Unlock()

	good := s.derive(cand, password) && ok
	var upgraded user
	if good && cand.Iter != iter {
		if upgraded, err = s.newHash(password); err != nil {
			return Principal{}, "", err
		}
	}
	if s.beforeVerified != nil {
		s.beforeVerified()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, still := s.users[name]
	if !good || !still || cur.Hash != cand.Hash || cur.Salt != cand.Salt {
		return Principal{}, "", ErrInvalidCredentials
	}
	s.succeed(res)
	if upgraded.Hash != "" && !s.standbyNowLocked() { // the standby's users are the active node's: a hash is remade there
		_ = s.change(func() error { // a failed save leaves the old hash, which still works
			cur.Salt, cur.Hash, cur.Iter = upgraded.Salt, upgraded.Hash, upgraded.Iter
			return nil
		})
	}
	p := Principal{Name: cur.Name, Role: cur.Role, Kind: "session", MustChange: cur.MustChange}
	if !wantSession {
		return p, "", nil
	}
	tok, err := s.startSession(cur.Name, nil)
	if err != nil {
		return Principal{}, "", err
	}
	return p, tok, nil
}

// ---- users ---------------------------------------------------------------------------------------

func infoOf(u *user) UserInfo {
	return UserInfo{Name: u.Name, Role: u.Role, MustChange: u.MustChange, Created: u.Created, PasswordChanged: u.Changed}
}

// requireManage refuses a principal that may not manage users: it needs users.manage and must not be in the middle of a forced password
// change.
func requireManage(actor Principal) error {
	if actor.MustChange || !actor.Role.Has(PermUsersManage) {
		return ErrForbidden
	}
	return nil
}

// CreateUser adds a user who must change the password at the first login. The actor must manage users and hold the role it hands out.
func (s *Store) CreateUser(actor Principal, name string, role Role, password string) error {
	if err := s.refuseOnStandby(); err != nil {
		return err
	}
	if err := requireManage(actor); err != nil {
		return err
	}
	if err := checkName(name); err != nil {
		return err
	}
	if !role.Valid() {
		return invalid("unknown role %q", role)
	}
	if !actor.Role.Includes(role) {
		return ErrRoleTooHigh
	}
	if err := CheckPassword(name, password); err != nil {
		return err
	}
	h, err := s.newHash(password)
	if err != nil {
		return err
	}
	if h.Epoch, err = newEpoch(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(func() error {
		if _, ok := s.users[name]; ok {
			return ErrExists
		}
		if len(s.users) >= MaxSyncUsers {
			return invalid("there are at most %d users", MaxSyncUsers)
		}
		now := s.wall()
		h.Name, h.Role, h.MustChange, h.Created, h.Changed = name, role, true, now, now
		s.users[name] = &h
		return nil
	})
}

// dropAPITokens removes a user's API tokens: a changed or reset password may mean the old one was known to someone else, and a token
// they issued with it must not outlive it.
func (s *Store) dropAPITokens(name string) {
	for h, t := range s.tokens {
		if t.Owner == name {
			delete(s.tokens, h)
		}
	}
}

// ChangePassword sets a new password after checking the old one from a source address (a wrong old password counts toward the
// lockout like a failed login), clears the must-change flag, and ends the user's sessions and API tokens.
func (s *Store) ChangePassword(name, oldPassword, newPassword, source string) (UserInfo, error) {
	if err := s.refuseOnStandby(); err != nil {
		return UserInfo{}, err
	}
	s.mu.Lock()
	end, err := s.begin(source)
	if err != nil {
		s.mu.Unlock()
		return UserInfo{}, err
	}
	defer end()
	res, err := s.reserve(name, source)
	if err != nil {
		s.mu.Unlock()
		return UserInfo{}, err
	}
	u, ok := s.users[name]
	cand := s.dummy
	if ok {
		cand = *u
	}
	s.mu.Unlock()

	good := s.derive(cand, oldPassword) && ok
	var h user
	epoch, err := newEpoch()
	if err != nil {
		return UserInfo{}, err
	}
	if good {
		// the old password was right: a new one that is refused is not a failed login, so it does not count toward a lock
		refuse := func(err error) (UserInfo, error) {
			s.mu.Lock()
			s.succeed(res)
			s.mu.Unlock()
			return UserInfo{}, err
		}
		if oldPassword == newPassword {
			return refuse(invalid("the new password must differ from the old one"))
		}
		if err := CheckPassword(name, newPassword); err != nil {
			return refuse(err)
		}
		if h, err = s.newHash(newPassword); err != nil {
			return refuse(err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, still := s.users[name]
	if !good || !still || cur.Hash != cand.Hash || cur.Salt != cand.Salt {
		return UserInfo{}, ErrInvalidCredentials
	}
	var info UserInfo
	err = s.change(func() error {
		cur.Salt, cur.Hash, cur.Iter, cur.MustChange, cur.Changed, cur.Epoch = h.Salt, h.Hash, h.Iter, false, s.wall(), epoch
		s.dropAPITokens(name)
		info = infoOf(cur)
		return nil
	})
	if err != nil {
		return UserInfo{}, err
	}
	s.succeed(res)
	s.endSessions(name)
	return info, nil
}

// manageTarget finds the user an administrative call is about and checks the actor holds at least that user's role.
func (s *Store) manageTarget(actor Principal, name string) (*user, error) {
	if err := requireManage(actor); err != nil {
		return nil, err
	}
	u, ok := s.users[name]
	if !ok {
		return nil, ErrNotFound
	}
	if !actor.Role.Includes(u.Role) {
		return nil, ErrRoleTooHigh
	}
	return u, nil
}

// ResetPassword sets a password for a user who forgot theirs: they must change it at the next login, their sessions and API tokens end
// and the locks on the name are lifted.
func (s *Store) ResetPassword(actor Principal, name, newPassword string) error {
	if err := s.refuseOnStandby(); err != nil {
		return err
	}
	if err := requireManage(actor); err != nil {
		return err
	}
	if err := CheckPassword(name, newPassword); err != nil {
		return err
	}
	h, err := s.newHash(newPassword)
	if err != nil {
		return err
	}
	epoch, err := newEpoch()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.change(func() error {
		cur, err := s.manageTarget(actor, name)
		if err != nil {
			return err
		}
		cur.Salt, cur.Hash, cur.Iter, cur.MustChange, cur.Changed, cur.Epoch = h.Salt, h.Hash, h.Iter, true, s.wall(), epoch
		s.dropAPITokens(name)
		return nil
	})
	if err != nil {
		return err
	}
	s.dropSSHKeys(name)
	key := strings.ToLower(capKey(name))
	delete(s.byName, key)
	for k := range s.byPair {
		if strings.HasPrefix(k, key+"|") {
			delete(s.byPair, k)
		}
	}
	s.endSessions(name)
	return nil
}

func (s *Store) admins() int {
	n := 0
	for _, u := range s.users {
		if u.Role == RoleAdmin {
			n++
		}
	}
	return n
}

// SetRole changes a user's role. The actor must hold both the user's present role and the new one; the last administrator cannot be
// demoted; the API tokens the new role no longer includes end.
func (s *Store) SetRole(actor Principal, name string, role Role) error {
	if err := s.refuseOnStandby(); err != nil {
		return err
	}
	if !role.Valid() {
		return invalid("unknown role %q", role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(func() error {
		u, err := s.manageTarget(actor, name)
		if err != nil {
			return err
		}
		if !actor.Role.Includes(role) {
			return ErrRoleTooHigh
		}
		if u.Role == RoleAdmin && role != RoleAdmin && s.admins() == 1 {
			return ErrLastAdmin
		}
		u.Role = role
		for h, t := range s.tokens {
			if t.Owner == name && !role.Includes(t.Role) {
				delete(s.tokens, h)
			}
		}
		return nil
	})
}

// DeleteUser removes a user with their tokens and sessions. The actor must hold the user's role; the last administrator stays.
func (s *Store) DeleteUser(actor Principal, name string) error {
	if err := s.refuseOnStandby(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.change(func() error {
		u, err := s.manageTarget(actor, name)
		if err != nil {
			return err
		}
		if u.Role == RoleAdmin && s.admins() == 1 {
			return ErrLastAdmin
		}
		delete(s.users, name)
		s.dropAPITokens(name)
		return nil
	})
	if err != nil {
		return err
	}
	s.endSessions(name)
	return nil
}

// Users lists the users by name.
func (s *Store) Users(actor Principal) ([]UserInfo, error) {
	if err := requireManage(actor); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]UserInfo, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, infoOf(u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ---- tokens --------------------------------------------------------------------------------------

func newToken(prefix string) (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("auth: %w", err)
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(raw)
	return token, hashToken(token), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// endSessions ends every session of a user. The caller holds s.mu.
func (s *Store) endSessions(name string) {
	for h, se := range s.sessions {
		if se.user == name {
			delete(s.sessions, h)
		}
	}
}

// IssueSession starts a session for a user who has just authenticated and returns its token (shown to the client once). Prefer
// LoginSession, which does both in one step.
func (s *Store) IssueSession(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startSession(name, nil)
}

func (s *Store) startSession(name string, ext *External) (string, error) {
	tok, h, err := newToken(sessionPrefix)
	if err != nil {
		return "", err
	}
	u, ok := s.users[name]
	if !ok && ext == nil {
		return "", ErrNotFound
	}
	epoch := ""
	if u != nil && ext == nil {
		epoch = u.Epoch
	}
	now := s.now()
	for k, se := range s.sessions {
		if !se.expires.After(now) {
			delete(s.sessions, k)
		}
	}
	dropOldest := func(match func(*session) bool) {
		var oldestK string
		var oldest *session
		for k, se := range s.sessions {
			if match(se) && (oldest == nil || se.seq < oldest.seq) {
				oldestK, oldest = k, se
			}
		}
		if oldest != nil {
			delete(s.sessions, oldestK)
		}
	}
	for {
		n := 0
		for _, se := range s.sessions {
			if se.user == name {
				n++
			}
		}
		if n < MaxSessionsPerUser {
			break
		}
		dropOldest(func(se *session) bool { return se.user == name })
	}
	for len(s.sessions) >= maxSessions {
		dropOldest(func(*session) bool { return true })
	}
	s.nextSeq++
	s.sessions[h] = &session{user: name, seq: s.nextSeq, expires: s.wall().Add(SessionTTL), ext: ext, epoch: epoch, pending: true}
	return tok, nil
}

// Logout ends a session. A token that is not (or no longer) a session is not an error.
func (s *Store) Logout(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := hashToken(token)
	if se, ok := s.sessions[h]; ok {
		s.revoked[h] = se.expires // a session of the active node that ends here must not come back with its next document
		s.pruneRevoked()
	}
	delete(s.sessions, h)
	return nil
}

// IssueAPIToken makes a long-lived token for automation, owned by a user, with a role no higher than the actor's or the owner's and a
// lifetime of at most MaxAPITokenTTL. The token is returned once; only its hash is kept. Expired tokens are dropped first.
func (s *Store) IssueAPIToken(actor Principal, owner, name string, role Role, ttl time.Duration) (string, TokenInfo, error) {
	if err := s.refuseOnStandby(); err != nil {
		return "", TokenInfo{}, err
	}
	if err := requireManage(actor); err != nil {
		return "", TokenInfo{}, err
	}
	if !tokenNameRe.MatchString(name) {
		return "", TokenInfo{}, invalid("a token name is 1 to 64 letters, digits, '.', '_' and '-'")
	}
	if !role.Valid() {
		return "", TokenInfo{}, invalid("unknown role %q", role)
	}
	if !actor.Role.Includes(role) {
		return "", TokenInfo{}, ErrRoleTooHigh
	}
	if ttl <= 0 || ttl > MaxAPITokenTTL {
		return "", TokenInfo{}, invalid("a token lives for more than zero and at most %s", MaxAPITokenTTL)
	}
	tok, h, err := newToken(apiPrefix)
	if err != nil {
		return "", TokenInfo{}, err
	}
	idRaw := make([]byte, 8)
	if _, err := rand.Read(idRaw); err != nil {
		return "", TokenInfo{}, fmt.Errorf("auth: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var info TokenInfo
	err = s.change(func() error {
		u, ok := s.users[owner]
		if !ok {
			return ErrNotFound
		}
		if !u.Role.Includes(role) {
			return ErrRoleTooHigh
		}
		now := s.wall()
		n := 0
		for k, t := range s.tokens {
			switch {
			case !t.Expires.After(now):
				delete(s.tokens, k)
			case t.Owner == owner:
				n++
			}
		}
		if n >= MaxTokensPerUser {
			return invalid("a user has at most %d API tokens", MaxTokensPerUser)
		}
		if len(s.tokens) >= MaxSyncTokens {
			return invalid("there are at most %d API tokens", MaxSyncTokens)
		}
		t := &apiToken{ID: hex.EncodeToString(idRaw), Name: name, Owner: owner, Role: role, Hash: h, Created: now, Expires: now.Add(ttl)}
		s.tokens[h] = t
		info = tokenInfo(t)
		return nil
	})
	if err != nil {
		return "", TokenInfo{}, err
	}
	return tok, info, nil
}

func tokenInfo(t *apiToken) TokenInfo {
	return TokenInfo{ID: t.ID, Name: t.Name, Owner: t.Owner, Role: t.Role, Created: t.Created, Expires: t.Expires}
}

// Tokens lists the unexpired API tokens of an owner (all of them when owner is empty), by id.
func (s *Store) Tokens(actor Principal, owner string) ([]TokenInfo, error) {
	if err := requireManage(actor); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := []TokenInfo{}
	for _, t := range s.tokens {
		if (owner == "" || t.Owner == owner) && t.Expires.After(now) {
			out = append(out, tokenInfo(t))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// RevokeToken ends an API token by its id (every token that has it).
func (s *Store) RevokeToken(actor Principal, id string) error {
	if err := s.refuseOnStandby(); err != nil {
		return err
	}
	if err := requireManage(actor); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(func() error {
		found := false
		for h, t := range s.tokens {
			if t.ID == id {
				delete(s.tokens, h)
				found = true
			}
		}
		if !found {
			return ErrNotFound
		}
		return nil
	})
}

// Authenticate resolves a bearer token (a session's or an API token) to the principal, or ErrInvalidToken. A token of a user who must
// change the password is refused.
func (s *Store) Authenticate(token string) (Principal, error) {
	if len(token) < len(sessionPrefix)+20 || len(token) > maxTokenLen {
		return Principal{}, ErrInvalidToken
	}
	h := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	switch {
	case strings.HasPrefix(token, sessionPrefix):
		se, ok := s.sessions[h]
		if !ok {
			return Principal{}, ErrInvalidToken
		}
		if !se.expires.After(now) {
			delete(s.sessions, h)
			return Principal{}, ErrInvalidToken
		}
		if se.ext != nil {
			return Principal{Name: se.ext.Name, Role: se.ext.Role, Kind: "session", Realm: se.ext.Realm}, nil
		}
		u, ok := s.users[se.user]
		if !ok || u.Epoch != se.epoch { // the user is gone, or has another password or is another user of the same name
			delete(s.sessions, h)
			return Principal{}, ErrInvalidToken
		}
		return Principal{Name: u.Name, Role: u.Role, Kind: "session", MustChange: u.MustChange}, nil
	case strings.HasPrefix(token, apiPrefix):
		t, ok := s.tokens[h]
		if !ok || !t.Expires.After(now) {
			return Principal{}, ErrInvalidToken
		}
		u, ok := s.users[t.Owner]
		if !ok || u.MustChange || !u.Role.Includes(t.Role) {
			return Principal{}, ErrInvalidToken
		}
		return Principal{Name: u.Name, Role: t.Role, Kind: "api", TokenID: t.ID}, nil
	}
	return Principal{}, ErrInvalidToken
}
