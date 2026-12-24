// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/sshkey"
)

// The SSH public keys of the local users (docs/CONSOLE.md, "A user's own login"). With a key a person logs in to the console of the SBC as themselves, with their role.
//
// The keys are in a file beside the store and not in it: an older release refuses a store with a field it does not know, and would then have no users at all after a rollback.
// A key belongs to one user of the store as they were made (their name and the time they were created): a key whose user is gone, or was made again under the same name, opens
// nothing. Users of single sign-on have no keys: their account ends elsewhere, and this node would not know.
const (
	// MaxSSHKeys is how many keys a user has at most.
	MaxSSHKeys     = 5
	maxSSHKeyFile  = 16 << 20
	sshKeysVersion = 1
)

// ErrKeyTaken is the answer to a key that is there already, of whoever it is: a key names one person.
var ErrKeyTaken = errors.New("auth: this SSH key is in use already: a key belongs to one user")

var sshKeyNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 @._+-]{0,63}$`)

// SSHKey is a key of a user.
type SSHKey struct {
	User        string    `json:"user"`
	UserCreated time.Time `json:"user_created"`
	Name        string    `json:"name"`
	Key         string    `json:"key"` // type and base64, as internal/sshkey writes it
	Fingerprint string    `json:"fingerprint"`
	Added       time.Time `json:"added"`
	By          string    `json:"by"`
}

type sshKeyFile struct {
	Version int      `json:"version"`
	Rev     uint64   `json:"rev"`
	Keys    []SSHKey `json:"keys"`
}

// SSHKeysPath is the file of the keys of the store at path.
func SSHKeysPath(path string) string { return path + ".sshkeys" }

func parseSSHKeys(b []byte) (sshKeyFile, error) {
	var f sshKeyFile
	bad := errors.New("auth: the file of the SSH keys is not valid")
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil || f.Version != sshKeysVersion {
		return sshKeyFile{}, bad
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return sshKeyFile{}, bad
	}
	if err := checkSSHKeys(f.Keys); err != nil {
		return sshKeyFile{}, err
	}
	return f, nil
}

func checkSSHKeys(keys []SSHKey) error {
	seen, n := map[string]bool{}, map[string]int{}
	if len(keys) > MaxSyncUsers*MaxSSHKeys {
		return invalid("there are more SSH keys than users can have")
	}
	for _, k := range keys {
		p, err := sshkey.Parse(k.Key)
		if err != nil || p.Line() != k.Key || p.Fingerprint() != k.Fingerprint || checkName(k.User) != nil || !sshKeyNameRe.MatchString(k.Name) || k.UserCreated.IsZero() || len(k.By) > 64 {
			return invalid("an SSH key is not valid")
		}
		n[k.User]++
		if seen[k.Fingerprint] || n[k.User] > MaxSSHKeys {
			return invalid("an SSH key is there twice, or a user has too many")
		}
		seen[k.Fingerprint] = true
	}
	return nil
}

func readOwned(path string, owner int, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a file of the service
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 || int(st.Uid) != owner || fi.Size() > limit {
		return nil, fmt.Errorf("auth: %s is not a file of the management service", path)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// loadSSHKeys reads the file into the store. A file that cannot be read gives no keys and never keeps the store from opening: nobody logs in with a key then, and the
// administrator adds them again.
func (s *Store) loadSSHKeys() {
	b, err := readOwned(SSHKeysPath(s.path), os.Geteuid(), maxSSHKeyFile)
	if err != nil {
		return
	}
	if f, err := parseSSHKeys(b); err == nil {
		s.sshKeys, s.sshRev = f.Keys, f.Rev
	}
}

// saveSSHKeys writes keys in place of those there are. The caller holds s.mu.
func (s *Store) saveSSHKeys(keys []SSHKey, rev uint64) error {
	slices.SortFunc(keys, func(a, b SSHKey) int {
		return bytes.Compare([]byte(a.User+" "+a.Fingerprint), []byte(b.User+" "+b.Fingerprint))
	})
	b, err := json.MarshalIndent(sshKeyFile{Version: sshKeysVersion, Rev: rev, Keys: keys}, "", "  ")
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if err := writeFile(SSHKeysPath(s.path), append(b, '\n')); err != nil {
		return err
	}
	s.sshKeys, s.sshRev = keys, rev
	return nil
}

// liveKeys are the keys whose user is there, as they were made. The caller holds s.mu.
func (s *Store) liveKeys() []SSHKey {
	out := make([]SSHKey, 0, len(s.sshKeys))
	for _, k := range s.sshKeys {
		if u := s.users[k.User]; u != nil && u.Created.Equal(k.UserCreated) {
			out = append(out, k)
		}
	}
	return out
}

// sshTarget is the user whose keys actor may see and change: an administrator those of the users below them, everybody their own. An API token changes no key: whoever finds
// one would get a login that outlives it.
func (s *Store) sshTarget(actor Principal, name string, change bool) (*user, error) {
	if actor.MustChange || (change && actor.Kind != "session" && actor.Kind != "system") {
		return nil, ErrForbidden
	}
	u := s.users[name]
	if actor.Name == name && actor.Realm == "" && actor.Kind == "session" && u != nil {
		return u, nil
	}
	return s.manageTarget(actor, name)
}

// AddSSHKey gives a user a key. text is one public key; name is what the lists call it (empty: the comment of the key). The API asks a user for their password again before
// it adds a key of their own.
func (s *Store) AddSSHKey(actor Principal, user, name, text string) (SSHKey, error) {
	k, err := sshkey.Parse(text)
	if err != nil {
		return SSHKey{}, &InvalidError{Msg: err.Error()}
	}
	if name == "" {
		if name = k.Comment; !sshKeyNameRe.MatchString(name) {
			name = "key"
		}
	}
	if !sshKeyNameRe.MatchString(name) {
		return SSHKey{}, invalid("the name of a key is up to 64 letters, digits, spaces and the signs @ . _ + -")
	}
	if err := s.refuseOnStandby(); err != nil {
		return SSHKey{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.standbyNowLocked() {
		return SSHKey{}, ErrStandby
	}
	u, err := s.sshTarget(actor, user, true)
	if err != nil {
		return SSHKey{}, err
	}
	keys, n := s.liveKeys(), 0
	for _, o := range keys {
		if o.Fingerprint == k.Fingerprint() {
			return SSHKey{}, ErrKeyTaken
		}
		if o.User == user {
			n++
		}
	}
	if n >= MaxSSHKeys {
		return SSHKey{}, invalid("a user has at most %d SSH keys", MaxSSHKeys)
	}
	add := SSHKey{User: user, UserCreated: u.Created, Name: name, Key: k.Line(), Fingerprint: k.Fingerprint(), Added: s.wall().UTC(), By: actor.Name}
	if err := s.saveSSHKeys(append(keys, add), s.sshRev+1); err != nil {
		return SSHKey{}, err
	}
	return add, nil
}

// RemoveSSHKey takes a key away.
func (s *Store) RemoveSSHKey(actor Principal, user, fingerprint string) (SSHKey, error) {
	if err := s.refuseOnStandby(); err != nil {
		return SSHKey{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.standbyNowLocked() {
		return SSHKey{}, ErrStandby
	}
	if _, err := s.sshTarget(actor, user, true); err != nil {
		return SSHKey{}, err
	}
	keys := s.liveKeys()
	i := slices.IndexFunc(keys, func(k SSHKey) bool { return k.User == user && k.Fingerprint == fingerprint })
	if i < 0 {
		return SSHKey{}, ErrNotFound
	}
	gone := keys[i]
	return gone, s.saveSSHKeys(slices.Delete(keys, i, i+1), s.sshRev+1)
}

// SSHKeys lists the keys of a user.
func (s *Store) SSHKeys(actor Principal, user string) ([]SSHKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.sshTarget(actor, user, false); err != nil {
		return nil, err
	}
	out := []SSHKey{}
	for _, k := range s.liveKeys() {
		if k.User == user {
			out = append(out, k)
		}
	}
	return out, nil
}

// SSHKeyCounts is how many keys each user has, for the list of the users.
func (s *Store) SSHKeyCounts(actor Principal) (map[string]int, error) {
	if err := requireManage(actor); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := map[string]int{}
	for _, k := range s.liveKeys() {
		n[k.User]++
	}
	return n, nil
}

// ConsoleUser is a user as the console of the SBC knows them.
type ConsoleUser struct {
	Name       string
	Role       Role
	MustChange bool
	Keys       []SSHKey
}

// ConsoleUsers reads the users with their keys from the files of the store, without the management service, which may be the thing that is broken. owner is the user id of the
// service: a file of anybody else is not believed. A user who has to change their password is listed, and the caller must not let them in.
func ConsoleUsers(path string, owner int) ([]ConsoleUser, error) {
	b, err := readOwned(path, owner, 64<<20)
	if err != nil {
		return nil, err
	}
	s := &Store{users: map[string]*user{}, tokens: map[string]*apiToken{}, tombs: map[string]tomb{}}
	if err := s.load(b); err != nil {
		return nil, err
	}
	b, err = readOwned(SSHKeysPath(path), owner, maxSSHKeyFile)
	if errors.Is(err, os.ErrNotExist) {
		b, err = []byte(`{"version":1,"rev":0,"keys":[]}`), nil
	}
	if err != nil {
		return nil, err
	}
	f, err := parseSSHKeys(b)
	if err != nil {
		return nil, err
	}
	s.sshKeys = f.Keys
	var out []ConsoleUser
	live := s.liveKeys()
	for _, u := range s.users {
		c := ConsoleUser{Name: u.Name, Role: u.Role, MustChange: u.MustChange}
		for _, k := range live {
			if k.User == u.Name {
				c.Keys = append(c.Keys, k)
			}
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b ConsoleUser) int { return bytes.Compare([]byte(a.Name), []byte(b.Name)) })
	return out, nil
}

// dropSSHKeys removes the keys of a user whose password an administrator reset: the account may have been in other hands. That it fails is no failure of the reset: the user
// has to change their password first, and until then no key of theirs opens anything. The caller holds s.mu.
func (s *Store) dropSSHKeys(name string) {
	keys := s.liveKeys()
	if left := slices.DeleteFunc(slices.Clone(keys), func(k SSHKey) bool { return k.User == name }); len(left) != len(keys) {
		_ = s.saveSSHKeys(left, s.sshRev+1)
	}
}

// ExportSSHKeys is what the active node of a pair tells the standby: the keys of the users there are. They go in a message of their own, so that a node of an earlier release
// refuses this one alone, and takes the users as before.
func (s *Store) ExportSSHKeys() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(sshKeyFile{Version: sshKeysVersion, Rev: s.sshRev, Keys: s.liveKeys()})
}

// AdoptSSHKeys takes the keys the active node tells. A key of a user this node does not have (yet) opens nothing.
func (s *Store) AdoptSSHKeys(doc []byte) (changed bool, err error) {
	f, err := parseSSHKeys(doc)
	if err != nil || len(doc) > maxSSHKeyFile {
		return false, errors.New("auth: the SSH keys are not in the form they should be")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.standbyNowLocked() && s.standby != nil {
		return false, ErrNotStandby // a node that was promoted since the request was let in keeps its own
	}
	if slices.EqualFunc(f.Keys, s.sshKeys, func(a, b SSHKey) bool {
		return a.User == b.User && a.Fingerprint == b.Fingerprint && a.Name == b.Name && a.UserCreated.Equal(b.UserCreated)
	}) {
		return false, nil
	}
	return true, s.saveSSHKeys(f.Keys, f.Rev)
}
