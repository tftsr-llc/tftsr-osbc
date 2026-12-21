// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Users who sign in through a provider (OpenID Connect, LDAP: internal/sso) are not in the user store. They have a session, in memory like every
// session, with the role the provider's answer mapped; the store keeps no password for them and gives them no API token. Their names carry
// the realm ("ldap:alice"), which no local user name can (a local name has no colon), so the two kinds never meet.

// ErrExternalUnavailable is a provider that could not be asked: the attempt is not counted against the user.
var ErrExternalUnavailable = errors.New("auth: the sign-in provider could not be used")

// External is a user a provider has vouched for.
type External struct {
	Name       string // realm:user
	Realm      string // "oidc" or "ldap"
	Role       Role
	RoleSource string // what the role came from, for the users list
}

// ExternalInfo is what the users list shows of one.
type ExternalInfo struct {
	Name       string    `json:"name"`
	Realm      string    `json:"realm"`
	Role       Role      `json:"role"`
	RoleSource string    `json:"role_source"`
	LastLogin  time.Time `json:"last_login"`
}

const maxExternalKnown = 1000

var externalUserRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,58}$`)

func (e External) check() error {
	if (e.Realm != "oidc" && e.Realm != "ldap") || !strings.HasPrefix(e.Name, e.Realm+":") || !externalUserRe.MatchString(strings.TrimPrefix(e.Name, e.Realm+":")) || !e.Role.Valid() {
		return invalid("not a user of single sign-on")
	}
	if len(e.RoleSource) > 700 || strings.ContainsFunc(e.RoleSource, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return invalid("the role source is not text")
	}
	return nil
}

// StartExternal starts the session of a user a provider has vouched for (the one-time code of an OpenID Connect login was just redeemed).
func (s *Store) StartExternal(e External) (Principal, string, error) {
	if err := e.check(); err != nil {
		return Principal{}, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startExternal(e)
}

func (s *Store) startExternal(e External) (Principal, string, error) {
	tok, err := s.startSession(e.Name, &e)
	if err != nil {
		return Principal{}, "", err
	}
	now := s.wall()
	s.external[e.Name] = &ExternalInfo{Name: e.Name, Realm: e.Realm, Role: e.Role, RoleSource: e.RoleSource, LastLogin: now}
	for len(s.external) > maxExternalKnown {
		var oldK string
		var old time.Time
		for k, x := range s.external {
			if oldK == "" || x.LastLogin.Before(old) {
				oldK, old = k, x.LastLogin
			}
		}
		delete(s.external, oldK)
	}
	return Principal{Name: e.Name, Role: e.Role, Kind: "session", Realm: e.Realm}, tok, nil
}

// LoginExternal is a login whose password is checked by a provider (LDAP): verify asks it. The attempt is counted like a local one (per name and
// source, per source, per name) and refused with ErrLocked while a limit is reached, without asking; an error of verify is returned as it is
// (the caller says which means "wrong"), except ErrExternalUnavailable, which takes the attempt back.
func (s *Store) LoginExternal(name, source string, verify func() (External, error)) (Principal, string, error) {
	s.mu.Lock()
	end, err := s.begin(source)
	if err != nil {
		s.mu.Unlock()
		return Principal{}, "", err
	}
	defer end()
	res, err := s.reserve(name, source)
	s.mu.Unlock()
	if err != nil {
		return Principal{}, "", err
	}
	// provider checks have slots of their own, so a slow directory cannot hold up local (break-glass) logins; no slot free is a refusal, not a queue
	select {
	case s.extSem <- struct{}{}:
	default:
		s.mu.Lock()
		s.succeed(res)
		s.mu.Unlock()
		return Principal{}, "", ErrBusy
	}
	e, err := verify()
	<-s.extSem
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if errors.Is(err, ErrExternalUnavailable) {
			s.succeed(res)
		}
		return Principal{}, "", err
	}
	if err := e.check(); err != nil {
		return Principal{}, "", err
	}
	s.succeed(res)
	return s.startExternal(e)
}

// EndExternalSessions ends every session of single sign-on (the settings changed: who may sign in, and with which role, may have too).
func (s *Store) EndExternalSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, se := range s.sessions {
		if se.ext != nil {
			delete(s.sessions, h)
		}
	}
}

// ExternalUsers lists the users of single sign-on seen since the service started, by name.
func (s *Store) ExternalUsers(actor Principal) ([]ExternalInfo, error) {
	if err := requireManage(actor); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ExternalInfo, 0, len(s.external))
	for _, x := range s.external {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
