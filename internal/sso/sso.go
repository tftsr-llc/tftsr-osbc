// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// Identity is who a provider says the user is, with the role the settings give them.
type Identity struct {
	Realm      string // "oidc" or "ldap"
	Name       string // realm:user: a name no local user can have
	Role       auth.Role
	RoleSource string // what gave the role: "claim groups=admins" or "group cn=..."
}

// Provider is a sign-in the login page offers.
type Provider struct {
	ID   string `json:"id"` // "oidc" or "ldap"
	Name string `json:"name"`
}

// One-time codes: the browser comes back from the provider with a code in the address, and exchanges it (POST) for the session. It works once,
// for CodeTTL.
const (
	CodeTTL  = 60 * time.Second
	maxCodes = 1000
)

// Options say where the settings are kept, and where the files they name must be.
type Options struct {
	Path      string // the settings file, in the service's state directory
	SecretDir string // the files named by the settings (client secret, bind password, CA files) must be inside it
	Now       func() time.Time
	Logf      func(format string, args ...any)
}

type codeEntry struct {
	id      Identity
	expires time.Time
}

// Manager holds the settings and runs the logins.
type Manager struct {
	path string
	dir  string
	now  func() time.Time
	logf func(string, ...any)

	mu    sync.Mutex
	s     Settings
	oidc  *oidcClient
	codes map[string]codeEntry
}

// NewManager reads the settings (none yet means every provider is off).
func NewManager(o Options) (*Manager, error) {
	if o.Path == "" {
		return nil, errors.New("sso: the settings need a file")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if err := os.MkdirAll(filepath.Dir(o.Path), 0o700); err != nil {
		return nil, fmt.Errorf("sso: %w", err)
	}
	s, err := loadSettings(o.Path)
	if err != nil {
		return nil, fmt.Errorf("sso: %w", err)
	}
	return &Manager{path: o.Path, dir: o.SecretDir, now: o.Now, logf: o.Logf, s: s, codes: map[string]codeEntry{}}, nil
}

// Settings returns the settings (file names, never secrets).
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.s
}

// SecretDir is where the files named by the settings must be.
func (m *Manager) SecretDir() string { return m.dir }

// checkFiles reads the files of the providers that are on, so that a typo is found when the settings are saved and not at the first login.
func (m *Manager) checkFiles(s Settings) error {
	if s.OIDC.Enabled {
		if _, err := newOIDCClient(s.OIDC, m.dir, m.now); err != nil {
			return fmt.Errorf("oidc: %w", err)
		}
	}
	if s.LDAP.Enabled {
		if _, err := readSecret(m.dir, s.LDAP.BindPasswordFile); err != nil {
			return fmt.Errorf("ldap: the service account password file: %w", err)
		}
		if _, err := tlsConfig("x", s.LDAP.CAFile, m.dir); err != nil {
			return fmt.Errorf("ldap: the CA file: %w", err)
		}
	}
	return nil
}

// SetSettings validates, saves and applies new settings. Codes that were handed out are forgotten.
func (m *Manager) SetSettings(s Settings) error {
	s = s.withDefaults()
	if err := s.Validate(); err != nil {
		return &SettingsError{Msg: err.Error()}
	}
	if err := m.checkFiles(s); err != nil {
		return &SettingsError{Msg: err.Error()}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := saveSettings(m.path, s); err != nil {
		return fmt.Errorf("sso: the settings could not be saved: %w", err)
	}
	m.s = s
	if m.oidc != nil {
		m.oidc.close()
	}
	m.oidc = nil
	m.codes = map[string]codeEntry{}
	return nil
}

// SettingsError is a setting that is not acceptable (a 400, not a failure of the service).
type SettingsError struct{ Msg string }

func (e *SettingsError) Error() string { return "sso: " + e.Msg }

// Providers lists the sign-ins that are on.
func (m *Manager) Providers() []Provider {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Provider
	if m.s.OIDC.Enabled {
		out = append(out, Provider{ID: "oidc", Name: m.s.OIDC.Name})
	}
	if m.s.LDAP.Enabled {
		out = append(out, Provider{ID: "ldap", Name: m.s.LDAP.Name})
	}
	return out
}

func (m *Manager) oidcClient() (*oidcClient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.s.OIDC.Enabled {
		return nil, ErrDisabled
	}
	if m.oidc == nil {
		c, err := newOIDCClient(m.s.OIDC, m.dir, m.now)
		if err != nil {
			m.logf("sso: oidc: %v", err)
			return nil, unavailable("the OIDC settings cannot be used: %v", err)
		}
		m.oidc = c
	}
	return m.oidc, nil
}

// OIDCBegin starts a login: the address to send the browser to, and the value of the cookie that ties the login to that browser.
func (m *Manager) OIDCBegin(ctx context.Context) (authURL, binding string, err error) {
	c, err := m.oidcClient()
	if err != nil {
		return "", "", err
	}
	return c.begin(ctx)
}

// OIDCComplete finishes a login from what the provider sent the browser back with.
func (m *Manager) OIDCComplete(ctx context.Context, state, code, binding string) (Identity, error) {
	c, err := m.oidcClient()
	if err != nil {
		return Identity{}, err
	}
	return c.complete(ctx, state, code, binding)
}

// LDAPLogin checks a user name and password with the directory.
func (m *Manager) LDAPLogin(ctx context.Context, username, password string) (Identity, error) {
	s := m.Settings().LDAP
	return ldapLogin(ctx, s, m.dir, username, password)
}

// Test tries a provider without logging anyone in: "oidc" fetches the discovery document and the keys, "ldap" binds the service account.
func (m *Manager) Test(ctx context.Context, which string) error {
	switch which {
	case "oidc":
		c, err := m.oidcClient()
		if err != nil {
			return err
		}
		return c.check(ctx)
	case "ldap":
		s := m.Settings().LDAP
		if !s.Enabled {
			return ErrDisabled
		}
		return ldapCheck(ctx, s, m.dir)
	}
	return &SettingsError{Msg: "the provider is oidc or ldap"}
}

// IssueCode makes the one-time code for an identity.
func (m *Manager) IssueCode(id Identity) (string, error) {
	code, err := randomText(32)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for k, e := range m.codes {
		if !now.Before(e.expires) {
			delete(m.codes, k)
		}
	}
	for len(m.codes) >= maxCodes {
		var oldK string
		var old time.Time
		for k, e := range m.codes {
			if oldK == "" || e.expires.Before(old) {
				oldK, old = k, e.expires
			}
		}
		delete(m.codes, oldK)
	}
	m.codes[codeKey(code)] = codeEntry{id: id, expires: now.Add(CodeTTL)}
	return code, nil
}

func codeKey(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// Redeem takes a code back: the identity it was made for, once.
func (m *Manager) Redeem(code string) (Identity, bool) {
	if code == "" || len(code) > 128 {
		return Identity{}, false
	}
	k := codeKey(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.codes[k]
	delete(m.codes, k)
	if !ok || !m.now().Before(e.expires) {
		return Identity{}, false
	}
	return e.id, true
}

func (m *Manager) codeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.codes)
}
