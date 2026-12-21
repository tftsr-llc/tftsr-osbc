// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

// Settings are what an administrator sets (docs/SSO.md). The secrets are never in them: the client secret and the service account's password are
// read from files, and the settings name the files.
type Settings struct {
	OIDC OIDCSettings `json:"oidc"`
	LDAP LDAPSettings `json:"ldap"`
}

// OIDCSettings configure the OpenID Connect login.
type OIDCSettings struct {
	Enabled bool `json:"enabled"`
	// Name is what the login button says ("Keycloak").
	Name   string `json:"name"`
	Issuer string `json:"issuer"`
	// ClientID and ClientSecretFile: the secret is the file's text. A client without a secret (a public client) is protected by PKCE alone.
	ClientID         string `json:"client_id"`
	ClientSecretFile string `json:"client_secret_file,omitempty"`
	// RedirectURL is the address the provider sends the browser back to: https, ending in /v1/sso/oidc/callback, registered at the provider.
	RedirectURL string   `json:"redirect_url"`
	Scopes      []string `json:"scopes,omitempty"`
	CAFile      string   `json:"ca_file,omitempty"`
	// UsernameClaim names the claim that is the user name (preferred_username by default; the subject when the token has none).
	UsernameClaim string `json:"username_claim,omitempty"`
	// RolesClaim names the claim that holds the groups or roles (a dotted path reaches into objects: realm_access.roles).
	RolesClaim string `json:"roles_claim"`
	// RoleMap maps a value of that claim to a role. A user with no value that maps has no access.
	RoleMap map[string]string `json:"role_map"`
}

// LDAPSettings configure the LDAP/AD login.
type LDAPSettings struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"name"`
	// URL is ldaps://host[:636], or ldap://host[:389] with StartTLS: a connection that is not encrypted is never made.
	URL      string `json:"url"`
	StartTLS bool   `json:"start_tls,omitempty"`
	CAFile   string `json:"ca_file,omitempty"`
	// BindDN and BindPasswordFile are the service account that searches for the user.
	BindDN           string `json:"bind_dn"`
	BindPasswordFile string `json:"bind_password_file"`
	UserBase         string `json:"user_base"`
	// UserFilter has {username}, which is escaped (RFC 4515) before it is put in.
	UserFilter string `json:"user_filter"`
	// UsernameAttribute is the attribute that names the user in audit records and the session (uid; sAMAccountName for AD).
	UsernameAttribute string `json:"username_attribute,omitempty"`
	// GroupAttribute (memberOf by default) lists the groups on the user's entry. When GroupBase is set the groups are searched instead, with
	// GroupFilter, which has {dn} (the user's DN) and {username}.
	GroupAttribute string `json:"group_attribute,omitempty"`
	GroupBase      string `json:"group_base,omitempty"`
	GroupFilter    string `json:"group_filter,omitempty"`
	// RoleMap maps a group DN to a role.
	RoleMap        map[string]string `json:"role_map"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
}

// Defaults.
const (
	DefaultTimeoutSeconds = 10
	maxTimeoutSeconds     = 60
	maxMapEntries         = 200
	maxText               = 512
)

var (
	clientIDRe = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)
	claimRe    = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
	attrRe     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	scopeRe    = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]{1,64}$`)
)

// withDefaults fills what an administrator may leave out.
func (s Settings) withDefaults() Settings {
	s.OIDC, s.LDAP = s.OIDC.withDefaults(), s.LDAP.withDefaults()
	return s
}

func (o OIDCSettings) withDefaults() OIDCSettings {
	if o.Name == "" {
		o.Name = "single sign-on"
	}
	if len(o.Scopes) == 0 {
		o.Scopes = []string{"openid", "profile", "email"}
	}
	if o.UsernameClaim == "" {
		o.UsernameClaim = "preferred_username"
	}
	if o.RoleMap == nil {
		o.RoleMap = map[string]string{}
	}
	return o
}

func (l LDAPSettings) withDefaults() LDAPSettings {
	if l.Name == "" {
		l.Name = "directory"
	}
	if l.UsernameAttribute == "" {
		l.UsernameAttribute = "uid"
	}
	if l.GroupAttribute == "" {
		l.GroupAttribute = "memberOf"
	}
	if l.GroupBase != "" && l.GroupFilter == "" {
		l.GroupFilter = "(member={dn})"
	}
	if l.TimeoutSeconds == 0 {
		l.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if l.RoleMap == nil {
		l.RoleMap = map[string]string{}
	}
	return l
}

func checkText(what, v string, required bool) error {
	if required && v == "" {
		return fmt.Errorf("%s is needed", what)
	}
	if len(v) > maxText {
		return fmt.Errorf("%s is longer than %d characters", what, maxText)
	}
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%s has a control character", what)
		}
	}
	return nil
}

func checkRoleMap(what string, m map[string]string) error {
	if len(m) > maxMapEntries {
		return fmt.Errorf("%s has more than %d entries", what, maxMapEntries)
	}
	for k, v := range m {
		if err := checkText(what+" key", k, true); err != nil {
			return err
		}
		if !auth.Role(v).Valid() {
			return fmt.Errorf("%s maps %q to %q, which is not a role", what, k, v)
		}
	}
	return nil
}

// Validate checks the settings. A provider that is not enabled is checked for its form only, so that half-typed settings can be kept.
func (s Settings) Validate() error {
	s = s.withDefaults()
	if err := s.OIDC.validate(); err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	if err := s.LDAP.validate(); err != nil {
		return fmt.Errorf("ldap: %w", err)
	}
	return nil
}

func (o OIDCSettings) validate() error {
	if err := checkText("the name", o.Name, true); err != nil {
		return err
	}
	for _, f := range []string{o.ClientSecretFile, o.CAFile} {
		if err := checkPath(f); err != nil {
			return err
		}
	}
	if o.Issuer != "" {
		if err := checkHTTPS("the issuer", o.Issuer, false); err != nil {
			return err
		}
	}
	if o.RedirectURL != "" {
		if err := checkHTTPS("the redirect URL", o.RedirectURL, true); err != nil {
			return err
		}
		u, _ := url.Parse(o.RedirectURL)
		if u.Path != "/v1/sso/oidc/callback" || u.RawQuery != "" {
			return errors.New("the redirect URL must end in /v1/sso/oidc/callback, with no query")
		}
	}
	if o.ClientID != "" && !clientIDRe.MatchString(o.ClientID) {
		return errors.New("the client id is not valid")
	}
	if !claimRe.MatchString(o.UsernameClaim) {
		return errors.New("the user name claim is not a claim name")
	}
	if o.RolesClaim != "" && !claimRe.MatchString(o.RolesClaim) {
		return errors.New("the roles claim is not a claim name")
	}
	if len(o.Scopes) > 20 {
		return errors.New("too many scopes")
	}
	hasOpenID := false
	for _, sc := range o.Scopes {
		if !scopeRe.MatchString(sc) {
			return errors.New("a scope is not valid")
		}
		hasOpenID = hasOpenID || sc == "openid"
	}
	if !hasOpenID {
		return errors.New("the scopes must include openid")
	}
	if err := checkRoleMap("the role map", o.RoleMap); err != nil {
		return err
	}
	if !o.Enabled {
		return nil
	}
	switch {
	case o.Issuer == "":
		return errors.New("the issuer is needed")
	case o.ClientID == "":
		return errors.New("the client id is needed")
	case o.RedirectURL == "":
		return errors.New("the redirect URL is needed")
	case o.RolesClaim == "":
		return errors.New("the roles claim is needed: without it nobody would have a role")
	case len(o.RoleMap) == 0:
		return errors.New("the role map is empty: nobody would have a role")
	}
	return nil
}

func (l LDAPSettings) validate() error {
	if err := checkText("the name", l.Name, true); err != nil {
		return err
	}
	for _, f := range []string{l.BindPasswordFile, l.CAFile} {
		if err := checkPath(f); err != nil {
			return err
		}
	}
	for _, v := range []string{l.BindDN, l.UserBase, l.GroupBase} {
		if err := checkText("a DN", v, false); err != nil {
			return err
		}
	}
	if l.URL != "" {
		u, err := url.Parse(l.URL)
		if err != nil || u.Host == "" || u.Hostname() == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
			return errors.New("the URL is not ldaps://host[:port] or ldap://host[:port]")
		}
		switch u.Scheme {
		case "ldaps":
			if l.StartTLS {
				return errors.New("start_tls is for ldap:// URLs; ldaps:// is encrypted already")
			}
		case "ldap":
			if !l.StartTLS {
				return errors.New("an ldap:// URL needs start_tls: a password is never sent unencrypted")
			}
		default:
			return errors.New("the URL is not ldaps://host[:port] or ldap://host[:port]")
		}
	}
	for _, a := range []string{l.UsernameAttribute, l.GroupAttribute} {
		if !attrRe.MatchString(a) {
			return errors.New("an attribute name is not valid")
		}
	}
	if l.UserFilter != "" {
		if err := checkFilterTemplate(l.UserFilter, "username"); err != nil {
			return fmt.Errorf("the user filter: %w", err)
		}
	}
	if l.GroupFilter != "" {
		if err := checkFilterTemplate(l.GroupFilter, "dn", "username"); err != nil {
			return fmt.Errorf("the group filter: %w", err)
		}
	}
	if l.TimeoutSeconds < 1 || l.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("the timeout is 1 to %d seconds", maxTimeoutSeconds)
	}
	if err := checkRoleMap("the role map", l.RoleMap); err != nil {
		return err
	}
	if !l.Enabled {
		return nil
	}
	switch {
	case l.URL == "":
		return errors.New("the URL is needed")
	case l.BindDN == "" || l.BindPasswordFile == "":
		return errors.New("the service account (bind DN and password file) is needed: the directory is never searched anonymously")
	case l.UserBase == "":
		return errors.New("the user base is needed")
	case l.UserFilter == "":
		return errors.New("the user filter is needed")
	case len(l.RoleMap) == 0:
		return errors.New("the role map is empty: nobody would have a role")
	}
	return nil
}

func checkPath(p string) error {
	if p == "" {
		return nil
	}
	if len(p) > 1024 || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\n\r") {
		return errors.New("a file is named by its absolute path, in its plain form")
	}
	return nil
}

func checkHTTPS(what, v string, allowPath bool) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%s must be an https address", what)
	}
	if !allowPath && u.RawQuery != "" {
		return fmt.Errorf("%s has no query", what)
	}
	return nil
}

// ---- the files the settings name -----------------------------------------------------------------

const (
	maxSecretFile = 4096
	maxCAFile     = 1 << 20
)

// readSecret reads a small file that holds a secret. The file must be inside dir (where the administrator keeps them), a regular file (not
// reached through a link), owned by the service or by root, and closed to group and others: a setting can then not be used to make the service
// read, and send to a provider, some other file of the host.
func readSecret(dir, path string) (string, error) {
	b, err := readInside(dir, path, maxSecretFile, true)
	if err != nil {
		return "", err
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" || strings.ContainsAny(s, "\x00\r\n") {
		return "", errors.New("the secret file is empty or has more than one line")
	}
	return s, nil
}

func readInside(dir, path string, max int64, private bool) ([]byte, error) {
	if dir == "" {
		return nil, errors.New("no directory is set for the files of single sign-on")
	}
	if err := checkPath(path); err != nil || path == "" {
		return nil, errors.New("the file is not named by an absolute path")
	}
	rel, err := filepath.Rel(dir, path)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("the file must be inside %s", dir)
	}
	if real, err := filepath.EvalSymlinks(filepath.Dir(path)); err != nil || !strings.HasPrefix(real+"/", mustReal(dir)+"/") {
		return nil, fmt.Errorf("the file must be inside %s", dir)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // inside the settings directory, checked above
	if err != nil {
		return nil, errors.New("the file cannot be opened (it must exist, be a plain file and be readable by the service)")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("the file is not a plain file of a sensible size")
	}
	if private {
		st, ok := fi.Sys().(*syscall.Stat_t)
		perm := fi.Mode().Perm()
		// owned by the service or by root; closed to others; the group may read it only when it is the service's own group (root:osbc, mode 0640)
		if !ok || perm&0o137 != 0 || perm&0o040 != 0 && int(st.Gid) != os.Getegid() || (int(st.Uid) != os.Geteuid() && st.Uid != 0) {
			return nil, errors.New("the file must be owned by the service or root and closed to others (mode 0600, 0400, or 0640 with the service's group)")
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, errors.New("the file cannot be read")
	}
	if int64(len(b)) > max {
		return nil, errors.New("the file is larger than it can be")
	}
	return b, nil
}

func mustReal(p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return p
	}
	return r
}

// ---- the store -------------------------------------------------------------------------------------

func loadSettings(path string) (Settings, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the service's own state directory
	if errors.Is(err, os.ErrNotExist) {
		return Settings{}.withDefaults(), nil
	}
	if err != nil {
		return Settings{}, err
	}
	var s Settings
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("the settings file is not valid: %w", err)
	}
	if dec.More() {
		return Settings{}, errors.New("the settings file has trailing data")
	}
	s = s.withDefaults()
	if err := s.Validate(); err != nil {
		return Settings{}, fmt.Errorf("the settings file: %w", err)
	}
	return s, nil
}

func saveSettings(path string, s Settings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sso-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
