// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

func newManager(t *testing.T) (*Manager, string, *time.Time) {
	t.Helper()
	dir := secretDir(t)
	now := time.Now()
	m, err := NewManager(Options{Path: filepath.Join(dir, "state", "sso.json"), SecretDir: filepath.Join(dir, "secrets"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return m, dir, &now
}

func TestSettingsStartDisabledAndSurviveARestart(t *testing.T) {
	m, dir, _ := newManager(t)
	if len(m.Providers()) != 0 {
		t.Fatal("a provider is on in a new store")
	}
	if _, err := m.LDAPLogin(context.Background(), "a", "b"); !errors.Is(err, ErrDisabled) {
		t.Errorf("%v", err)
	}
	if _, _, err := m.OIDCBegin(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Errorf("%v", err)
	}
	s := Settings{OIDC: OIDCSettings{Name: "Keycloak", Issuer: "https://kc.example.com/realms/x", ClientID: "osbc", RedirectURL: testRedirect, RolesClaim: "groups", RoleMap: map[string]string{"a": "admin"}}}
	if err := m.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "state", "sso.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the settings file: %v %v", fi, err)
	}
	m2, err := NewManager(Options{Path: filepath.Join(dir, "state", "sso.json"), SecretDir: filepath.Join(dir, "secrets")})
	if err != nil {
		t.Fatal(err)
	}
	if got := m2.Settings().OIDC; got.Issuer != s.OIDC.Issuer || got.Name != "Keycloak" || len(got.Scopes) != 3 {
		t.Errorf("after a restart: %+v", got)
	}
}

func TestSettingsAreRefusedWhenTheyWouldBeUnsafeOrUseless(t *testing.T) {
	ok := Settings{
		OIDC: OIDCSettings{Enabled: false, Issuer: "https://kc.example.com", ClientID: "osbc", RedirectURL: testRedirect, RolesClaim: "groups", RoleMap: map[string]string{"a": "admin"}},
		LDAP: LDAPSettings{URL: "ldaps://ldap.example.com", BindDN: "cn=svc", BindPasswordFile: "/etc/osbc/sso/x", UserBase: "dc=x", UserFilter: "(uid={username})", RoleMap: map[string]string{"cn=a": "admin"}}, //nolint:gosec // a path, not a secret
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("good settings: %v", err)
	}
	bad := map[string]func(s *Settings){
		"http issuer":              func(s *Settings) { s.OIDC.Issuer = "http://kc.example.com" },
		"issuer with a user":       func(s *Settings) { s.OIDC.Issuer = "https://u:p@kc.example.com" },
		"redirect on another path": func(s *Settings) { s.OIDC.RedirectURL = "https://sbc.example.com/callback" },
		"http redirect":            func(s *Settings) { s.OIDC.RedirectURL = "http://sbc.example.com/v1/sso/oidc/callback" },
		"no openid scope":          func(s *Settings) { s.OIDC.Scopes = []string{"profile"} },
		"role that is not one":     func(s *Settings) { s.OIDC.RoleMap = map[string]string{"a": "root"} },
		"relative secret file":     func(s *Settings) { s.OIDC.ClientSecretFile = "secret" },
		"secret file with dots":    func(s *Settings) { s.OIDC.ClientSecretFile = "/etc/osbc/sso/../../shadow" },
		"enabled oidc, no map":     func(s *Settings) { s.OIDC.Enabled = true; s.OIDC.RoleMap = nil },
		"enabled with no claim":    func(s *Settings) { s.OIDC.Enabled = true; s.OIDC.RolesClaim = "" },
		"claim with a space":       func(s *Settings) { s.OIDC.RolesClaim = "a b" },
		"cleartext ldap":           func(s *Settings) { s.LDAP.URL = "ldap://ldap.example.com" },
		"starttls on ldaps":        func(s *Settings) { s.LDAP.StartTLS = true },
		"ldap with a path":         func(s *Settings) { s.LDAP.URL = "ldaps://ldap.example.com/dc=x" },
		"other scheme":             func(s *Settings) { s.LDAP.URL = "http://ldap.example.com" },
		"filter without the name":  func(s *Settings) { s.LDAP.UserFilter = "(uid=bob)" },
		"filter that is not one":   func(s *Settings) { s.LDAP.UserFilter = "uid={username}" },
		"filter with an unknown":   func(s *Settings) { s.LDAP.UserFilter = "(uid={username}{x})" },
		"enabled with no account":  func(s *Settings) { s.LDAP.Enabled = true; s.LDAP.BindDN = "" },
		"enabled ldap, no map":     func(s *Settings) { s.LDAP.Enabled = true; s.LDAP.RoleMap = nil },
		"timeout too long":         func(s *Settings) { s.LDAP.TimeoutSeconds = 600 },
		"group filter without dn":  func(s *Settings) { s.LDAP.GroupBase = "dc=x"; s.LDAP.GroupFilter = "(member=x)" },
		"attribute with a bracket": func(s *Settings) { s.LDAP.GroupAttribute = "a)(b" },
	}
	for name, mod := range bad {
		s := ok
		s.OIDC.RoleMap = map[string]string{"a": "admin"}
		mod(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEnablingAProviderChecksItsFilesNow(t *testing.T) {
	m, dir, _ := newManager(t)
	sd := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(sd, 0o700); err != nil {
		t.Fatal(err)
	}
	sd, _ = filepath.EvalSymlinks(sd)
	m.dir = sd
	s := Settings{LDAP: LDAPSettings{Enabled: true, Name: "Corp", URL: "ldaps://ldap.example.com", BindDN: "cn=svc", BindPasswordFile: filepath.Join(sd, "missing"), UserBase: "dc=x",
		UserFilter: "(uid={username})", RoleMap: map[string]string{"cn=a": "admin"}}}
	if err := m.SetSettings(s); err == nil {
		t.Error("a missing password file was accepted")
	}
	s.LDAP.BindPasswordFile = writeFile(t, sd, "pw", "x\n", 0o600)
	if err := m.SetSettings(s); err != nil {
		t.Errorf("%v", err)
	}
	if ps := m.Providers(); len(ps) != 1 || ps[0].ID != "ldap" || ps[0].Name != "Corp" {
		t.Errorf("%+v", ps)
	}
}

func TestACodeWorksOnceAndBrieflyAndOnlyForTheIdentityItWasMadeFor(t *testing.T) {
	m, _, now := newManager(t)
	id := Identity{Realm: "oidc", Name: "oidc:alice", Role: auth.RoleAdmin}
	c1, err := m.IssueCode(id)
	if err != nil || len(c1) < 40 {
		t.Fatal(c1, err)
	}
	got, ok := m.Redeem(c1)
	if !ok || got != id {
		t.Errorf("%+v %v", got, ok)
	}
	if _, ok := m.Redeem(c1); ok {
		t.Error("a code was used twice")
	}
	c2, _ := m.IssueCode(id)
	*now = now.Add(CodeTTL + time.Second)
	if _, ok := m.Redeem(c2); ok {
		t.Error("an old code was taken")
	}
	for _, bad := range []string{"", "x", strings.Repeat("A", 5000)} {
		if _, ok := m.Redeem(bad); ok {
			t.Errorf("%q", bad)
		}
	}
	for i := 0; i < maxCodes+5; i++ {
		if _, err := m.IssueCode(id); err != nil {
			t.Fatal(err)
		}
	}
	if m.codeCount() > maxCodes {
		t.Errorf("%d codes", m.codeCount())
	}
}

func TestAChangeOfSettingsForgetsTheCodes(t *testing.T) {
	m, _, _ := newManager(t)
	c, _ := m.IssueCode(Identity{Realm: "ldap", Name: "ldap:x", Role: auth.RoleViewer})
	if err := m.SetSettings(Settings{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Redeem(c); ok {
		t.Error("a code of the old settings was taken")
	}
}

func TestTheSettingsFileIsReadStrictly(t *testing.T) {
	dir := secretDir(t)
	p := writeFile(t, dir, "sso.json", `{"oidc":{"enabled":true,"client_secret":"x"}}`, 0o600) //nolint:gosec // a test document with a field that must be refused
	if _, err := NewManager(Options{Path: p, SecretDir: dir}); err == nil {
		t.Error("a settings file with an unknown field (a secret in the document) was read")
	}
}

func TestManagerTestRoutinesNeedAProviderThatIsOn(t *testing.T) {
	m, _, _ := newManager(t)
	for _, w := range []string{"oidc", "ldap"} {
		if err := m.Test(context.Background(), w); !errors.Is(err, ErrDisabled) {
			t.Errorf("%s: %v", w, err)
		}
	}
	if err := m.Test(context.Background(), "x"); err == nil {
		t.Error("an unknown provider")
	}
}

func TestASecretFileMustBeClosedToOthers(t *testing.T) {
	dir := secretDir(t)
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: true, 0o660: false, 0o604: false, 0o644: false, 0o700: false} {
		p := writeFile(t, dir, fmt.Sprintf("s%o", mode), "secret\n", 0o600)
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		_, err := readSecret(dir, p)
		if (err == nil) != ok {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecret(dir, link); err == nil {
		t.Error("a link was followed")
	}
	if _, err := readSecret(dir, filepath.Join(dir, "..", "x")); err == nil {
		t.Error("a path with .. was taken")
	}
	empty := writeFile(t, dir, "empty", "\n", 0o600)
	if _, err := readSecret(dir, empty); err == nil {
		t.Error("an empty secret was taken")
	}
}
