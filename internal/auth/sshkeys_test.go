// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const keyPassword = "correct horse battery"

func testKey(t *testing.T) string {
	t.Helper()
	p, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), p...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(b)
}

func keyStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth", "auth.json")
	s, err := NewStoreCost(path, MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for n, r := range map[string]Role{"boss": RoleAdmin, "jane": RoleOperator, "vic": RoleViewer} {
		if err := s.CreateUser(System, n, r, keyPassword+n[1:]+"XY"); err != nil {
			t.Fatal(err)
		}
	}
	return s, path
}

func asUser(name string, r Role) Principal { return Principal{Name: name, Role: r, Kind: "session"} }

func TestSSHKeysWhoMay(t *testing.T) {
	s, _ := keyStore(t)
	boss, jane := asUser("boss", RoleAdmin), asUser("jane", RoleOperator)
	if _, err := s.AddSSHKey(boss, "jane", "desk", testKey(t)); err != nil {
		t.Fatal(err)
	}
	mine, err := s.AddSSHKey(jane, "jane", "", testKey(t)+" jane@laptop")
	if err != nil || mine.Name != "jane@laptop" || mine.By != "jane" {
		t.Fatal(mine, err)
	}
	token := boss
	token.Kind, token.TokenID = "api", "x"
	forced := jane
	forced.MustChange = true
	ssoJane := jane
	ssoJane.Realm = "oidc"
	for what, c := range map[string]struct {
		who  Principal
		user string
		want error
	}{
		"an operator for somebody else":               {jane, "vic", ErrForbidden},
		"an API token":                                {token, "jane", ErrForbidden},
		"an API token for its owner":                  {Principal{Name: "jane", Role: RoleOperator, Kind: "api"}, "jane", ErrForbidden},
		"before the password is changed":              {forced, "jane", ErrForbidden},
		"a single sign-on user, named as a local one": {ssoJane, "jane", ErrForbidden},
		"for nobody":                                  {boss, "nobody", ErrNotFound},
		"by nobody":                                   {asUser("ghost", RoleViewer), "ghost", ErrForbidden},
	} {
		if _, err := s.AddSSHKey(c.who, c.user, "k", testKey(t)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := s.RemoveSSHKey(c.who, c.user, mine.Fingerprint); !errors.Is(err, c.want) {
			t.Errorf("%s removes: %v", what, err)
		}
	}
	if l, err := s.SSHKeys(jane, "jane"); err != nil || len(l) != 2 {
		t.Error(l, err)
	}
	if _, err := s.SSHKeys(jane, "boss"); !errors.Is(err, ErrForbidden) {
		t.Error(err)
	}
	if _, err := s.RemoveSSHKey(jane, "jane", mine.Fingerprint); err != nil {
		t.Error(err)
	}
}

func TestSSHKeysLimits(t *testing.T) {
	s, path := keyStore(t)
	k := testKey(t)
	if _, err := s.AddSSHKey(System, "jane", "a", k); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSSHKey(System, "vic", "a", k+" other comment"); !errors.Is(err, ErrKeyTaken) {
		t.Errorf("a key of two users: %v", err)
	}
	for i := 1; i < MaxSSHKeys; i++ {
		if _, err := s.AddSSHKey(System, "jane", "a", testKey(t)); err != nil {
			t.Fatal(err)
		}
	}
	var inv *InvalidError
	if _, err := s.AddSSHKey(System, "jane", "a", testKey(t)); !errors.As(err, &inv) {
		t.Errorf("one more than the limit: %v", err)
	}
	for _, bad := range []string{`command="sh" ` + testKey(t), testKey(t) + "\n" + testKey(t), "-----BEGIN OPENSSH PRIVATE KEY-----", ""} {
		if _, err := s.AddSSHKey(System, "vic", "a", bad); !errors.As(err, &inv) {
			t.Errorf("%.30q: %v", bad, err)
		}
	}
	if _, err := s.AddSSHKey(System, "vic", "a\nb", testKey(t)); !errors.As(err, &inv) {
		t.Errorf("a name with a line end: %v", err)
	}
	if b, err := os.ReadFile(SSHKeysPath(path)); err != nil || strings.Contains(string(b), "PRIVATE") { //nolint:gosec // a test
		t.Error(err)
	}
}

func TestConsoleUsers(t *testing.T) {
	s, path := keyStore(t)
	k, err := s.AddSSHKey(System, "jane", "a", testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	find := func() (ConsoleUser, bool) {
		t.Helper()
		us, err := ConsoleUsers(path, os.Geteuid())
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range us {
			for _, x := range u.Keys {
				if x.Fingerprint == k.Fingerprint {
					return u, true
				}
			}
		}
		return ConsoleUser{}, false
	}
	if u, ok := find(); !ok || u.Name != "jane" || u.Role != RoleOperator || !u.MustChange {
		t.Fatal(u, ok)
	}
	if _, err := s.ChangePassword("jane", keyPassword+"aneXY", "another long phrase 7", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if u, ok := find(); !ok || u.MustChange {
		t.Fatal("after the first password was changed", u, ok)
	}
	if err := s.SetRole(System, "jane", RoleViewer); err != nil {
		t.Fatal(err)
	}
	if u, _ := find(); u.Role != RoleViewer {
		t.Error("the lower role is not seen")
	}
	if _, err := ConsoleUsers(path, os.Geteuid()+1); err == nil {
		t.Error("a store of another user is believed")
	}
	if err := s.DeleteUser(System, "jane"); err != nil {
		t.Fatal(err)
	}
	if _, ok := find(); ok {
		t.Error("the key of a deleted user counts")
	}
	if err := s.CreateUser(System, "jane", RoleAdmin, "a new person here 1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := find(); ok {
		t.Error("a new user of the same name has the key of the old one")
	}
}

func TestSSHKeysSurviveARestartAndGoWithAReset(t *testing.T) {
	s, path := keyStore(t)
	if _, err := s.AddSSHKey(System, "jane", "a", testKey(t)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := NewStoreCost(path, MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if n, err := s.SSHKeyCounts(System); err != nil || n["jane"] != 1 {
		t.Fatal(n, err)
	}
	if err := s.ResetPassword(System, "jane", "after the reset 123"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.SSHKeyCounts(System); n["jane"] != 0 {
		t.Error("the keys outlive a reset of the password")
	}
	// a file that is damaged gives no keys and stops nothing
	if err := os.WriteFile(SSHKeysPath(path), []byte(`{"version":1,"keys":[{"user":"boss","key":"command=\"sh\" x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ConsoleUsers(path, os.Geteuid()); err == nil {
		t.Error("a damaged file is believed")
	}
}

func TestAFileThatOthersCanWriteIsNotBelieved(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o640: true, 0o620: false, 0o602: false, 0o660: false} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := readOwned(p, os.Geteuid(), 10); (err == nil) != ok {
			t.Errorf("%o: %v", mode, err)
		}
	}
	if _, err := readOwned(p, os.Geteuid(), 0); err == nil {
		t.Error("a file over the limit was read")
	}
}
