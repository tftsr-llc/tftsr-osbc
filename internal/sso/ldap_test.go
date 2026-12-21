// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

type ldapEnv struct {
	srv *fakeLDAP
	s   LDAPSettings
	dir string
}

func newLDAPEnv(t *testing.T, startTLS bool) *ldapEnv {
	t.Helper()
	dir := secretDir(t)
	pki := newPKI(t, dir)
	srv := startFakeLDAP(t, &tls.Config{Certificates: []tls.Certificate{pki.cert}, MinVersion: tls.VersionTLS12}, !startTLS)
	srv.svcDN, srv.svcPW = "cn=svc,dc=example,dc=com", "svc-secret"
	srv.entries = []*fakeEntry{
		{dn: "uid=alice,ou=people,dc=example,dc=com", pw: "alice-pass", attrs: map[string][]string{"uid": {"alice"}, "objectclass": {"person"},
			"memberof": {"cn=osbc-admins,ou=groups,dc=example,dc=com", "cn=other,ou=groups,dc=example,dc=com"}}},
		{dn: "uid=bob,ou=people,dc=example,dc=com", pw: "bob-pass", attrs: map[string][]string{"uid": {"bob"}, "objectclass": {"person"},
			"memberof": {"cn=osbc-viewers,ou=groups,dc=example,dc=com"}}},
		{dn: "uid=carol,ou=people,dc=example,dc=com", pw: "carol-pass", attrs: map[string][]string{"uid": {"carol"}, "objectclass": {"person"},
			"memberof": {"cn=nobody-cares,ou=groups,dc=example,dc=com"}}},
		{dn: "cn=Smith\\, J (x),ou=people,dc=example,dc=com", pw: "smith-pass", attrs: map[string][]string{"uid": {"smith"}, "objectclass": {"person"}}},
		{dn: "cn=ops,ou=groups,dc=example,dc=com", attrs: map[string][]string{"objectclass": {"groupOfNames"}, "member": {"cn=Smith\\, J (x),ou=people,dc=example,dc=com"}}},
	}
	scheme := "ldaps://"
	if startTLS {
		scheme = "ldap://"
	}
	pwf := writeFile(t, dir, "ldap.pw", "svc-secret\n", 0o600)
	s := LDAPSettings{Enabled: true, Name: "Corp", URL: scheme + srv.addr(), StartTLS: startTLS, CAFile: pki.caFile, BindDN: srv.svcDN, BindPasswordFile: pwf,
		UserBase: "ou=people,dc=example,dc=com", UserFilter: "(&(objectClass=person)(uid={username}))",
		RoleMap: map[string]string{"cn=osbc-admins,ou=groups,dc=example,dc=com": "admin", "cn=osbc-viewers,ou=groups,dc=example,dc=com": "viewer", "cn=ops,ou=groups,dc=example,dc=com": "operator"}}
	return &ldapEnv{srv: srv, s: s.withDefaults(), dir: dir}
}

func (e *ldapEnv) login(user, pw string) (Identity, error) {
	return ldapLogin(context.Background(), e.s, e.dir, user, pw)
}

func TestLDAPLoginMapsTheGroupsToARole(t *testing.T) {
	for _, startTLS := range []bool{false, true} {
		e := newLDAPEnv(t, startTLS)
		id, err := e.login("alice", "alice-pass")
		if err != nil {
			t.Fatalf("starttls=%v: %v", startTLS, err)
		}
		if id.Realm != "ldap" || id.Name != "ldap:alice" || id.Role != auth.RoleAdmin || !strings.Contains(id.RoleSource, "osbc-admins") {
			t.Errorf("identity %+v", id)
		}
		if id, err = e.login("bob", "bob-pass"); err != nil || id.Role != auth.RoleViewer {
			t.Errorf("bob: %+v %v", id, err)
		}
	}
}

func TestLDAPAWrongPasswordAndAnUnknownUserAreDenied(t *testing.T) {
	e := newLDAPEnv(t, false)
	for _, c := range [][2]string{{"alice", "wrong"}, {"nobody", "x"}, {"alice", "bob-pass"}} {
		if _, err := e.login(c[0], c[1]); !errors.Is(err, ErrDenied) {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func TestLDAPNeverBindsWithAnEmptyPassword(t *testing.T) {
	e := newLDAPEnv(t, false)
	for _, pw := range []string{"", "\x00"} {
		if _, err := e.login("alice", pw); !errors.Is(err, ErrDenied) {
			t.Errorf("password %q: %v", pw, err)
		}
	}
	for _, b := range e.srv.seenBinds() {
		if strings.HasPrefix(b, "uid=alice") {
			t.Errorf("a bind as the user was made without a password: %q", b)
		}
	}
	if len(e.srv.seenFilters()) != 0 {
		t.Error("the directory was searched for a login that had no password")
	}
}

func TestLDAPAUserNameIsOneLiteralInTheFilter(t *testing.T) {
	e := newLDAPEnv(t, false)
	evil := []string{"*", "alice)(|(uid=*", "*)(uid=*))(|(uid=*", "alice*", `\2a`, "alice)(uid=bob", "a\x00b"}
	for _, u := range evil {
		_, err := e.login(u, "alice-pass")
		if u == "a\x00b" {
			if !errors.Is(err, ErrDenied) {
				t.Errorf("%q: %v", u, err)
			}
			continue
		}
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%q was not denied: %v", u, err)
		}
	}
	// what the server decoded is one equality test of the whole text, under the fixed AND
	for i, f := range e.srv.seenFilters() {
		if !strings.HasPrefix(f, "(&(objectClass=person)(uid=") || strings.Count(f, "(uid=") != 1 {
			t.Errorf("search %d: the filter is %q", i, f)
		}
	}
	for _, b := range e.srv.seenBinds() {
		if strings.HasPrefix(b, "uid=bob") {
			t.Error("a user other than the one typed was bound")
		}
	}
}

func TestLDAPTwoEntriesForOneNameIsRefused(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.srv.entries = append(e.srv.entries, &fakeEntry{dn: "uid=alice2,ou=people,dc=example,dc=com", pw: "x", attrs: map[string][]string{"uid": {"alice"}, "objectclass": {"person"}}})
	if _, err := e.login("alice", "alice-pass"); !errors.Is(err, ErrDenied) {
		t.Errorf("an ambiguous name logged in: %v", err)
	}
}

func TestLDAPAUserWithoutAMappedGroupHasNoAccess(t *testing.T) {
	e := newLDAPEnv(t, false)
	if _, err := e.login("carol", "carol-pass"); !errors.Is(err, ErrNoRole) {
		t.Errorf("carol: %v", err)
	}
}

func TestLDAPGroupsCanBeSearchedAndTheDNIsEscapedInTheFilter(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.s.GroupBase = "ou=groups,dc=example,dc=com"
	e.s = e.s.withDefaults()
	id, err := e.login("smith", "smith-pass")
	if err != nil {
		t.Fatal(err)
	}
	if id.Role != auth.RoleOperator {
		t.Errorf("role %v", id.Role)
	}
	found := false
	for _, f := range e.srv.seenFilters() {
		if strings.Contains(f, "(member="+escapeFilter(`cn=Smith\, J (x),ou=people,dc=example,dc=com`)+")") {
			found = true
		}
	}
	if !found {
		t.Errorf("the group search was %v", e.srv.seenFilters())
	}
}

func TestLDAPHighestRoleWins(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.srv.entries[1].attrs["memberof"] = []string{"cn=osbc-viewers,ou=groups,dc=example,dc=com", "CN=OSBC-Admins, OU=groups, DC=example, DC=com"}
	id, err := e.login("bob", "bob-pass")
	if err != nil || id.Role != auth.RoleAdmin {
		t.Errorf("%+v %v", id, err)
	}
}

func TestLDAPRefusesAServerThatIsNotTrusted(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.s.CAFile = "" // the system's roots do not know the test certificate
	if _, err := e.login("alice", "alice-pass"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("an untrusted certificate: %v", err)
	}
	if len(e.srv.seenBinds()) != 0 {
		t.Error("a password was sent to a server whose certificate was not trusted")
	}
	e = newLDAPEnv(t, true)
	e.s.CAFile = ""
	if _, err := e.login("alice", "alice-pass"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("starttls with an untrusted certificate: %v", err)
	}
	if len(e.srv.seenBinds()) != 0 {
		t.Error("a password was sent before the connection was encrypted")
	}
}

func TestLDAPServerNameMustMatchTheCertificate(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.s.URL = strings.Replace(e.s.URL, "127.0.0.1", "localhost", 1)
	if _, err := e.login("alice", "alice-pass"); err != nil {
		t.Errorf("the name in the certificate: %v", err)
	}
	e = newLDAPEnv(t, false)
	e.s.URL = strings.Replace(e.s.URL, "127.0.0.1", "127.0.0.2", 1)
	if _, err := e.login("alice", "alice-pass"); err == nil {
		t.Error("a certificate for another name was accepted")
	}
}

func TestLDAPAnOversizedReplyIsRefused(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.srv.bigEntry = 3 << 20
	_, err := e.login("alice", "alice-pass")
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("an oversized reply: %v", err)
	}
	for _, b := range e.srv.seenBinds() {
		if strings.HasPrefix(b, "uid=alice") {
			t.Error("the user was bound after a bad reply")
		}
	}
}

func TestLDAPAWrongServiceAccountIsAnOutageNotADenial(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.srv.svcPW = "changed"
	if _, err := e.login("alice", "alice-pass"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("%v", err)
	}
}

func TestLDAPBindRefusesWhatWouldBeAnonymous(t *testing.T) {
	e := newLDAPEnv(t, false)
	conn, err := dialLDAP(context.Background(), e.s, e.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.close()
	if err := conn.bind("", "x"); err == nil {
		t.Error("a bind with no name was sent")
	}
	if err := conn.bind("uid=alice,ou=people,dc=example,dc=com", ""); err == nil {
		t.Error("a bind with no password was sent")
	}
	if len(e.srv.seenBinds()) != 0 {
		t.Errorf("the server saw %v", e.srv.seenBinds())
	}
}

func TestLDAPTheServiceAccountPasswordFileIsChecked(t *testing.T) {
	e := newLDAPEnv(t, false)
	e.s.BindPasswordFile = writeFile(t, e.dir, "open.pw", "svc-secret", 0o644)
	if _, err := e.login("alice", "alice-pass"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a password file open to others: %v", err)
	}
	e.s.BindPasswordFile = "/etc/passwd"
	if _, err := e.login("alice", "alice-pass"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a file outside the directory: %v", err)
	}
}

func TestLDAPTestRoutineBindsTheServiceAccountOnly(t *testing.T) {
	e := newLDAPEnv(t, false)
	if err := ldapCheck(context.Background(), e.s, e.dir); err != nil {
		t.Fatal(err)
	}
	b := e.srv.seenBinds()
	if len(b) != 1 || !strings.HasPrefix(b[0], "cn=svc,") {
		t.Errorf("binds %v", b)
	}
}
