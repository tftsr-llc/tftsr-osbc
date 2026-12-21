// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"errors"
	"fmt"
	"testing"
)

func okExternal(name string, role Role) func() (External, error) {
	return func() (External, error) {
		return External{Name: name, Realm: "ldap", Role: role, RoleSource: "group cn=a"}, nil
	}
}

func TestOnlyAnAdministratorHasTheSSOPermission(t *testing.T) {
	for _, r := range []Role{RoleViewer, RoleOperator, RoleAuditor} {
		if r.Has(PermSSOManage) {
			t.Errorf("%s has sso.manage", r)
		}
	}
	if !RoleAdmin.Has(PermSSOManage) {
		t.Error("the administrator has not sso.manage")
	}
}

func TestAnExternalLoginStartsASessionWithTheMappedRole(t *testing.T) {
	s, _, _ := newTestStore(t)
	p, tok, err := s.LoginExternal("ldap:alice", "192.0.2.5", okExternal("ldap:alice", RoleOperator))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "ldap:alice" || p.Role != RoleOperator || p.Realm != "ldap" || p.Kind != "session" || p.MustChange {
		t.Errorf("%+v", p)
	}
	got, err := s.Authenticate(tok)
	if err != nil || got != p {
		t.Errorf("%+v %v", got, err)
	}
	if err := s.Logout(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("after a logout: %v", err)
	}
}

func TestAnExternalIdentityMustCarryItsRealmAndAKnownRole(t *testing.T) {
	s, _, _ := newTestStore(t)
	bad := []External{
		{Name: "alice", Realm: "ldap", Role: RoleAdmin},         // a name a local user could have
		{Name: "ldap:alice", Realm: "oidc", Role: RoleAdmin},    // the wrong realm
		{Name: "ldap:alice", Realm: "ldap", Role: Role("root")}, // not a role
		{Name: "ldap:", Realm: "ldap", Role: RoleAdmin},         // no user
		{Name: "ldap:a b", Realm: "ldap", Role: RoleAdmin},      // not plain
		{Name: "local:alice", Realm: "local", Role: RoleAdmin},  // not an external realm
		{Name: "ldap:" + string(make([]byte, 80)), Realm: "ldap", Role: RoleViewer},
	}
	for _, e := range bad {
		if _, _, err := s.StartExternal(e); err == nil {
			t.Errorf("%+v was accepted", e)
		}
	}
}

func TestAnExternalUserCannotBeALocalUserOrOwnAnAPIToken(t *testing.T) {
	s, _, _ := newTestStore(t)
	if err := s.CreateUser(System, "ldap:alice", RoleViewer, goodPW); err == nil {
		t.Error("a local user was made with an external name")
	}
	p, _, err := s.StartExternal(External{Name: "oidc:alice", Realm: "oidc", Role: RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.IssueAPIToken(p, "oidc:alice", "t", RoleViewer, 3600e9); err == nil {
		t.Error("an API token was issued to an external user")
	}
	if _, err := s.ChangePassword("oidc:alice", "x", goodPW, "192.0.2.1"); err == nil {
		t.Error("a password was changed for an external user")
	}
}

func TestExternalFailuresLockTheNameAndTheSource(t *testing.T) {
	s, _, _ := newTestStore(t)
	deny := func() (External, error) { return External{}, ErrInvalidCredentials }
	for i := 0; i < MaxFailures; i++ {
		if _, _, err := s.LoginExternal("ldap:mallory", "192.0.2.7", deny); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	called := false
	_, _, err := s.LoginExternal("ldap:mallory", "192.0.2.7", func() (External, error) { called = true; return External{}, ErrInvalidCredentials })
	if !errors.Is(err, ErrLocked) || called {
		t.Errorf("after %d failures: %v (the directory was asked: %v)", MaxFailures, err, called)
	}
	// the same name from another address is another count, and another name from the same address is not locked
	if _, _, err := s.LoginExternal("ldap:alice", "192.0.2.7", okExternal("ldap:alice", RoleViewer)); err != nil {
		t.Errorf("another name from the address: %v", err)
	}
}

func TestAnOutageOfTheProviderIsNotCountedAgainstTheUser(t *testing.T) {
	s, _, _ := newTestStore(t)
	down := func() (External, error) { return External{}, ErrExternalUnavailable }
	for i := 0; i < MaxFailures*3; i++ {
		if _, _, err := s.LoginExternal("ldap:alice", "192.0.2.8", down); !errors.Is(err, ErrExternalUnavailable) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, _, err := s.LoginExternal("ldap:alice", "192.0.2.8", okExternal("ldap:alice", RoleViewer)); err != nil {
		t.Errorf("after an outage: %v", err)
	}
}

func TestEndingTheExternalSessionsLeavesTheLocalOnes(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	_, local, err := s.LoginSession("alice", goodPW+" two", "192.0.2.9")
	if err != nil {
		t.Fatal(err)
	}
	_, ext, _ := s.StartExternal(External{Name: "oidc:bob", Realm: "oidc", Role: RoleViewer})
	s.EndExternalSessions()
	if _, err := s.Authenticate(ext); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("an external session survived: %v", err)
	}
	if _, err := s.Authenticate(local); err != nil {
		t.Errorf("the local session ended: %v", err)
	}
}

func TestTheExternalUsersAreListedWithTheirRoleSource(t *testing.T) {
	s, c, _ := newTestStore(t)
	if _, _, err := s.StartExternal(External{Name: "oidc:bob", Realm: "oidc", Role: RoleViewer, RoleSource: "claim groups=v"}); err != nil {
		t.Fatal(err)
	}
	c.advance(5e9)
	if _, _, err := s.StartExternal(External{Name: "oidc:bob", Realm: "oidc", Role: RoleOperator, RoleSource: "claim groups=o"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExternalUsers(Principal{Name: "v", Role: RoleViewer}); !errors.Is(err, ErrForbidden) {
		t.Errorf("%v", err)
	}
	l, err := s.ExternalUsers(System)
	if err != nil || len(l) != 1 || l[0].Role != RoleOperator || l[0].RoleSource != "claim groups=o" || l[0].Realm != "oidc" || !l[0].LastLogin.Equal(c.now()) {
		t.Errorf("%+v %v", l, err)
	}
	if n := usersOf(t, s); n != 0 {
		t.Errorf("an external user is among the local ones (%d)", n)
	}
}

func TestExternalSessionsAreBoundedPerUser(t *testing.T) {
	s, _, _ := newTestStore(t)
	var first string
	for i := 0; i < MaxSessionsPerUser+3; i++ {
		_, tok, err := s.StartExternal(External{Name: "oidc:bob", Realm: "oidc", Role: RoleViewer})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = tok
		}
	}
	if _, err := s.Authenticate(first); !errors.Is(err, ErrInvalidToken) {
		t.Error("the oldest session was kept past the limit")
	}
}

func TestAProviderThatIsSlowCannotUseTheSlotsOfLocalLogins(t *testing.T) {
	s, _, _ := newTestStore(t)
	hold := make(chan struct{})
	started := make(chan struct{}, 8)
	for i := 0; i < cap(s.extSem); i++ {
		go func() {
			_, _, _ = s.LoginExternal(fmt.Sprintf("ldap:u%d", i), fmt.Sprintf("192.0.2.%d", i+1), func() (External, error) {
				started <- struct{}{}
				<-hold
				return External{}, ErrExternalUnavailable
			})
		}()
		<-started
	}
	if _, _, err := s.LoginExternal("ldap:late", "192.0.2.99", okExternal("ldap:late", RoleViewer)); !errors.Is(err, ErrBusy) {
		t.Errorf("a fifth check was queued: %v", err)
	}
	if len(s.sem) != 0 {
		t.Error("a provider check holds a slot of the local ones")
	}
	close(hold)
}
