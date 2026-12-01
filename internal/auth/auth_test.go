// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const goodPW = "correct horse battery"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestStore(t *testing.T) (*Store, *clock, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state", "auth.json")
	s, err := open(p, 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	s.now = c.now
	return s, c, p
}

func mustCreate(t *testing.T, s *Store, name string, role Role) {
	t.Helper()
	if err := s.CreateUser(System, name, role, goodPW); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangePassword(name, goodPW, goodPW+" two", "192.0.2.200"); err != nil {
		t.Fatal(err)
	}
}

func usersOf(t *testing.T, s *Store) int {
	t.Helper()
	us, err := s.Users(System)
	if err != nil {
		t.Fatal(err)
	}
	return len(us)
}

func usersOf2(s *Store) []UserInfo {
	us, _ := s.Users(System)
	return us
}

func login(s *Store, name, pw string) (Principal, error) {
	return s.Login(name, pw, "192.0.2.9")
}

// ---- roles ---------------------------------------------------------------------------------------

func TestEachRoleHasExactlyItsPermissions(t *testing.T) {
	want := map[Role][]Permission{
		RoleViewer:   {PermStatusRead, PermConfigRead},
		RoleOperator: {PermStatusRead, PermConfigRead, PermConfigEdit},
		RoleAdmin:    {PermStatusRead, PermConfigRead, PermConfigEdit, PermConfigCommit, PermUsersManage, PermAuditRead, PermLicenseManage},
		RoleAuditor:  {PermAuditRead},
	}
	all := []Permission{PermStatusRead, PermConfigRead, PermConfigEdit, PermConfigCommit, PermUsersManage, PermAuditRead, PermLicenseManage}
	for role, perms := range want {
		for _, p := range all {
			has := false
			for _, w := range perms {
				has = has || w == p
			}
			if role.Has(p) != has {
				t.Errorf("%s.Has(%s) = %v, want %v", role, p, role.Has(p), has)
			}
		}
	}
	if Role("root").Has(PermStatusRead) || Role("").Has(PermStatusRead) {
		t.Error("an unknown role has a permission")
	}
}

func TestARoleIncludesAnotherOnlyWhenItHasAllItsPermissions(t *testing.T) {
	cases := []struct {
		a, b Role
		want bool
	}{
		{RoleAdmin, RoleViewer, true}, {RoleAdmin, RoleAuditor, true}, {RoleAdmin, RoleAdmin, true},
		{RoleOperator, RoleViewer, true}, {RoleOperator, RoleAdmin, false}, {RoleOperator, RoleAuditor, false},
		{RoleViewer, RoleOperator, false}, {RoleAuditor, RoleViewer, false}, {Role("x"), RoleViewer, false}, {RoleAdmin, Role("x"), false},
	}
	for _, c := range cases {
		if got := c.a.Includes(c.b); got != c.want {
			t.Errorf("%s.Includes(%s) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// ---- passwords -----------------------------------------------------------------------------------

func TestThePasswordPolicy(t *testing.T) {
	bad := map[string]string{
		"short":          "Short1!",
		"eleven":         "abcdefghijk",
		"the user name":  "alice-the-admin",
		"common":         "password1234",
		"same character": "aaaaaaaaaaaaaaaa",
		"too long":       strings.Repeat("x1", 65),
		"control char":   "good password\x00here",
	}
	for name, pw := range bad {
		if err := CheckPassword("alice-the-admin", pw); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, pw := range []string{goodPW, "twelve chars", "ünïcödé pässwörd ok"} {
		if err := CheckPassword("alice", pw); err != nil {
			t.Errorf("%q: %v", pw, err)
		}
	}
}

func TestDefaultIterationsAreAtLeastTheRecommendation(t *testing.T) {
	if DefaultIterations < 210000 {
		t.Errorf("%d iterations", DefaultIterations)
	}
}

// ---- users ---------------------------------------------------------------------------------------

func TestANewUserMustChangeThePasswordFirst(t *testing.T) {
	s, _, _ := newTestStore(t)
	if err := s.CreateUser(System, "alice", RoleAdmin, goodPW); err != nil {
		t.Fatal(err)
	}
	p, err := login(s, "alice", goodPW)
	if err != nil || !p.MustChange || p.Role != RoleAdmin || p.Name != "alice" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := s.ChangePassword("alice", "wrong password here", goodPW+" two", "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong old password: %v", err)
	}
	if _, err := s.ChangePassword("alice", goodPW, goodPW, "192.0.2.1"); err == nil {
		t.Error("the same password was accepted as the new one")
	}
	if _, err := s.ChangePassword("alice", goodPW, goodPW+" two", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if p, err := login(s, "alice", goodPW+" two"); err != nil || p.MustChange {
		t.Errorf("%+v %v", p, err)
	}
	if _, err := login(s, "alice", goodPW); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the old password still works: %v", err)
	}
}

func TestUserNamesAndRolesAreValidated(t *testing.T) {
	s, _, _ := newTestStore(t)
	for _, n := range []string{"", "A", "a b", "a;b", strings.Repeat("a", 33), `a"b`, "-a", "a\n"} {
		if err := s.CreateUser(System, n, RoleViewer, goodPW); err == nil {
			t.Errorf("user name %q was accepted", n)
		}
	}
	if err := s.CreateUser(System, "bob", Role("root"), goodPW); err == nil {
		t.Error("an unknown role was accepted")
	}
	if err := s.CreateUser(System, "bob", RoleViewer, "short"); err == nil {
		t.Error("a short password was accepted")
	}
	if err := s.CreateUser(System, "bob", RoleViewer, goodPW); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(System, "bob", RoleViewer, goodPW); !errors.Is(err, ErrExists) {
		t.Errorf("a duplicate user: %v", err)
	}
}

func TestTheWrongPasswordAndAnUnknownUserAreTheSameAnswer(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	_, e1 := login(s, "alice", "not the password")
	_, e2 := login(s, "nobody", "not the password")
	if !errors.Is(e1, ErrInvalidCredentials) || !errors.Is(e2, ErrInvalidCredentials) || e1.Error() != e2.Error() {
		t.Errorf("%v / %v", e1, e2)
	}
}

func TestFiveFailuresFromOneSourceLockThatSourceForFifteenMinutes(t *testing.T) {
	s, c, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < MaxFailures; i++ {
		if _, err := s.Login("alice", "wrong password one", "198.51.100.7"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := s.Login("alice", goodPW+" two", "198.51.100.7"); !errors.Is(err, ErrLocked) {
		t.Errorf("the right password during the lock: %v", err)
	}
	// somebody else cannot lock the real administrator out by failing from their own address
	if _, err := s.Login("alice", goodPW+" two", "198.51.100.8"); err != nil {
		t.Errorf("another source was locked too: %v", err)
	}
	c.advance(LockDuration - time.Second)
	if _, err := s.Login("alice", goodPW+" two", "198.51.100.7"); !errors.Is(err, ErrLocked) {
		t.Errorf("one second before the end: %v", err)
	}
	c.advance(2 * time.Second)
	if _, err := s.Login("alice", goodPW+" two", "198.51.100.7"); err != nil {
		t.Errorf("after the lock: %v", err)
	}
}

func TestAttemptsDuringALockDoNotExtendIt(t *testing.T) {
	s, c, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < MaxFailures; i++ {
		_, _ = s.Login("alice", "wrong password one", "198.51.100.7")
	}
	for i := 0; i < 50; i++ {
		c.advance(10 * time.Second)
		_, _ = s.Login("alice", "wrong password one", "198.51.100.7")
	}
	// 500 s of attempts later the lock still ends 15 minutes after the fifth failure
	c.advance(LockDuration - 500*time.Second + time.Second)
	if _, err := s.Login("alice", goodPW+" two", "198.51.100.7"); err != nil {
		t.Errorf("the lock was extended by attempts made during it: %v", err)
	}
}

func TestAnUnknownUserIsLockedLikeAKnownOne(t *testing.T) {
	s, _, _ := newTestStore(t)
	for i := 0; i < MaxFailures; i++ {
		_, _ = s.Login("ghost", "whatever password", "192.0.2.1")
	}
	if _, err := s.Login("ghost", "whatever password", "192.0.2.1"); !errors.Is(err, ErrLocked) {
		t.Errorf("an unknown name is not locked, which would show which names exist: %v", err)
	}
}

func TestManyFailuresForOneNameFromManySourcesLockTheNameForEveryone(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < MaxNameFailures; i++ {
		_, _ = s.Login("alice", "wrong password one", fmt.Sprintf("10.%d.%d.1", i/200, i%200))
	}
	if _, err := s.Login("alice", goodPW+" two", "203.0.113.200"); !errors.Is(err, ErrLocked) {
		t.Errorf("a name under a distributed attack is still served: %v", err)
	}
}

func TestASuccessClearsTheFailureCount(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for round := 0; round < 3; round++ {
		for i := 0; i < MaxFailures-1; i++ {
			_, _ = s.Login("alice", "wrong password one", "192.0.2.1")
		}
		if _, err := s.Login("alice", goodPW+" two", "192.0.2.1"); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

func TestOneSourceFailingForManyUsersIsLocked(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < MaxSourceFailures; i++ {
		_, _ = s.Login(fmt.Sprintf("user%d", i), "guess one two three", "203.0.113.50")
	}
	if _, err := s.Login("alice", goodPW+" two", "203.0.113.50"); !errors.Is(err, ErrLocked) {
		t.Errorf("a source that keeps failing is still served: %v", err)
	}
	if _, err := s.Login("alice", goodPW+" two", "203.0.113.51"); err != nil {
		t.Errorf("another source: %v", err)
	}
}

// Attempts are counted when they start, not when they fail: parallel guesses cannot all get through before the first failure is noted.
func TestParallelWrongPasswordsCannotOutrunTheLimit(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	before := s.Checks()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = s.Login("alice", "wrong password one", "198.51.100.9")
		}()
	}
	close(start)
	wg.Wait()
	if n := s.Checks() - before; n > MaxFailures {
		t.Errorf("%d password checks for one name and source in one window, the limit is %d", n, MaxFailures)
	}
}

func TestParallelGuessesAcrossNamesCannotOutrunTheSourceLimit(t *testing.T) {
	s, _, _ := newTestStore(t)
	before := s.Checks()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 300; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, _ = s.Login(fmt.Sprintf("user%d", i), "guess one two three", "198.51.100.9")
		}(i)
	}
	close(start)
	wg.Wait()
	if n := s.Checks() - before; n > MaxSourceFailures {
		t.Errorf("%d password checks from one source in one window, the limit is %d", n, MaxSourceFailures)
	}
}

func TestALoginThatStartedBeforeAPasswordChangeDoesNotGiveASession(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	s.beforeVerified = func() { // runs between the password check and the session: the victim changes the password
		s.beforeVerified = nil
		if _, err := s.ChangePassword("alice", goodPW+" two", "a different password!", "192.0.2.1"); err != nil {
			t.Error(err)
		}
	}
	if _, tok, err := s.LoginSession("alice", goodPW+" two", "198.51.100.9"); err == nil || tok != "" {
		t.Errorf("a login with the old password got a session after the password changed: %q %v", tok, err)
	}
}

func TestAHashMadeWithFewerIterationsIsUpgradedAtLogin(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	s.mu.Lock()
	h, _ := pbkdf2Hash(goodPW+" two", 1000, s.users["alice"].Salt)
	s.users["alice"].Hash, s.users["alice"].Iter = h, 1000
	s.iter = 2000 // the store's cost went up
	s.mu.Unlock()
	if _, err := login(s, "alice", goodPW+" two"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	it := s.users["alice"].Iter
	s.mu.Unlock()
	if it != 2000 {
		t.Errorf("the hash was not upgraded: %d iterations", it)
	}
	_ = p
}

func TestTheIterationCountOfAStoredHashIsBounded(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	_ = s.Close()
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	doc["users"].([]any)[0].(map[string]any)["iter"] = MaxIterations + 1
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := open(p, 1000); err == nil {
		t.Error("a hash with an absurd iteration count was accepted (a login would take minutes)")
	}
}

func TestTheLastAdministratorStays(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	mustCreate(t, s, "bob", RoleViewer)
	if err := s.DeleteUser(System, "alice"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("deleting the last admin: %v", err)
	}
	if err := s.SetRole(System, "alice", RoleViewer); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("demoting the last admin: %v", err)
	}
	mustCreate(t, s, "carol", RoleAdmin)
	if err := s.DeleteUser(System, "alice"); err != nil {
		t.Errorf("deleting an admin while another exists: %v", err)
	}
	if err := s.DeleteUser(System, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestAResetForcesAChangeAndEndsSessions(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	p, _ := login(s, "alice", goodPW+" two")
	tok, err := s.IssueSession(p.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPassword(System, "alice", "a brand new password"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a session survived a password reset: %v", err)
	}
	if p, err := login(s, "alice", "a brand new password"); err != nil || !p.MustChange {
		t.Errorf("%+v %v", p, err)
	}
}

// ---- tokens --------------------------------------------------------------------------------------

func TestASessionTokenResolvesToTheUserAndExpires(t *testing.T) {
	s, c, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleOperator)
	tok, err := s.IssueSession("alice")
	if err != nil || !strings.HasPrefix(tok, "s_") || len(tok) < 40 {
		t.Fatalf("%q %v", tok, err)
	}
	p, err := s.Authenticate(tok)
	if err != nil || p.Name != "alice" || p.Role != RoleOperator || p.Kind != "session" {
		t.Fatalf("%+v %v", p, err)
	}
	c.advance(SessionTTL + time.Second)
	if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("an expired session: %v", err)
	}
	if err := s.Logout(tok); err != nil {
		t.Errorf("logout of an expired session: %v", err)
	}
}

func TestLogoutEndsTheSession(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleOperator)
	tok, _ := s.IssueSession("alice")
	if err := s.Logout(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("%v", err)
	}
}

func TestAnAPITokenIsShownOnceStoredHashedAndNeverAboveItsIssuer(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	mustCreate(t, s, "bob", RoleOperator)
	if _, _, err := s.IssueAPIToken(System, "bob", "ci", RoleAdmin, 24*time.Hour); !errors.Is(err, ErrRoleTooHigh) {
		t.Errorf("a token above its owner's role: %v", err)
	}
	if _, _, err := s.IssueAPIToken(System, "alice", "ci", RoleOperator, 0); err == nil {
		t.Error("a token without an expiry was accepted")
	}
	if _, _, err := s.IssueAPIToken(System, "alice", "ci", RoleOperator, MaxAPITokenTTL+time.Hour); err == nil {
		t.Error("a token valid for more than the maximum was accepted")
	}
	tok, info, err := s.IssueAPIToken(System, "alice", "ci", RoleOperator, 24*time.Hour)
	if err != nil || !strings.HasPrefix(tok, "osbc_") || info.Name != "ci" || info.Owner != "alice" || info.Role != RoleOperator {
		t.Fatalf("%q %+v %v", tok, info, err)
	}
	pr, err := s.Authenticate(tok)
	if err != nil || pr.Role != RoleOperator || pr.Name != "alice" || pr.Kind != "api" || pr.MustChange {
		t.Fatalf("%+v %v", pr, err)
	}
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	if strings.Contains(string(b), tok) || strings.Contains(string(b), strings.TrimPrefix(tok, "osbc_")) {
		t.Error("the token is stored in the clear")
	}
	list, _ := s.Tokens(System, "alice")
	if len(list) != 1 || list[0].ID != info.ID {
		t.Errorf("%+v", list)
	}
	if err := s.RevokeToken(System, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a revoked token: %v", err)
	}
}

func TestAnAPITokenFollowsItsOwnersRole(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	mustCreate(t, s, "bob", RoleAdmin)
	tok, _, _ := s.IssueAPIToken(System, "bob", "ci", RoleAdmin, time.Hour)
	if err := s.SetRole(System, "bob", RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a token above its owner's new role still works: %v", err)
	}
	tok2, _, _ := s.IssueAPIToken(System, "bob", "ci2", RoleViewer, time.Hour)
	if err := s.DeleteUser(System, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok2); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a token of a deleted user: %v", err)
	}
}

func TestGarbageTokensAreRefused(t *testing.T) {
	s, _, _ := newTestStore(t)
	for _, tok := range []string{"", "s_", "osbc_", "x", "s_" + strings.Repeat("A", 43), strings.Repeat("a", 5000)} {
		if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%q: %v", tok, err)
		}
	}
}

func TestSessionsPerUserAreBounded(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleViewer)
	var first string
	for i := 0; i < MaxSessionsPerUser+5; i++ {
		tok, err := s.IssueSession("alice")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = tok
		}
	}
	if _, err := s.Authenticate(first); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("the oldest session survived the limit: %v", err)
	}
}

// ---- storage -------------------------------------------------------------------------------------

func TestUsersAndTokensSurviveARestartAndSessionsDoNot(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	api, _, _ := s.IssueAPIToken(System, "alice", "ci", RoleViewer, time.Hour)
	sess, _ := s.IssueSession("alice")
	_ = s.Close()
	s2, err := open(p, 1000)
	if err != nil {
		t.Fatal(err)
	}
	s2.now = s.now
	if _, err := login(s2, "alice", goodPW+" two"); err != nil {
		t.Errorf("login after a restart: %v", err)
	}
	if _, err := s2.Authenticate(api); err != nil {
		t.Errorf("an API token after a restart: %v", err)
	}
	if _, err := s2.Authenticate(sess); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a session after a restart: %v", err)
	}
}

func TestTheStoreFileIsPrivateAndHoldsNoPassword(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	b, _ := os.ReadFile(p) //nolint:gosec // test path
	if strings.Contains(string(b), goodPW) {
		t.Error("a password is stored")
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
}

func TestAStoreOthersCanReadOrTamperedWithIsRefused(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	b, _ := os.ReadFile(p)                     //nolint:gosec // test path
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // the test makes a store others can read
		t.Fatal(err)
	}
	if _, err := open(p, 1000); err == nil {
		t.Error("a store readable by others was opened")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	edit := func(f func(doc map[string]any)) string {
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		f(doc)
		out, _ := json.Marshal(doc)
		return string(out)
	}
	firstUser := func(doc map[string]any) map[string]any { return doc["users"].([]any)[0].(map[string]any) }
	for name, doc := range map[string]string{
		"not json":      "{",
		"unknown field": edit(func(d map[string]any) { d["extra"] = 1 }),
		"unknown role":  edit(func(d map[string]any) { firstUser(d)["role"] = "root" }),
		"low iteration": edit(func(d map[string]any) { firstUser(d)["iter"] = 1 }),
		"short salt":    edit(func(d map[string]any) { firstUser(d)["salt"] = "ab" }),
		"bad version":   edit(func(d map[string]any) { d["version"] = 99 }),
		"trailing data": string(b) + "{}",
	} {
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := open(p, 1000); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestConcurrentLoginsAndChangesAreSafe(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = s.Login("alice", goodPW+" two", "192.0.2.1")
			tok, _ := s.IssueSession("alice")
			_, _ = s.Authenticate(tok)
			_ = s.CreateUser(System, fmt.Sprintf("u%d", i), RoleViewer, goodPW)
		}(i)
	}
	wg.Wait()
	if usersOf(t, s) != 21 {
		t.Errorf("%d users", usersOf(t, s))
	}
}

func TestUsersListsNoSecrets(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	b, _ := json.Marshal(usersOf2(s))
	for _, leak := range []string{"hash", "salt", "iter"} {
		if strings.Contains(strings.ToLower(string(b)), leak) {
			t.Errorf("the user list shows %q: %s", leak, b)
		}
	}
}
