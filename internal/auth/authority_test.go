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

func principal(t *testing.T, s *Store, name string) Principal {
	t.Helper()
	p, err := login(s, name, goodPW+" two")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// editStore rewrites the store file through a change to its document.
func editStore(t *testing.T, s *Store, p string, f func(doc map[string]any)) {
	t.Helper()
	_ = s.Close()
	b, err := os.ReadFile(p) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	f(doc)
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyAnAdministratorManagesUsersAndTokens(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	mustCreate(t, s, "oscar", RoleOperator)
	mustCreate(t, s, "vera", RoleViewer)
	op, vi := principal(t, s, "oscar"), principal(t, s, "vera")
	for name, err := range map[string]error{
		"create":  s.CreateUser(op, "newuser", RoleViewer, goodPW),
		"reset":   s.ResetPassword(vi, "oscar", "another long password"),
		"setrole": s.SetRole(op, "vera", RoleOperator),
		"delete":  s.DeleteUser(op, "vera"),
		"revoke":  s.RevokeToken(op, "deadbeef"),
	} {
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s by a non-administrator: %v", name, err)
		}
	}
	if _, err := s.Users(op); !errors.Is(err, ErrForbidden) {
		t.Errorf("listing users: %v", err)
	}
	if _, err := s.Tokens(vi, ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("listing tokens: %v", err)
	}
	if _, _, err := s.IssueAPIToken(op, "oscar", "ci", RoleViewer, time.Hour); !errors.Is(err, ErrForbidden) {
		t.Errorf("issuing a token: %v", err)
	}
}

func TestAnAdministratorWhoMustChangeThePasswordCannotManageAnything(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	if err := s.ResetPassword(System, "alice", "a brand new password"); err != nil {
		t.Fatal(err)
	}
	p, err := login(s, "alice", "a brand new password")
	if err != nil || !p.MustChange {
		t.Fatalf("%+v %v", p, err)
	}
	if err := s.CreateUser(p, "newuser", RoleViewer, goodPW); !errors.Is(err, ErrForbidden) {
		t.Errorf("an administrator who must change the password created a user: %v", err)
	}
}

// The roles are fixed and the administrator holds every permission, so the check is exercised with a role that has users.manage and
// nothing else: a role added later must not be able to hand out or touch more than it has.
func TestAUserManagerCannotRaiseOrTouchWhatItDoesNotHold(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	rolePermissions[Role("usermanager")] = map[Permission]bool{PermUsersManage: true}
	defer delete(rolePermissions, Role("usermanager"))
	actor := Principal{Name: "ursula", Role: Role("usermanager"), Kind: "session"}
	if err := s.CreateUser(actor, "newuser", RoleAdmin, goodPW); !errors.Is(err, ErrRoleTooHigh) {
		t.Errorf("a user manager created an administrator: %v", err)
	}
	if err := s.ResetPassword(actor, "alice", "another long password"); !errors.Is(err, ErrRoleTooHigh) {
		t.Errorf("a user manager reset an administrator's password: %v", err)
	}
	if err := s.SetRole(actor, "alice", RoleViewer); !errors.Is(err, ErrRoleTooHigh) {
		t.Errorf("a user manager demoted an administrator: %v", err)
	}
	if err := s.DeleteUser(actor, "alice"); !errors.Is(err, ErrRoleTooHigh) {
		t.Errorf("a user manager deleted an administrator: %v", err)
	}
	if _, _, err := s.IssueAPIToken(actor, "alice", "ci", RoleAdmin, time.Hour); !errors.Is(err, ErrRoleTooHigh) {
		t.Errorf("a user manager issued an administrator's token: %v", err)
	}
}

func TestPasswordChangesEndAPITokensToo(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	mustCreate(t, s, "bob", RoleOperator)
	tokA, _, _ := s.IssueAPIToken(System, "alice", "ci", RoleOperator, time.Hour)
	tokB, _, _ := s.IssueAPIToken(System, "bob", "ci", RoleOperator, time.Hour)
	if _, err := s.ChangePassword("alice", goodPW+" two", "a different password!", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPassword(System, "bob", "another long password"); err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"after a change": tokA, "after a reset": tokB} {
		if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("an API token survived a password change (%s): %v", name, err)
		}
	}
}

func TestAnAPITokenOfAUserWhoMustChangeThePasswordIsRefused(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	mustCreate(t, s, "bob", RoleOperator)
	tok, _, _ := s.IssueAPIToken(System, "bob", "ci", RoleOperator, time.Hour)
	s.mu.Lock()
	s.users["bob"].MustChange = true
	s.mu.Unlock()
	if _, err := s.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("a token worked while its owner must change the password: %v", err)
	}
}

func TestExpiredAPITokensAreDroppedAndDoNotCountAgainstTheLimit(t *testing.T) {
	s, c, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < MaxTokensPerUser; i++ {
		if _, _, err := s.IssueAPIToken(System, "alice", fmt.Sprintf("t%d", i), RoleViewer, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.IssueAPIToken(System, "alice", "one-too-many", RoleViewer, time.Hour); err == nil {
		t.Fatal("the limit was not applied")
	}
	c.advance(2 * time.Hour)
	if _, _, err := s.IssueAPIToken(System, "alice", "fresh", RoleViewer, time.Hour); err != nil {
		t.Errorf("expired tokens still count: %v", err)
	}
	if ts, _ := s.Tokens(System, "alice"); len(ts) != 1 {
		t.Errorf("%d tokens are listed, the expired ones should be gone", len(ts))
	}
}

func TestTwoTokensWithOneIDAreRefusedFromTheStore(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	_, info, _ := s.IssueAPIToken(System, "alice", "ci", RoleViewer, time.Hour)
	_, _, _ = s.IssueAPIToken(System, "alice", "ci2", RoleViewer, time.Hour)
	editStore(t, s, p, func(doc map[string]any) {
		doc["tokens"].([]any)[1].(map[string]any)["id"] = info.ID
		doc["tokens"].([]any)[0].(map[string]any)["id"] = info.ID
	})
	if _, err := open(p, 1000); err == nil {
		t.Error("two tokens with one id were accepted")
	}
}

func TestATokenWithAnImpossibleLifetimeIsRefusedFromTheStore(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	_, _, _ = s.IssueAPIToken(System, "alice", "ci", RoleViewer, time.Hour)
	editStore(t, s, p, func(doc map[string]any) {
		doc["tokens"].([]any)[0].(map[string]any)["expires"] = "2099-01-01T00:00:00Z"
	})
	if _, err := open(p, 1000); err == nil {
		t.Error("a token valid for more than the maximum was accepted from the store")
	}
}

func TestOnlyOneProcessOwnsTheStore(t *testing.T) {
	s, _, p := newTestStore(t)
	if _, err := open(p, 1000); err == nil {
		t.Error("a second store on the same file was opened (two writers)")
	}
	_ = s.Close()
	s2, err := open(p, 1000)
	if err != nil {
		t.Fatalf("after the first closed: %v", err)
	}
	_ = s2.Close()
}

func TestAStoreThatIsALinkIsRefused(t *testing.T) {
	s, _, p := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	_ = s.Close()
	moved := p + ".real"
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, p); err != nil {
		t.Fatal(err)
	}
	if _, err := open(p, 1000); err == nil {
		t.Error("a store that is a symlink was opened")
	}
}

func TestMorePasswordsThePolicyRefuses(t *testing.T) {
	for _, pw := range []string{"admin1234567", "Admin@123456", "123456password", "2024Password!!", "Welcome2024!!", "qwertyuiop1234"} {
		if err := CheckPassword("alice", pw); err == nil {
			t.Errorf("%q was accepted", pw)
		}
	}
	for _, pw := range []string{"line break pass", "c1\u0085control pass"} {
		if err := CheckPassword("alice", pw); err == nil {
			t.Errorf("%q (a separator or C1 control) was accepted", pw)
		}
	}
	// 128 characters, not 128 bytes
	if err := CheckPassword("alice", strings.Repeat("é", 100)+"xyz456"); err != nil {
		t.Errorf("a 106-character password of 2-byte characters: %v", err)
	}
	if err := CheckPassword("alice", strings.Repeat("é", 130)); err == nil {
		t.Error("a 130-character password was accepted")
	}
}

func TestTheTrackersAreBoundedAndTheSourceKeyIsCapped(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < 300; i++ {
		_, _ = s.Login(fmt.Sprintf("user%d", i%7), "wrong password one", fmt.Sprintf("src-%d", i))
	}
	long := strings.Repeat("a", 5000)
	_, _ = s.Login("alice", "wrong password one", long)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.bySource {
		if len(k) > 64 {
			t.Errorf("a %d-byte source key", len(k))
		}
	}
	if len(s.bySource) > maxTrackers || len(s.byPair) > maxTrackers || len(s.byName) > maxTrackers {
		t.Errorf("trackers: %d %d %d", len(s.bySource), len(s.byPair), len(s.byName))
	}
}

func TestAFullTrackerRefusesNewKeysInsteadOfForgettingLocks(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	s.maxTrack = 3
	for i := 0; i < 3; i++ {
		for k := 0; k < MaxSourceFailures; k++ { // three sources, each locked
			_, _ = s.Login(fmt.Sprintf("user%d", k), "guess one two three", fmt.Sprintf("10.0.0.%d", i))
		}
	}
	if _, err := s.Login("alice", goodPW+" two", "10.0.0.9"); !errors.Is(err, ErrLocked) && !errors.Is(err, ErrBusy) && !errors.Is(err, ErrRateLimited) {
		t.Errorf("a new source while every tracker slot holds a lock: %v", err)
	}
	if _, err := s.Login("alice", goodPW+" two", "10.0.0.0"); !errors.Is(err, ErrLocked) && !errors.Is(err, ErrBusy) && !errors.Is(err, ErrRateLimited) {
		t.Errorf("a locked source was forgotten to make room: %v", err)
	}
}

// Input that the policy refuses is a different kind of error from a refusal of the caller, so the API can answer 400 and 403 apart.
func TestInputProblemsAreInvalidErrors(t *testing.T) {
	s, _, _ := newTestStore(t)
	var inv *InvalidError
	if err := CheckPassword("alice", "short"); !errors.As(err, &inv) {
		t.Errorf("a short password: %v", err)
	}
	if err := s.CreateUser(System, "A", RoleViewer, goodPW); !errors.As(err, &inv) {
		t.Errorf("a bad name: %v", err)
	}
	if err := s.CreateUser(System, "bobby", Role("root"), goodPW); !errors.As(err, &inv) {
		t.Errorf("an unknown role: %v", err)
	}
	if _, _, err := s.IssueAPIToken(System, "alice", "bad name!", RoleViewer, time.Hour); !errors.As(err, &inv) {
		t.Errorf("a bad token name: %v", err)
	}
	mustCreate(t, s, "alice", RoleAdmin)
	if _, _, err := s.IssueAPIToken(System, "alice", "ok", RoleViewer, 0); !errors.As(err, &inv) {
		t.Errorf("a zero lifetime: %v", err)
	}
	if err := s.CreateUser(System, "alice", RoleViewer, goodPW); errors.As(err, &inv) {
		t.Errorf("a duplicate is a conflict, not a bad value: %v", err)
	}
	if err := CheckPassword("alice", "short"); err != nil && !strings.HasPrefix(err.Error(), "auth: ") {
		t.Errorf("message %q", err)
	}
}

// A password the policy refuses is not a failed login: the old password was right.
func TestPolicyRejectionsOfANewPasswordDoNotLockTheUser(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < 3*MaxFailures; i++ {
		if _, err := s.ChangePassword("alice", goodPW+" two", "short", "192.0.2.77"); err == nil || errors.Is(err, ErrLocked) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := s.ChangePassword("alice", goodPW+" two", goodPW+" two", "192.0.2.77"); errors.Is(err, ErrLocked) {
		t.Errorf("the same password again after refusals: %v", err)
	}
	if _, err := s.ChangePassword("alice", goodPW+" two", "a different password!", "192.0.2.77"); err != nil {
		t.Errorf("the change after refusals: %v", err)
	}
}

// Logins that are running do not pile up without limit from one address: a holder of a valid account cannot keep every hashing slot busy.
func TestOneSourceCannotKeepManyLoginsRunningAtOnce(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	release := make(chan struct{})
	entered := make(chan struct{}, MaxConcurrentPerSource)
	s.beforeVerified = func() {
		entered <- struct{}{}
		<-release
	}
	var wg sync.WaitGroup
	for i := 0; i < MaxConcurrentPerSource; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.Login("alice", goodPW+" two", "192.0.2.80")
		}()
	}
	for i := 0; i < MaxConcurrentPerSource; i++ {
		<-entered
	}
	if _, err := s.Login("alice", goodPW+" two", "192.0.2.80"); !errors.Is(err, ErrBusy) {
		t.Errorf("one more login from the same address while %d run: %v", MaxConcurrentPerSource, err)
	}
	s.mu.Lock()
	s.beforeVerified = nil
	s.mu.Unlock()
	if _, err := s.Login("alice", goodPW+" two", "192.0.2.81"); err != nil {
		t.Errorf("another address is not held up: %v", err)
	}
	close(release)
	wg.Wait()
	if _, err := s.Login("alice", goodPW+" two", "192.0.2.80"); err != nil {
		t.Errorf("after they finished: %v", err)
	}
}

// Even attempts that succeed are limited over time per address, so credential holders cannot keep every hashing slot busy.
func TestOneSourceCannotMakeMoreThanAMinuteLimitOfAttempts(t *testing.T) {
	s, c, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < MaxAttemptsPerMinute; i++ {
		if _, err := s.Login("alice", goodPW+" two", "192.0.2.90"); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := s.Login("alice", goodPW+" two", "192.0.2.90"); !errors.Is(err, ErrRateLimited) {
		t.Errorf("one more in the same minute: %v", err)
	}
	if _, err := s.Login("alice", goodPW+" two", "192.0.2.91"); err != nil {
		t.Errorf("another address: %v", err)
	}
	c.advance(61 * time.Second)
	if _, err := s.Login("alice", goodPW+" two", "192.0.2.90"); err != nil {
		t.Errorf("a minute later: %v", err)
	}
}

func TestTheStoresClockKeepsItsMonotonicReading(t *testing.T) {
	s, err := open(filepath.Join(t.TempDir(), "state", "auth.json"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	// a wall clock that steps back must not stretch a lock or a window: the default clock carries the monotonic reading
	if !strings.Contains(s.now().String(), "m=") {
		t.Errorf("the default clock has no monotonic reading: %s", s.now())
	}
}

// Times that are kept (and compared with the wall clock after a restart) carry no monotonic reading: a process that slept through a
// suspend must agree with the file about when a session or a token ends.
func TestStoredAndAbsoluteTimesCarryNoMonotonicReading(t *testing.T) {
	s, err := open(filepath.Join(t.TempDir(), "state", "auth.json"), 1000) // the real clock, not the test's
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.CreateUser(System, "alice", RoleAdmin, goodPW); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangePassword("alice", goodPW, goodPW+" two", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.IssueAPIToken(System, "alice", "ci", RoleViewer, time.Hour); err != nil {
		t.Fatal(err)
	}
	tok, err := s.IssueSession("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	has := func(x time.Time) bool { return strings.Contains(x.String(), "m=") }
	for _, u := range s.users {
		if has(u.Created) || has(u.Changed) {
			t.Errorf("a user time carries a monotonic reading: %s %s", u.Created, u.Changed)
		}
	}
	for _, tk := range s.tokens {
		if has(tk.Created) || has(tk.Expires) {
			t.Errorf("a token time carries a monotonic reading: %s %s", tk.Created, tk.Expires)
		}
	}
	for _, se := range s.sessions {
		if has(se.expires) {
			t.Errorf("a session expiry carries a monotonic reading: %s", se.expires)
		}
	}
}

// Too many attempts in a minute is a different answer from too many at once: it says to wait a minute, not two seconds.
func TestTheMinuteLimitHasItsOwnError(t *testing.T) {
	s, _, _ := newTestStore(t)
	mustCreate(t, s, "alice", RoleAdmin)
	for i := 0; i < MaxAttemptsPerMinute; i++ {
		_, _ = s.Login("alice", goodPW+" two", "192.0.2.95")
	}
	_, err := s.Login("alice", goodPW+" two", "192.0.2.95")
	if !errors.Is(err, ErrRateLimited) || errors.Is(err, ErrBusy) {
		t.Errorf("%v", err)
	}
}
