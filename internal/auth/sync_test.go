// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pair makes the stores of two nodes that share one clock. Node a is the one that has made the users.
func pair(t *testing.T) (a, b *Store, c *clock, pa, pb string) {
	t.Helper()
	a, c, pa = newTestStore(t)
	b, _, pb = newTestStore(t)
	b.now = c.now
	return
}

// replicate does what the sender and the receiver do, with the document going through its wire form.
func replicate(t *testing.T, from, to *Store) AdoptResult {
	t.Helper()
	x, err := from.Export()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	y, err := ParseSync(doc)
	if err != nil {
		t.Fatal(err)
	}
	r, err := to.Adopt(y)
	if err != nil {
		t.Fatal(err)
	}
	from.MarkSent(x)
	return r
}

func adoptErr(t *testing.T, from, to *Store, edit func(*Sync)) error {
	t.Helper()
	x, err := from.Export()
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(x)
	var y Sync
	if err := json.Unmarshal(doc, &y); err != nil {
		t.Fatal(err)
	}
	edit(&y)
	_, err = to.Adopt(y)
	return err
}

func TestASessionIssuedOnNodeAIsValidOnNodeBAfterTheSync(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	p, tok, err := a.LoginSession("alice", goodPW+" two", "192.0.2.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("known to node B before the sync: %v", err)
	}
	replicate(t, a, b)
	got, err := b.Authenticate(tok)
	if err != nil || got != p {
		t.Fatalf("node B: %+v, %v (want %+v)", got, err, p)
	}
	// the same credentials work on node B, and a new session there works
	if _, bt, err := b.LoginSession("alice", goodPW+" two", "192.0.2.9"); err != nil || bt == "" {
		t.Fatalf("login on B: %v", err)
	}
}

func TestAnAPITokenIssuedOnNodeAIsValidOnNodeB(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	tok, info, err := a.IssueAPIToken(System, "alice", "automation", RoleOperator, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	p, err := b.Authenticate(tok)
	if err != nil || p.Kind != "api" || p.Role != RoleOperator || p.TokenID != info.ID {
		t.Fatalf("%+v %v", p, err)
	}
	if err := a.RevokeToken(System, info.ID); err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	if _, err := b.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("a revoked token on B: %v", err)
	}
}

func TestALogoutPasswordChangeResetAndDeleteReachTheOtherNode(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "root1", RoleAdmin)
	mustCreate(t, a, "bob", RoleOperator)
	mustCreate(t, a, "carol", RoleViewer)
	mustCreate(t, a, "dave", RoleViewer)
	login := func(n string) string {
		_, tok, err := a.LoginSession(n, goodPW+" two", "192.0.2.9")
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tBob, tCarol, tDave, tRoot := login("bob"), login("carol"), login("dave"), login("root1")
	replicate(t, a, b)
	for _, tk := range []string{tBob, tCarol, tDave, tRoot} {
		if _, err := b.Authenticate(tk); err != nil {
			t.Fatalf("before: %v", err)
		}
	}
	_ = a.Logout(tRoot)
	if _, err := a.ChangePassword("bob", goodPW+" two", goodPW+" three", "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	if err := a.ResetPassword(System, "carol", goodPW+" four"); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteUser(System, "dave"); err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	for n, tk := range map[string]string{"logout": tRoot, "change": tBob, "reset": tCarol, "delete": tDave} {
		if _, err := b.Authenticate(tk); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: a session of the old state is still good on B: %v", n, err)
		}
	}
	if _, err := b.Login("bob", goodPW+" three", "192.0.2.9"); err != nil {
		t.Fatalf("the new password on B: %v", err)
	}
	if _, err := b.Login("bob", goodPW+" two", "192.0.2.9"); err == nil {
		t.Fatal("the old password works on B")
	}
	if _, err := b.Login("dave", goodPW+" two", "192.0.2.9"); err == nil {
		t.Fatal("a deleted user logs in on B")
	}
}

func TestADeletedUserIsNotBroughtBackByAnOlderCopyOrByReCreation(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "root1", RoleAdmin)
	mustCreate(t, a, "eve", RoleOperator)
	_, tok, _ := a.LoginSession("eve", goodPW+" two", "192.0.2.9")
	replicate(t, a, b)
	if err := a.DeleteUser(System, "eve"); err != nil {
		t.Fatal(err)
	}
	x, _ := a.Export()
	if len(x.Tombs) != 1 || x.Tombs[0].Name != "eve" {
		t.Fatalf("no tombstone: %+v", x.Tombs)
	}
	// a document that holds the user next to a newer tombstone of it is not taken
	err := adoptErr(t, a, b, func(y *Sync) {
		y.Users = append(y.Users, user{Name: "eve", Role: RoleAdmin, Salt: strings.Repeat("ab", 16), Hash: strings.Repeat("cd", 64), Iter: 1000, Created: time.Now(), Changed: time.Now(), Rev: 1, Epoch: strings.Repeat("0", 16)})
	})
	if err == nil {
		t.Fatal("a user was brought back next to its tombstone")
	}
	// created again under the same name, the old session stays dead
	mustCreate(t, a, "eve", RoleAdmin)
	replicate(t, a, b)
	if _, err := b.Authenticate(tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("a session of the deleted user works for the new one: %v", err)
	}
	x, _ = a.Export()
	for _, tb := range x.Tombs {
		if tb.Name == "eve" {
			t.Fatal("the tombstone stays beside a live user")
		}
	}
}

func TestTheStandbyRefusesChangesToUsersAndTokensButNotLoginOrLogout(t *testing.T) {
	_, b, _, _, _ := pair(t)
	mustCreate(t, b, "alice", RoleAdmin)
	tok, info, err := b.IssueAPIToken(System, "alice", "t", RoleViewer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, _ := b.LoginSession("alice", goodPW+" two", "192.0.2.9")
	standby := true
	b.SetStandby(func() bool { return standby })
	checks := map[string]error{
		"create": b.CreateUser(System, "bob", RoleViewer, goodPW),
		"reset":  b.ResetPassword(System, "alice", goodPW+" nine"),
		"role":   b.SetRole(System, "alice", RoleViewer),
		"delete": b.DeleteUser(System, "alice"),
		"revoke": b.RevokeToken(System, info.ID),
	}
	_, _, checks["issue"] = b.IssueAPIToken(System, "alice", "x", RoleViewer, time.Hour)
	_, checks["change"] = b.ChangePassword("alice", goodPW+" two", goodPW+" ten", "192.0.2.9")
	for n, err := range checks {
		if !errors.Is(err, ErrStandby) {
			t.Errorf("%s on the standby: %v", n, err)
		}
	}
	if _, err := b.Login("alice", goodPW+" two", "192.0.2.9"); err != nil {
		t.Fatalf("login on the standby: %v", err)
	}
	if _, err := b.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	if err := b.Logout(sess); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Users(System); err != nil {
		t.Fatal(err)
	}
	standby = false
	if err := b.CreateUser(System, "bob", RoleViewer, goodPW); err != nil {
		t.Fatalf("after taking over: %v", err)
	}
}

func TestAStandbyThatLogsInDoesNotUpgradeTheHashOfAUser(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	replicate(t, a, b)
	b.SetStandby(func() bool { return true })
	b.iter = 2000 // another cost than the hash was made with: an active node would remake it
	before, _ := b.Export()
	if _, err := b.Login("alice", goodPW+" two", "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	after, _ := b.Export()
	if before.Rev != after.Rev || before.Users[0].Hash != after.Users[0].Hash {
		t.Fatal("the standby changed a user")
	}
}

func TestFirstFormationTheActiveNodesSetWinsAndTheOthersAreKeptApart(t *testing.T) {
	a, b, _, _, pb := pair(t)
	mustCreate(t, a, "admin", RoleAdmin)
	mustCreate(t, a, "ops", RoleOperator)
	mustCreate(t, b, "admin", RoleAdmin)
	if err := b.ResetPassword(System, "admin", "a different passphrase 1"); err != nil {
		t.Fatal(err)
	}
	mustCreate(t, b, "labuser", RoleOperator)
	r := replicate(t, a, b)
	if len(r.Dropped) != 1 || r.Dropped[0] != "labuser" || !r.Changed {
		t.Fatalf("%+v", r)
	}
	if usersOf(t, b) != 2 {
		t.Fatalf("users on B: %v", usersOf2(b))
	}
	if _, err := b.Login("admin", goodPW+" two", "192.0.2.9"); err != nil {
		t.Fatalf("the active node's password is not B's: %v", err)
	}
	if _, err := b.Login("labuser", goodPW+" two", "192.0.2.9"); err == nil {
		t.Fatal("a user only B had survived")
	}
	fi, err := os.Stat(pb + ".dropped")
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("no private copy of what was set aside: %v %v", fi, err)
	}
	// the copy is made once: a later sync does not overwrite it
	first, _ := os.ReadFile(pb + ".dropped") //nolint:gosec // a test file
	mustCreate(t, b, "second", RoleViewer)
	replicate(t, a, b)
	again, _ := os.ReadFile(pb + ".dropped") //nolint:gosec // a test file
	if string(first) != string(again) {
		t.Fatal("the first copy was overwritten")
	}
}

func TestAnAdoptedSetIsKeptAcrossARestart(t *testing.T) {
	a, b, _, _, pb := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	_ = a.DeleteUser(System, "alice") // must fail: the last administrator
	mustCreate(t, a, "bob", RoleViewer)
	_ = a.DeleteUser(System, "bob")
	tok, _, _ := a.IssueAPIToken(System, "alice", "k", RoleViewer, time.Hour)
	replicate(t, a, b)
	rev := b.rev
	_ = b.Close()
	b2, err := open(pb, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b2.Close() }()
	b2.now = a.now
	if _, err := b2.Authenticate(tok); err != nil {
		t.Fatalf("the API token after a restart: %v", err)
	}
	x, _ := b2.Export()
	if x.Rev != rev || len(x.Tombs) != 1 {
		t.Fatalf("rev %d (want %d), tombs %d", x.Rev, rev, len(x.Tombs))
	}
	if err := b2.CreateUser(System, "next", RoleViewer, goodPW); err != nil {
		t.Fatal(err)
	}
	y, _ := b2.Export()
	if y.Rev <= rev {
		t.Fatalf("a change on the node that took over did not go above the revision it had adopted: %d <= %d", y.Rev, rev)
	}
}

func TestAdoptRefusesWhatCannotBeRight(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	mustCreate(t, a, "bob", RoleViewer)
	_, _, _ = a.IssueAPIToken(System, "bob", "t", RoleViewer, time.Hour)
	replicate(t, a, b)
	cases := map[string]func(*Sync){
		"no administrator":       func(y *Sync) { y.Users[0].Role, y.Users[1].Role = RoleViewer, RoleViewer },
		"no users":               func(y *Sync) { y.Users, y.Tokens, y.Sessions = nil, nil, nil },
		"a role that is none":    func(y *Sync) { y.Users[1].Role = "root" },
		"a user twice":           func(y *Sync) { y.Users = append(y.Users, y.Users[0]) },
		"a bad name":             func(y *Sync) { y.Users[1].Name = "Bad Name" },
		"a short hash":           func(y *Sync) { y.Users[1].Hash = "abcd" },
		"a short salt":           func(y *Sync) { y.Users[1].Salt = "ab" },
		"an iteration count":     func(y *Sync) { y.Users[1].Iter = 1 },
		"a huge iteration count": func(y *Sync) { y.Users[1].Iter = MaxIterations + 1 },
		"no epoch":               func(y *Sync) { y.Users[1].Epoch = "" },
		"a token of nobody":      func(y *Sync) { y.Tokens[0].Owner = "nobody" },
		"a token above its owner": func(y *Sync) {
			y.Tokens[0].Role = RoleAdmin
		},
		"a token hash":      func(y *Sync) { y.Tokens[0].Hash = "zz" },
		"a token that long": func(y *Sync) { y.Tokens[0].Expires = y.Tokens[0].Created.Add(MaxAPITokenTTL + time.Hour) },
		"a token twice":     func(y *Sync) { y.Tokens = append(y.Tokens, y.Tokens[0]) },
		"a bad tombstone":   func(y *Sync) { y.Tombs = append(y.Tombs, tomb{Name: "BAD NAME", Rev: 1}) },
		"too many users": func(y *Sync) {
			for i := 0; i <= MaxSyncUsers; i++ {
				u := y.Users[1]
				u.Name = fmt.Sprintf("user%03d", i)
				y.Users = append(y.Users, u)
			}
		},
		"too many tokens": func(y *Sync) {
			for i := 0; i <= MaxSyncTokens; i++ {
				tk := y.Tokens[0]
				tk.ID, tk.Hash = fmt.Sprintf("%016x", i), fmt.Sprintf("%064x", i+1)
				y.Tokens = append(y.Tokens, tk)
			}
		},
		"too many sessions": func(y *Sync) {
			for i := 0; i <= MaxSyncSessions; i++ {
				y.Sessions = append(y.Sessions, SyncSession{Hash: fmt.Sprintf("%064x", i+1), User: "alice", Epoch: y.Users[0].Epoch, Expires: time.Now().Add(time.Minute)})
			}
		},
		"a session hash": func(y *Sync) {
			y.Sessions = append(y.Sessions, SyncSession{Hash: "nothex", User: "alice", Epoch: y.Users[0].Epoch, Expires: time.Now().Add(time.Minute)})
		},
		"a forged external administrator": func(y *Sync) {
			y.Sessions = append(y.Sessions, SyncSession{Hash: fmt.Sprintf("%064x", 7), User: "alice", Epoch: "", Expires: time.Now().Add(time.Minute), Ext: &SyncExt{Name: "ldap:x", Realm: "ldap", Role: "root"}})
		},
		"an external session of another name": func(y *Sync) {
			y.Sessions = append(y.Sessions, SyncSession{Hash: fmt.Sprintf("%064x", 7), User: "ldap:y", Expires: time.Now().Add(time.Minute), Ext: &SyncExt{Name: "ldap:x", Realm: "ldap", Role: RoleAdmin}})
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			before, _ := b.Export()
			if err := adoptErr(t, a, b, edit); err == nil {
				t.Fatal("taken")
			}
			after, _ := b.Export()
			if before.Rev != after.Rev || len(before.Users) != len(after.Users) || len(before.Tokens) != len(after.Tokens) {
				t.Fatal("a refused document changed the store")
			}
		})
	}
}

func TestAdoptHoldsTheOrderOfTheSameIncarnationAndTakesAnotherOne(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	old, _ := a.Export()
	mustCreate(t, a, "bob", RoleViewer)
	replicate(t, a, b)
	if _, err := b.Adopt(old); !errors.Is(err, ErrStaleSync) {
		t.Fatalf("an older document of the same incarnation: %v", err)
	}
	if usersOf(t, b) != 2 {
		t.Fatal("the older document was applied")
	}
	// after a restart or a failover the other node's numbers start again, and it is the owner
	c, _, _ := newTestStore(t)
	c.now = a.now
	mustCreate(t, c, "alice", RoleAdmin)
	x, _ := c.Export()
	x.Rev = 1
	for i := range x.Users {
		x.Users[i].Rev = 1
	}
	if _, err := b.Adopt(x); err != nil {
		t.Fatalf("a document of another incarnation with a lower number: %v", err)
	}
	if usersOf(t, b) != 1 {
		t.Fatal("not applied")
	}
	// the same document twice is not an error
	if _, err := b.Adopt(x); err != nil {
		t.Fatal(err)
	}
}

func TestFailoverTheNewActiveNodesCopyIsTheOwnerAndSessionsSurviveBothWays(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	_, tokA, _ := a.LoginSession("alice", goodPW+" two", "192.0.2.9")
	replicate(t, a, b)
	// switchover: B is the active node now. It makes a user and a session; A hears it
	if err := b.CreateUser(System, "bob", RoleViewer, goodPW); err != nil {
		t.Fatal(err)
	}
	_, tokB, _ := b.LoginSession("alice", goodPW+" two", "192.0.2.9")
	replicate(t, b, a)
	for _, tk := range []string{tokA, tokB} {
		if _, err := a.Authenticate(tk); err != nil {
			t.Fatalf("after the hand back: %v", err)
		}
	}
	if usersOf(t, a) != 2 {
		t.Fatal("the user made on B did not reach A")
	}
}

func TestASessionMadeOnTheStandbyIsKeptWhenTheActiveNodesSetArrives(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	replicate(t, a, b)
	_, local, err := b.LoginSession("alice", goodPW+" two", "192.0.2.9")
	if err != nil {
		t.Fatal(err)
	}
	_, onA, _ := a.LoginSession("alice", goodPW+" two", "192.0.2.9")
	replicate(t, a, b)
	for _, tk := range []string{local, onA} {
		if _, err := b.Authenticate(tk); err != nil {
			t.Fatalf("a session was lost: %v", err)
		}
	}
	// B takes over and tells A: the session it made is on A now, and is no longer one that only B knows
	replicate(t, b, a)
	if _, err := a.Authenticate(local); err != nil {
		t.Fatalf("a session of the node that took over is not known to the other: %v", err)
	}
	// once it was sent it is the sender's word that counts: a logout on B, then B hears A (the old node A is the active node again)
	_ = a.Logout(local)
	replicate(t, a, b)
	if _, err := b.Authenticate(local); err == nil {
		t.Fatal("a session that was sent is kept after the other node dropped it")
	}
}

func TestALogoutOnTheStandbyIsNotUndoneByTheNextSync(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	_, tok, _ := a.LoginSession("alice", goodPW+" two", "192.0.2.9")
	replicate(t, a, b)
	_ = b.Logout(tok)
	replicate(t, a, b)
	if _, err := b.Authenticate(tok); err == nil {
		t.Fatal("a session that was ended on the standby came back")
	}
}

func TestSessionsOfSingleSignOnAreReplicatedAndEnded(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	p, tok, err := a.StartExternal(External{Name: "ldap:carol", Realm: "ldap", Role: RoleOperator, RoleSource: "group x"})
	if err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	got, err := b.Authenticate(tok)
	if err != nil || got != p {
		t.Fatalf("%+v %v", got, err)
	}
	a.EndExternalSessions()
	replicate(t, a, b)
	if _, err := b.Authenticate(tok); err == nil {
		t.Fatal("an ended single sign-on session lives on B")
	}
}

func TestExpiredSessionsAreNotSentAndALongLifeIsCut(t *testing.T) {
	a, b, c, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	_, old, _ := a.LoginSession("alice", goodPW+" two", "192.0.2.9")
	c.advance(SessionTTL + time.Minute)
	_, fresh, _ := a.LoginSession("alice", goodPW+" two", "192.0.2.9")
	x, _ := a.Export()
	if len(x.Sessions) != 1 {
		t.Fatalf("%d sessions exported", len(x.Sessions))
	}
	replicate(t, a, b)
	if _, err := b.Authenticate(old); err == nil {
		t.Fatal("an expired session was taken")
	}
	if _, err := b.Authenticate(fresh); err != nil {
		t.Fatal(err)
	}
	// a session that claims to live for a year lives for the time a session can
	x.Sessions[0].Expires = c.now().Add(365 * 24 * time.Hour)
	if _, err := b.Adopt(x); err != nil {
		t.Fatal(err)
	}
	c.advance(SessionTTL + time.Minute)
	if _, err := b.Authenticate(fresh); err == nil {
		t.Fatal("a session outlived the time a session can live")
	}
}

func TestTheNumbersOfUsersTokensAndSessionsAreCapped(t *testing.T) {
	a, _, _, _, _ := pair(t)
	mustCreate(t, a, "root1", RoleAdmin)
	for i := 1; i < MaxSyncUsers; i++ {
		u := *a.users["root1"] // the cost of 200 password hashes is not what is tested
		u.Name, u.Role = fmt.Sprintf("user%03d", i), RoleViewer
		a.users[u.Name] = &u
	}
	err := a.CreateUser(System, "oneover", RoleViewer, goodPW)
	var inv *InvalidError
	if !errors.As(err, &inv) {
		t.Fatalf("the %dth user: %v", MaxSyncUsers+1, err)
	}
	for i := 0; i < MaxSyncTokens; i++ { // written straight in: a thousand saves of the store are not what is tested
		h := fmt.Sprintf("%064x", i+1)
		a.tokens[h] = &apiToken{ID: fmt.Sprintf("%016x", i), Name: "t", Owner: "user001", Role: RoleViewer, Hash: h, Created: a.now(), Expires: a.now().Add(time.Hour)}
	}
	if _, _, err := a.IssueAPIToken(System, "root1", "one-over", RoleViewer, time.Hour); !errors.As(err, &inv) {
		t.Fatalf("a token over the cap: %v", err)
	}
}

func TestStoreFileOfAnOlderBuildGetsRevisionsAndEpochs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	p := filepath.Join(dir, "auth.json")
	s, err := open(p, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(System, "alice", RoleAdmin, goodPW); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	raw, _ := os.ReadFile(p) //nolint:gosec // a test file
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	delete(m, "revision")
	us := m["users"].([]any)
	delete(us[0].(map[string]any), "rev")
	delete(us[0].(map[string]any), "epoch")
	raw, _ = json.Marshal(m)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = open(p, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	x, err := s.Export()
	if err != nil || x.Users[0].Epoch == "" || x.Users[0].Rev == 0 || x.Rev == 0 {
		t.Fatalf("%+v %v", x, err)
	}
}

func TestParseSyncIsStrict(t *testing.T) {
	a, _, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	x, _ := a.Export()
	doc, _ := json.Marshal(x)
	if _, err := ParseSync(doc); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSync(append(append([]byte(nil), doc...), []byte(` {}`)...)); err == nil {
		t.Fatal("data after the document")
	}
	if _, err := ParseSync([]byte(strings.Replace(string(doc), `"rev"`, `"surprise":1,"rev"`, 1))); err == nil {
		t.Fatal("an unknown field")
	}
	if _, err := ParseSync([]byte(`[]`)); err == nil {
		t.Fatal("not an object")
	}
}

func TestTheExportedDocumentIsTheOnlyPlaceSecretsGoAndNoErrorCarriesThem(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	x, _ := a.Export()
	hash := x.Users[0].Hash
	err := adoptErr(t, a, b, func(y *Sync) { y.Users[0].Salt = "zz" })
	if err == nil || strings.Contains(err.Error(), hash) || strings.Contains(err.Error(), "zz") {
		t.Fatalf("%v", err)
	}
}

func TestADocumentAtEveryCapFitsAFrameOfTheTransport(t *testing.T) {
	const frame = 1<<20 + 64*1024 // ha.MaxSyncFrame
	a, _, _, _, _ := pair(t)
	mustCreate(t, a, "root1", RoleAdmin)
	long := strings.Repeat("a", 31)
	for i := 1; i < MaxSyncUsers; i++ {
		u := *a.users["root1"]
		u.Name, u.Role, u.Rev = fmt.Sprintf("u%s%03d", long[:27], i), RoleViewer, uint64(i+1)
		a.users[u.Name] = &u
	}
	for i := 0; i < MaxSyncTokens; i++ {
		h := fmt.Sprintf("%064x", i+1)
		a.tokens[h] = &apiToken{ID: fmt.Sprintf("%016x", i), Name: strings.Repeat("n", 64), Owner: "root1", Role: RoleViewer, Hash: h, Created: a.now(), Expires: a.now().Add(time.Hour)}
	}
	for i := 0; i < MaxSyncSessions; i++ {
		h := fmt.Sprintf("%064x", i+1)
		a.sessions[h] = &session{user: "ldap:" + strings.Repeat("x", 58), seq: uint64(i), expires: a.now().Add(time.Hour), ext: &External{Name: "ldap:" + strings.Repeat("x", 58), Realm: "ldap", Role: RoleAdmin, RoleSource: strings.Repeat("g", 700)}}
	}
	for i := 0; i < MaxTombstones; i++ {
		a.tombs[fmt.Sprintf("t%s%03d", long[:27], i)] = tomb{Name: fmt.Sprintf("t%s%03d", long[:27], i), Rev: 1, At: a.now()}
	}
	x, err := a.Export()
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(x)
	if len(doc) > frame-1024 {
		t.Fatalf("a document at the caps is %d bytes, a frame holds %d", len(doc), frame)
	}
	t.Logf("a document at every cap: %d bytes of %d", len(doc), frame)
}

func TestAdoptRefusesRevisionsThatWedgeAndTokensFromTheFuture(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	_, _, _ = a.IssueAPIToken(System, "alice", "t", RoleViewer, time.Hour)
	for name, edit := range map[string]func(*Sync){
		"a huge revision":   func(y *Sync) { y.Rev = 1 << 60 },
		"a user above it":   func(y *Sync) { y.Users[0].Rev = y.Rev + 1 },
		"a tombstone above": func(y *Sync) { y.Tombs = append(y.Tombs, tomb{Name: "gone", Rev: y.Rev + 1, At: time.Now()}) },
		"a token from 2100": func(y *Sync) {
			y.Tokens[0].Created = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
			y.Tokens[0].Expires = y.Tokens[0].Created.Add(time.Hour)
		},
	} {
		if err := adoptErr(t, a, b, edit); err == nil {
			t.Errorf("%s taken", name)
		}
	}
}

func TestAnActiveNodeDoesNotAdoptAndAStandbyGateIsCheckedUnderTheLock(t *testing.T) {
	a, b, _, _, _ := pair(t)
	mustCreate(t, a, "alice", RoleAdmin)
	on := false
	b.SetStandby(func() bool { return on })
	x, _ := a.Export()
	if _, err := b.Adopt(x); !errors.Is(err, ErrNotStandby) {
		t.Fatalf("a node that is not the standby took a document: %v", err)
	}
	on = true
	if _, err := b.Adopt(x); err != nil {
		t.Fatal(err)
	}
}

// The operator of the standby is told what the first document of the pair does to the accounts of this node: before it (nothing taken yet) and after.
func TestTheStoreKnowsWhatThePairDidToItsAccounts(t *testing.T) {
	a, b, c, _, pb := pair(t)
	mustCreate(t, a, "admin", RoleAdmin)
	c.advance(time.Minute)
	mustCreate(t, b, "admin", RoleAdmin)
	mustCreate(t, b, "labuser", RoleOperator)
	if n := b.Joined(); n == nil || !n.Own {
		t.Fatalf("no document was taken yet: %+v", n)
	}
	replicate(t, a, b)
	if n := a.Joined(); n == nil || n.Own || !n.At.IsZero() {
		t.Errorf("the users of the node that sent them are the pair's now: %+v", n)
	}
	want := Joined{At: c.now().UTC(), SetAside: 1, Replaced: 1, Kept: true}
	check := func(when string, s *Store) {
		t.Helper()
		if n := s.Joined(); n == nil || !n.At.Equal(want.At) || n.SetAside != want.SetAside || n.Replaced != want.Replaced || n.Kept != want.Kept || n.Own {
			t.Errorf("%s: %+v, want %+v", when, n, want)
		}
	}
	check("after the first document", b)
	fi, err := os.Stat(pb + ".joined")
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	// what the active node's operator does afterwards is no news to tell: a new user, another password, a user deleted
	c.advance(time.Hour)
	mustCreate(t, a, "ops", RoleOperator)
	if err := a.ResetPassword(System, "admin", "a different passphrase 1"); err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	if err := a.DeleteUser(System, "ops"); err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	check("after ordinary changes", b)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := open(pb, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	check("after a restart", again)
	// joined to another pair, or both nodes changed users while apart: users go that nobody deleted
	again.now = c.now
	mustCreate(t, again, "apart", RoleViewer)
	c.advance(time.Hour)
	replicate(t, a, again)
	want = Joined{At: c.now().UTC(), SetAside: 1} // the copy is the one of the first time: it has not this user
	check("a user nobody deleted was set aside", again)
}

// A pair that is in step when it gets this release has nothing to be told, and a note that cannot be written never keeps the users from being taken.
func TestAPairInStepHasNoNewsAndTheNoteNeverStopsTheSync(t *testing.T) {
	a, b, _, _, pb := pair(t)
	mustCreate(t, a, "admin", RoleAdmin)
	replicate(t, a, b)
	if err := os.Remove(pb + ".joined"); err != nil {
		t.Fatal(err)
	}
	// as after the upgrade to the release that writes the note: whether the users are the pair's is not known, so nothing is said
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := open(pb, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if n := b.Joined(); n != nil {
		t.Errorf("%+v", n)
	}
	// a password changed while this node was away is a change of the pair's user, not another user
	if err := a.ResetPassword(System, "admin", "a different passphrase 1"); err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	if n := b.Joined(); n == nil || n.SetAside != 0 || n.Replaced != 0 {
		t.Errorf("%+v", n)
	}

	a, b, _, _, pb = pair(t)
	mustCreate(t, a, "admin", RoleAdmin)
	if err := os.Remove(pb + ".joined"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pb+".joined", 0o700); err != nil {
		t.Fatal(err)
	}
	replicate(t, a, b)
	if usersOf(t, b) != 1 || b.Joined() == nil {
		t.Errorf("the users were not taken: %v %+v", usersOf2(b), b.Joined())
	}
	// a note that cannot be read: something was taken, and nothing is made up about it
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := open(pb, 1000)
	if err != nil {
		t.Fatalf("a bad note keeps the store from opening: %v", err)
	}
	defer func() { _ = again.Close() }()
	if n := again.Joined(); n == nil || !n.At.IsZero() || n.SetAside != 0 {
		t.Errorf("%+v", n)
	}
}

// A node that was only ever active told its users to the other one. When it becomes the standby it takes them back, with what was changed since: no news.
func TestANodeThatWasOnlyActiveHasNoNewsAsAStandby(t *testing.T) {
	a, b, c, pa, _ := pair(t)
	mustCreate(t, a, "admin", RoleAdmin)
	mustCreate(t, a, "ops", RoleOperator)
	replicate(t, a, b)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a, err := open(pa, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	a.now = c.now
	if n := a.Joined(); n == nil || n.Own {
		t.Errorf("after a restart: %+v", n)
	}
	if err := b.ResetPassword(System, "admin", "a different passphrase 1"); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteUser(System, "ops"); err != nil {
		t.Fatal(err)
	}
	replicate(t, b, a)
	if n := a.Joined(); n == nil || n.Own || n.SetAside+n.Replaced != 0 {
		t.Errorf("%+v", n)
	}
}

// A copy that was made for a change that then failed is taken away, so that the next try makes it again and says so.
func TestTheCopyOfAFailedSyncDoesNotStay(t *testing.T) {
	_, b, _, _, pb := pair(t)
	mustCreate(t, b, "admin", RoleAdmin)
	made, err := b.keepDropped()
	if err != nil || !made {
		t.Fatalf("%v %v", made, err)
	}
	if made, err := b.keepDropped(); err != nil || made {
		t.Errorf("the second time nothing is written: %v %v", made, err)
	}
	if err := os.Remove(pb + ".dropped"); err != nil {
		t.Fatal(err)
	}
	a, _, _ := newTestStore(t)
	mustCreate(t, a, "other", RoleAdmin)
	x, err := a.Export()
	if err != nil {
		t.Fatal(err)
	}
	good := b.path
	b.path = filepath.Join(t.TempDir(), "auth.json")
	if err := os.Mkdir(b.path, 0o700); err != nil { // the store cannot be put in place of a folder
		t.Fatal(err)
	}
	if _, err := b.Adopt(x); err == nil {
		t.Fatal("adopted")
	}
	if _, err := os.Stat(b.path + ".dropped"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the copy stayed: %v", err)
	}
	b.path = good
	if r, err := b.Adopt(x); err != nil || !r.Kept {
		t.Errorf("%+v %v", r, err)
	}
}

// A user deleted on the active node is no user set aside: its hash is not kept, and the one copy there is stays free for a user nobody deleted.
func TestADeletedUserDoesNotUseUpTheCopy(t *testing.T) {
	a, b, _, _, pb := pair(t)
	mustCreate(t, a, "admin", RoleAdmin)
	mustCreate(t, a, "ops", RoleOperator)
	replicate(t, a, b)
	if err := a.DeleteUser(System, "ops"); err != nil {
		t.Fatal(err)
	}
	r := replicate(t, a, b)
	if len(r.Dropped) != 1 || r.SetAside != 0 || r.Kept {
		t.Errorf("a deletion: %+v", r)
	}
	if _, err := os.Stat(pb + ".dropped"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the deleted user's hash is kept: %v", err)
	}
	mustCreate(t, b, "apart", RoleViewer)
	r = replicate(t, a, b)
	if len(r.Dropped) != 1 || r.SetAside != 1 || !r.Kept {
		t.Errorf("a user nobody deleted: %+v", r)
	}
	if doc, err := os.ReadFile(pb + ".dropped"); err != nil || !strings.Contains(string(doc), `"apart"`) { //nolint:gosec // a test file
		t.Errorf("the user is not in the copy: %v", err)
	}
}
