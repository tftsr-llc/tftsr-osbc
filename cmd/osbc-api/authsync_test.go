// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/auth"
)

const syncPW = "correct horse battery"

func syncStore(t *testing.T) *auth.Store {
	t.Helper()
	s, err := auth.NewStoreCost(filepath.Join(t.TempDir(), "auth", "auth.json"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestTheStandbyTakesTheActiveNodesUsersAndTheAuditNamesNoSecret(t *testing.T) {
	a, b := syncStore(t), syncStore(t)
	if err := a.CreateUser(auth.System, "alice", auth.RoleAdmin, syncPW); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateUser(auth.System, "labuser", auth.RoleAdmin, syncPW); err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	adopt := adoptAuthState(b, func(e audit.Event) error { events = append(events, e); return nil }, func(string, ...any) {})
	src := authSource(a)
	doc, sent, err := src()
	if err != nil {
		t.Fatal(err)
	}
	if err := adopt(doc); err != nil {
		t.Fatal(err)
	}
	sent()
	if len(events) != 1 {
		t.Fatalf("%d audit records", len(events))
	}
	e := events[0]
	if e.Action != "auth.sync" || e.Actor != "replication" || e.Result != audit.ResultOK || e.Detail["users"] != "1" || e.Detail["dropped"] != "labuser" {
		t.Fatalf("%+v", e)
	}
	j, _ := json.Marshal(e)
	var x auth.Sync
	_ = json.Unmarshal(doc, &x)
	for _, secret := range []string{x.Users[0].Hash, x.Users[0].Salt, x.Users[0].Epoch} {
		if strings.Contains(string(j), secret) {
			t.Fatal("a secret is in the audit record")
		}
	}
	if !strings.Contains(e.Detail["note"], "is kept beside it as auth.json.dropped") {
		t.Errorf("%q", e.Detail["note"])
	}
	// the same document again changes nothing and is not recorded
	if err := adopt(doc); err != nil || len(events) != 1 {
		t.Fatalf("%v, %d records", err, len(events))
	}
	// a session that only changed is not an audited event either
	if _, _, err := a.LoginSession("alice", syncPW, "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	doc2, _, _ := src()
	if err := adopt(doc2); err != nil || len(events) != 1 {
		t.Fatalf("%v, %d records", err, len(events))
	}
	// a user set aside later is not in the copy, which is made once: the record does not say it is
	if err := b.CreateUser(auth.System, "apart", auth.RoleViewer, syncPW); err != nil {
		t.Fatal(err)
	}
	if err := adopt(doc2); err != nil || len(events) != 2 {
		t.Fatalf("%v, %d records", err, len(events))
	}
	if n := events[1].Detail["note"]; events[1].Detail["dropped"] != "apart" || !strings.Contains(n, "no copy of them was kept") {
		t.Errorf("%+v", events[1])
	}
	// an ordinary deletion on the active node is named, and does not read like a fault
	if err := a.CreateUser(auth.System, "leaver", auth.RoleViewer, syncPW); err != nil {
		t.Fatal(err)
	}
	doc3, _, _ := src()
	if err := adopt(doc3); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteUser(auth.System, "leaver"); err != nil {
		t.Fatal(err)
	}
	doc4, _, _ := src()
	if err := adopt(doc4); err != nil {
		t.Fatal(err)
	}
	if last := events[len(events)-1].Detail; last["dropped"] != "leaver" || last["note"] != "" {
		t.Errorf("%+v", last)
	}
}

func TestTheDocumentOfUsersIsTakenStrictlyAndRefusalsAreWordsNotPaths(t *testing.T) {
	a, b := syncStore(t), syncStore(t)
	_ = a.CreateUser(auth.System, "alice", auth.RoleAdmin, syncPW)
	adopt := adoptAuthState(b, func(audit.Event) error { return nil }, func(string, ...any) {})
	doc, _, _ := authSource(a)()
	for name, d := range map[string]string{
		"unknown field": strings.Replace(string(doc), `"rev"`, `"x":1,"rev"`, 1),
		"trailing":      string(doc) + ` {}`,
		"not json":      `nope`,
		"no admin":      `{"inc":"0123456789abcdef","rev":1,"users":[],"tombs":[],"tokens":[],"sessions":[]}`,
	} {
		err := adopt([]byte(d))
		if err == nil || !strings.HasPrefix(err.Error(), "auth: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := adopt(doc); err != nil {
		t.Fatal(err)
	}
	old := doc
	// an older document of the same run
	_ = a.CreateUser(auth.System, "bob", auth.RoleViewer, syncPW)
	newer, _, _ := authSource(a)()
	if err := adopt(newer); err != nil {
		t.Fatal(err)
	}
	if err := adopt(old); err == nil || !strings.HasPrefix(err.Error(), "auth: ") {
		t.Fatalf("an older document: %v", err)
	}
}

func TestAnAuditFailureIsLoggedAndDoesNotUndoTheSync(t *testing.T) {
	a, b := syncStore(t), syncStore(t)
	_ = a.CreateUser(auth.System, "alice", auth.RoleAdmin, syncPW)
	var logged []string
	adopt := adoptAuthState(b, func(audit.Event) error { return errors.New("log full") }, func(f string, args ...any) { logged = append(logged, fmt.Sprintf(f, args...)) })
	doc, _, _ := authSource(a)()
	if err := adopt(doc); err != nil {
		t.Fatalf("%v", err)
	}
	if len(logged) == 0 {
		t.Fatal("the failure of the log was not logged")
	}
	if _, err := b.Users(auth.System); err != nil {
		t.Fatal(err)
	}
}

func TestTheStandbyGateRefusesUserChangesAndReleasesThemWhenTheNodeTakesOver(t *testing.T) {
	s := syncStore(t)
	_ = s.CreateUser(auth.System, "alice", auth.RoleAdmin, syncPW)
	standby := true
	s.SetStandby(func() bool { return standby })
	if err := s.CreateUser(auth.System, "bob", auth.RoleViewer, syncPW); !errors.Is(err, auth.ErrStandby) {
		t.Fatalf("%v", err)
	}
	standby = false
	if err := s.CreateUser(auth.System, "bob", auth.RoleViewer, syncPW); err != nil {
		t.Fatal(err)
	}
}

func TestAuthSourceGivesNothingWhenTheStoreCannotBeExported(t *testing.T) {
	s := syncStore(t)
	// no administrator yet: there is nothing a standby could take, and the source says so rather than sending a document the standby refuses
	if _, _, err := authSource(s)(); err == nil {
		t.Fatal("a document with no administrator was made")
	}
}
