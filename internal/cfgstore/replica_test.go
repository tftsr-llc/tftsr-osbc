// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// standbyStore is a store that runs pairNode and is the standby of its pair.
func standbyStore(t *testing.T) (*Store, *fakeApplier, string, *bool) {
	t.Helper()
	s, fa, _, dir := newStore(t)
	if _, err := commitCfg(t, s, pairNode(), 0); err != nil {
		t.Fatal(err)
	}
	on := true
	s.SetStandby(func() bool { return on })
	return s, fa, dir, &on
}

// offerOf is what the active node sends for c: the shared part and its digest.
func offerOf(t *testing.T, c config.Config) ([]byte, string) {
	t.Helper()
	sh, _, err := config.Split(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(sh)
	if err != nil {
		t.Fatal(err)
	}
	return b, sh.Digest()
}

func sharedChanged() config.Config {
	c := pairNode()
	c.Trunks[0].Port = 5070
	return c
}

func localChanged() config.Config {
	c := pairNode()
	c.Interfaces[1].Addresses = []string{"192.0.2.12/24", "192.0.2.13/24"}
	return c
}

func TestTheStandbyRefusesAChangeOfTheSharedPartButTakesItsOwn(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	_, err := s.SetCandidate("alice", s.CandidateRevision(), sharedChanged())
	if !errors.Is(err, ErrStandby) || !strings.Contains(err.Error(), "active node") {
		t.Fatalf("want ErrStandby that says where to change it, got %v", err)
	}
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), localChanged()); err != nil {
		t.Fatalf("a change of the node's own part: %v", err)
	}
	if _, err := s.Commit("alice", s.CandidateRevision(), 0); err != nil && errors.Is(err, ErrStandby) {
		t.Fatalf("the node's own change was refused at the commit: %v", err)
	}
}

// The fence is the node's own part: a standby whose partner is dead can remove it (the way out when the controller of the partner wrongly says that it is on), but
// cannot change what the site chose to do without one.
func TestAStandbyCanRemoveItsOwnFence(t *testing.T) {
	s, _, _, on := standbyStore(t)
	*on = false
	with := pairNode()
	with.HA.Fence = &config.HAFence{Method: "ipmi", Address: "10.0.0.60", User: "fence", CredentialsFile: "/etc/osbc-ha/fence.cred", SystemGUID: "1111aaaa-bbbb-cccc-dddd-eeeeffff0001"} //nolint:gosec // a path, and the name of a user in a test
	if _, err := commitCfg(t, s, with, 0); err != nil {
		t.Fatal(err)
	}
	*on = true
	other := pairNode()
	other.HA.OnFenceFailure = "promote"
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), other); !errors.Is(err, ErrStandby) {
		t.Errorf("the choice of the site was changed on the standby: %v", err)
	}
	if _, err := commitCfg(t, s, pairNode(), 0); err != nil {
		t.Fatalf("the fence could not be removed on the standby: %v", err)
	}
	if c, ok := s.Running(); !ok || c.HA == nil || c.HA.Fence != nil || c.HA.OnFenceFailure != "hold" {
		t.Errorf("%+v", c.HA)
	}
}

func TestAnActiveNodeTakesEverything(t *testing.T) {
	s, _, _, on := standbyStore(t)
	*on = false
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), sharedChanged()); err != nil {
		t.Fatal(err)
	}
}

func TestTheStandbyRefusesImportAndCommitOfASharedChange(t *testing.T) {
	s, _, _, on := standbyStore(t)
	*on = false
	rev, err := s.SetCandidate("alice", s.CandidateRevision(), sharedChanged())
	if err != nil {
		t.Fatal(err)
	}
	*on = true // the node became the standby after the candidate was made
	if _, err := s.Commit("alice", rev, 0); !errors.Is(err, ErrStandby) {
		t.Fatalf("commit: %v", err)
	}
	if err := s.DiscardCandidate("alice", rev); err != nil {
		t.Fatalf("a candidate can always be dropped: %v", err)
	}
	_, err = s.Import("alice", s.CandidateRevision(), true, func(config.Config) (config.Config, error) { return sharedChanged(), nil })
	if !errors.Is(err, ErrStandby) {
		t.Fatalf("import: %v", err)
	}
	if _, err := s.Import("alice", s.CandidateRevision(), false, func(config.Config) (config.Config, error) { return sharedChanged(), nil }); err != nil {
		t.Fatalf("a look at a change (nothing stored) is allowed: %v", err)
	}
}

func TestStageThenApplyMakesTheActiveNodesSharedPartRunWithTheNodesOwnLocalPart(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if got := len(fa.applied); got != 1 {
		t.Fatalf("staging applied something: %d", got)
	}
	// the node's own part changes after the offer came (the commit is taken: its shared part is the running one)
	if _, err := commitCfg(t, s, localChanged(), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyStaged("replica", d); err != nil {
		t.Fatal(err)
	}
	run, _ := s.Running()
	if run.Trunks[0].Port != 5070 {
		t.Fatalf("the shared part did not arrive: %d", run.Trunks[0].Port)
	}
	if got := run.Interfaces[1].Addresses; len(got) != 2 || got[0] != "192.0.2.12/24" {
		t.Fatalf("the node's own addresses were lost: %v", got)
	}
	if _, ok := s.Staged(); ok {
		t.Fatal("still staged after it was applied")
	}
	if _, _, ok := s.Candidate(); ok {
		t.Fatal("a candidate was left behind")
	}
}

func TestStageRefusals(t *testing.T) {
	s, _, _, on := standbyStore(t)
	good, d := offerOf(t, sharedChanged())
	bad := sharedChanged()
	bad.Routes[0].Trunk = "nobody"
	badB, badD := offerOf(t, bad)
	withLocal := bytes.Replace(good, []byte(`"trunks"`), []byte(`"interfaces":[],"trunks"`), 1)
	for name, tc := range map[string]struct {
		b    []byte
		d    string
		want string
	}{
		"digest that is not the document's": {good, strings.Repeat("a", 64), "digest"},
		"a node's own field":                {withLocal, d, "interfaces"},
		"not json":                          {[]byte("{"), d, ""},
		"does not validate":                 {badB, badD, "nobody"},
	} {
		err := s.Stage(tc.b, tc.d)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, ok := s.Staged(); ok {
			t.Errorf("%s: something was staged", name)
		}
	}
	*on = false
	if err := s.Stage(good, d); !errors.Is(err, ErrNotStandby) {
		t.Fatalf("an active node took an offer: %v", err)
	}
}

func TestStageNeedsAConfigurationOfTheNodesOwn(t *testing.T) {
	s, _, _, _ := newStore(t)
	s.SetStandby(func() bool { return true })
	b, d := offerOf(t, pairNode())
	if err := s.Stage(b, d); err == nil || !strings.Contains(err.Error(), "own") {
		t.Fatalf("a node with no configuration of its own took an offer: %v", err)
	}
}

func TestStagedSurvivesARestartAndIsNotSwept(t *testing.T) {
	s, fa, dir, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, fa)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	s2.SetStandby(func() bool { return true })
	if got, ok := s2.Staged(); !ok || got != d {
		t.Fatalf("staged after a restart: %q %v", got, ok)
	}
	if err := s2.ApplyStaged("replica", d); err != nil {
		t.Fatal(err)
	}
}

func TestApplyStagedRefusals(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	if err := s.ApplyStaged("replica", strings.Repeat("a", 64)); err == nil {
		t.Fatal("applied what was not staged")
	}
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyStaged("replica", strings.Repeat("b", 64)); err == nil {
		t.Fatal("applied another digest than the staged one")
	}
	// a candidate of the node waits: the apply does not take its place
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), localChanged()); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyStaged("replica", d); err == nil || !strings.Contains(err.Error(), "candidate") {
		t.Fatalf("an apply over a candidate: %v", err)
	}
	if err := s.DiscardCandidate("alice", s.CandidateRevision()); err != nil {
		t.Fatal(err)
	}
	// the applier refuses: it stays staged, no candidate is left, and the same apply works later
	fa.always = true
	if err := s.ApplyStaged("replica", d); err == nil {
		t.Fatal("applied although the applier refused")
	}
	if _, ok := s.Staged(); !ok {
		t.Fatal("a failed apply dropped the staged version")
	}
	if _, _, ok := s.Candidate(); ok {
		t.Fatal("a failed apply left a candidate")
	}
	fa.always = false
	if err := s.ApplyStaged("replica", d); err != nil {
		t.Fatal(err)
	}
	// the same apply again (the active node did not hear the answer): nothing to do, no error
	if err := s.ApplyStaged("replica", d); err != nil {
		t.Fatalf("a repeated apply: %v", err)
	}
}

func TestStageIsRepeatableAndReplacesTheEarlier(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	for i := 0; i < 2; i++ {
		if err := s.Stage(b, d); err != nil {
			t.Fatal(err)
		}
	}
	c := pairNode()
	c.Trunks[0].Port = 5080
	b2, d2 := offerOf(t, c)
	if err := s.Stage(b2, d2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Staged(); got != d2 {
		t.Fatal("the later offer did not replace the earlier")
	}
	// the earlier document is gone from the folder
	ents, _ := os.ReadDir(filepath.Dir(s.docPath("x")))
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), cfgPrefix) {
			n++
		}
	}
	if n > 3 {
		t.Fatalf("documents pile up: %d", n)
	}
}

func TestDropStaged(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	_ = s.Stage(b, d)
	if err := s.DropStaged(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Staged(); ok {
		t.Fatal("still staged")
	}
	if err := s.DropStaged(); err != nil {
		t.Fatal("dropping nothing is not an error")
	}
}

func replicaCall(t *testing.T, h func(context.Context, []byte) ([]byte, error), m any) (map[string]string, error) {
	t.Helper()
	raw, _ := json.Marshal(m)
	out, err := h(context.Background(), raw)
	if err != nil {
		return nil, err
	}
	var r map[string]string
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatal(err)
	}
	return r, nil
}

func TestTheReplicaHandler(t *testing.T) {
	s, _, _, on := standbyStore(t)
	h := ReplicaHandler(s, "replica", nil, nil)
	b, d := offerOf(t, sharedChanged())
	r, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b)})
	if err != nil || r["status"] != "staged" {
		t.Fatalf("offer: %v %v", r, err)
	}
	r, err = replicaCall(t, h, map[string]any{"op": "apply", "digest": d})
	if err != nil || r["status"] != "applied" {
		t.Fatalf("apply: %v %v", r, err)
	}
	for name, m := range map[string]any{
		"unknown op":    map[string]any{"op": "drop", "digest": d},
		"unknown field": map[string]any{"op": "apply", "digest": d, "x": 1},
		"no digest":     map[string]any{"op": "apply"},
	} {
		if _, err := replicaCall(t, h, m); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := h(context.Background(), []byte("not json")); err == nil {
		t.Error("not json was taken")
	}
	if _, err := h(context.Background(), []byte(`{"op":"apply","digest":"`+d+`"} {}`)); err == nil {
		t.Error("data after the document was taken")
	}
	*on = false
	if _, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b)}); err == nil || !strings.Contains(err.Error(), "not the standby") {
		t.Errorf("an active node answered an offer with %v", err)
	}
}

func TestAnOfferThatChangesTheVirtualAddressesAppliesOnAHostThatManagesItsNetwork(t *testing.T) {
	s, _, _ := newNetStore(t)
	if _, err := commitCfg(t, s, pairNode(), 0); err != nil {
		t.Fatal(err)
	}
	s.SetStandby(func() bool { return true })
	c := pairNode()
	c.HA.VIPs = []string{"192.0.2.20/24", "192.0.2.21/24"}
	b, d := offerOf(t, c)
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyStaged("replica", d); err != nil {
		t.Fatalf("a change of the virtual addresses could not be applied: %v", err)
	}
}

func TestRollbackToAnotherSharedPartIsRefusedOnTheStandby(t *testing.T) {
	s, _, _, on := standbyStore(t)
	*on = false
	if _, err := commitCfg(t, s, sharedChanged(), 0); err != nil { // the node, as the active one, ran another shared part
		t.Fatal(err)
	}
	*on = true
	if _, err := s.Rollback("alice", 1); !errors.Is(err, ErrStandby) {
		t.Fatalf("a rollback to what the active node does not run: %v", err)
	}
	if run, _ := s.Running(); run.Trunks[0].Port != 5070 {
		t.Fatal("the rollback changed what runs")
	}
}

func TestAnApplyThatComesAfterAFailoverIsRefused(t *testing.T) {
	s, _, _, on := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	*on = false
	if err := s.ApplyStaged("replica", d); !errors.Is(err, ErrNotStandby) {
		t.Fatalf("a late apply on the new active node: %v", err)
	}
	if run, _ := s.Running(); run.Trunks[0].Port == 5070 {
		t.Fatal("it ran")
	}
}

func TestAnOperatorCannotCommitTheStagedVersionHimself(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetCandidate("alice", s.CandidateRevision(), sharedChanged()); !errors.Is(err, ErrStandby) {
		t.Fatalf("the staged shared part as a candidate of the operator: %v", err)
	}
}

func TestDroppingTheStagedVersionIsOfThatVersionOnly(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	_ = s.Stage(b, d)
	if err := s.dropStagedIf(strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Staged(); !ok {
		t.Fatal("another version's drop removed this one")
	}
	if err := s.dropStagedIf(d); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Staged(); ok {
		t.Fatal("not dropped")
	}
}

func TestTheHandlerKeepsTheHostsWordsInItsLog(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	var logged []string
	h := ReplicaHandler(s, "replica", func(f string, a ...any) { logged = append(logged, f) }, nil)
	b, d := offerOf(t, sharedChanged())
	if _, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b)}); err != nil {
		t.Fatal(err)
	}
	fa.always, fa.err = true, errors.New("kamailio -c: /etc/kamailio/secret-path.cfg line 3")
	_, err := replicaCall(t, h, map[string]any{"op": "apply", "digest": d})
	if err == nil || strings.Contains(err.Error(), "secret-path") || !strings.Contains(err.Error(), "see its log") || len(logged) == 0 {
		t.Fatalf("the applier's words reached the peer, or no log: %v %v", err, logged)
	}
}

func TestAStagedDocumentThatIsNotItsDigestIsNotLoaded(t *testing.T) {
	s, fa, dir, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// the state now says the staged shared part is another one
	p := filepath.Join(dir, stateFile)
	var m map[string]any
	if err := json.Unmarshal(mustRead(t, p), &m); err != nil {
		t.Fatal(err)
	}
	m["staged_shared"] = strings.Repeat("0", 64)
	out, _ := json.Marshal(m)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, fa); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("opened a state whose staged document is not its digest: %v", err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // a test's own file
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAnOfferThatComesWhileAnotherIsAppliedStaysStaged(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	fa.entered, fa.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- s.ApplyStaged("replica", d) }()
	<-fa.entered // the applier is at work
	c := pairNode()
	c.Trunks[0].Port = 5090
	b2, d2 := offerOf(t, c)
	if err := s.Stage(b2, d2); err != nil {
		t.Fatal(err)
	}
	fa.release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Staged(); !ok || got != d2 {
		t.Fatalf("the newer offer was lost: %q %v", got, ok)
	}
}

func TestApplyStagedChecksTheStagedDocumentAgainstItsDigest(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	other := pairNode()
	other.Trunks[0].Port = 5099
	doc, err := s.writeDoc(other)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.st.Staged = doc // a document that is not the one the digest names
	s.mu.Unlock()
	if err := s.ApplyStaged("replica", d); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("applied a document that is not its digest: %v", err)
	}
}

func TestAnOfferOfWhatAlreadyRunsChangesNothing(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	b, d := offerOf(t, pairNode())
	applied, versions := len(fa.applied), len(s.Versions())
	// the node has a candidate of its own, as an operator editing its own part would have: a repeated offer must not be refused for it
	if _, err := s.SetCandidate("op", s.CandidateRevision(), localChanged()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := s.Stage(b, d); err != nil {
			t.Fatalf("offer %d: %v", i, err)
		}
		if err := s.ApplyStaged("replica", d); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}
	if len(fa.applied) != applied || len(s.Versions()) != versions {
		t.Fatalf("a repeated offer applied %d times and made %d versions", len(fa.applied)-applied, len(s.Versions())-versions)
	}
	if _, ok := s.Staged(); ok {
		t.Fatal("what already runs was staged")
	}
	if _, _, ok := s.Candidate(); !ok {
		t.Fatal("the node's own candidate was taken away")
	}
}

func TestAnOfferOfWhatRunsAfterAnApplyIsStillNothing(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyStaged("replica", d); err != nil {
		t.Fatal(err)
	}
	applied, versions := len(fa.applied), len(s.Versions())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyStaged("replica", d); err != nil {
		t.Fatal(err)
	}
	if len(fa.applied) != applied || len(s.Versions()) != versions {
		t.Fatal("the second offer of the same version applied it again")
	}
}

func TestTheReplicaHandlerTakesTheAlarmStateOnlyOnTheStandbyAndOnlyWhenItIsRight(t *testing.T) {
	s, _, _, on := standbyStore(t)
	var got [][]byte
	var adoptErr error
	s.SetAlarmAdopter(func(b []byte) error { got = append(got, append([]byte(nil), b...)); return adoptErr })
	h := ReplicaHandler(s, "replica", nil, nil)
	doc := json.RawMessage(`{"next":9,"acks":[{"id":"license.grace","by":"ann","at":"2026-12-05T12:00:00Z"}]}`)
	r, err := replicaCall(t, h, map[string]any{"op": "alarms", "alarms": doc})
	if err != nil || r["status"] != "adopted" || len(got) != 1 || string(got[0]) != string(doc) {
		t.Fatalf("%v %v %q", r, err, got)
	}
	adoptErr = errors.New("alarm: the next number is too far ahead")
	if _, err := replicaCall(t, h, map[string]any{"op": "alarms", "alarms": doc}); err == nil || !strings.Contains(err.Error(), "too far ahead") {
		t.Fatalf("a refusal was not told: %v", err)
	}
	adoptErr = errors.New("/var/lib/osbc/alarms.json: disk full")
	if _, err := replicaCall(t, h, map[string]any{"op": "alarms", "alarms": doc}); err == nil || strings.Contains(err.Error(), "/var/lib") {
		t.Fatalf("the host's words went to the active node: %v", err)
	}
	if _, err := replicaCall(t, h, map[string]any{"op": "alarms"}); err == nil {
		t.Error("an alarms request with no state was taken")
	}
	n := len(got)
	*on = false
	if _, err := replicaCall(t, h, map[string]any{"op": "alarms", "alarms": doc}); err == nil || !strings.Contains(err.Error(), "not the standby") {
		t.Errorf("an active node took the alarm state: %v", err)
	}
	if len(got) != n {
		t.Error("an active node adopted the alarm state")
	}
}

func TestWithNoAdopterTheAlarmsOpIsUnknown(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	h := ReplicaHandler(s, "replica", nil, nil)
	if _, err := replicaCall(t, h, map[string]any{"op": "alarms", "alarms": json.RawMessage(`{"next":1}`)}); err == nil {
		t.Fatal("taken")
	}
}

func TestAConfigurationTakenFromTheActiveNodeIsToldAsAnEvent(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("a staged offer is not an event: %+v", got)
	}
	if err := s.ApplyStaged("replica", d); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Kind != "replica.applied" || got[0].Detail["shared"] != d || got[0].Detail["version"] == "" {
		t.Fatalf("%+v", got)
	}
	if err := s.ApplyStaged("replica", d); err != nil || len(got) != 1 { // what already runs is not told again
		t.Fatalf("a repeat was told: %v %+v", err, got)
	}
}

func TestAFailedApplyFromTheActiveNodeIsToldOnceUntilTheReasonChanges(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	fa.mu.Lock()
	fa.always, fa.err = true, errors.New("render failed")
	fa.mu.Unlock()
	b, d := offerOf(t, sharedChanged())
	if err := s.Stage(b, d); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := s.ApplyStaged("replica", d); err == nil {
			t.Fatal("applied")
		}
	}
	if len(got) != 1 || got[0].Kind != "replica.failed" || got[0].Detail["shared"] != d || got[0].Detail["reason"] == "" {
		t.Fatalf("%+v", got)
	}
}

func TestABusyStandbyIsNotAnEvent(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	if err := s.ApplyStaged("replica", strings.Repeat("a", 64)); err == nil { // nothing staged
		t.Fatal("applied")
	}
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestAVersionThatRunsButCouldNotBeSavedIsToldAsAppliedNotFailed(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	b, d := offerOf(t, sharedChanged())
	_ = s.Stage(b, d)
	s.applier = failSaveAfterApply{s, s.applier}
	_ = s.ApplyStaged("replica", d)
	s.failSave = false
	if len(got) != 1 || got[0].Kind != "replica.applied" || got[0].Detail["state_saved"] != "false" {
		t.Fatalf("%+v", got)
	}
}

func TestAnApplyWhoseOutcomeIsUnknownIsToldAsUncertain(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	fa.mu.Lock()
	fa.always, fa.err = true, uncertainErr{}
	fa.mu.Unlock()
	b, d := offerOf(t, sharedChanged())
	_ = s.Stage(b, d)
	_ = s.ApplyStaged("replica", d)
	if len(got) != 1 || got[0].Kind != "replica.uncertain" {
		t.Fatalf("%+v", got)
	}
}

func TestTheReasonOfAFailureIsPrintableTextTheAuditLogTakes(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	fa.mu.Lock()
	fa.always, fa.err = true, errors.New("bad \x00 byte \x1b[31m and \xff invalid and a tab\t"+strings.Repeat("é", 300))
	fa.mu.Unlock()
	b, d := offerOf(t, sharedChanged())
	_ = s.Stage(b, d)
	_ = s.ApplyStaged("replica", d)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	r := got[0].Detail["reason"]
	if len(r) > 256 || !utf8.ValidString(r) {
		t.Fatalf("%d %q", len(r), r)
	}
	for _, c := range r {
		if !unicode.IsPrint(c) {
			t.Fatalf("%q", r)
		}
	}
}

func TestFailuresOfDifferentVersionsAreToldAtMostOnceAMinuteAndCounted(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	fa.mu.Lock()
	fa.always, fa.err = true, errors.New("render failed")
	fa.mu.Unlock()
	cfgs := []config.Config{sharedChanged(), sharedChanged(), sharedChanged()}
	cfgs[1].Trunks[0].Port = 5101
	cfgs[2].Trunks[0].Port = 5102
	for i := 0; i < 6; i++ { // alternating versions, each tried again
		b, d := offerOf(t, cfgs[i%3])
		if err := s.Stage(b, d); err != nil {
			t.Fatal(err)
		}
		_ = s.ApplyStaged("replica", d)
		now = now.Add(5 * time.Second)
	}
	if len(got) != 1 {
		t.Fatalf("%d events", len(got))
	}
	now = now.Add(2 * time.Minute)
	b, d := offerOf(t, cfgs[1])
	_ = s.Stage(b, d)
	_ = s.ApplyStaged("replica", d)
	if len(got) != 2 || got[1].Detail["suppressed"] != "5" {
		t.Fatalf("%+v", got)
	}
}

func TestAReasonLongerThanAnAuditFieldIsCutToFit(t *testing.T) {
	if got := clip(strings.Repeat("a", 400)); len(got) > 256 {
		t.Fatalf("%d", len(got))
	}
}

// failSaveAfterApply is an applier after whose run the store cannot save its state (the configuration is live, its record is not).
type failSaveAfterApply struct {
	s *Store
	a Applier
}

func (f failSaveAfterApply) Apply(c config.Config) error {
	err := f.a.Apply(c)
	f.s.failSave = true
	return err
}

func TestASuccessDoesNotMakeTheNextFailureFreeOrLoseTheCount(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	bad := func(port int, fail bool) {
		fa.mu.Lock()
		fa.always = fail
		fa.err = errors.New("render failed")
		fa.mu.Unlock()
		c := sharedChanged()
		c.Trunks[0].Port = port
		b, d := offerOf(t, c)
		if err := s.Stage(b, d); err != nil {
			t.Fatal(err)
		}
		_ = s.ApplyStaged("replica", d)
		now = now.Add(5 * time.Second)
	}
	bad(5101, true) // told
	bad(5102, false)
	bad(5103, true) // within the minute: not told, counted
	bad(5104, false)
	bad(5105, true)
	var failed []Event
	for _, e := range got {
		if e.Kind == "replica.failed" {
			failed = append(failed, e)
		}
	}
	if len(failed) != 1 {
		t.Fatalf("%d failures told", len(failed))
	}
	now = now.Add(2 * time.Minute)
	bad(5106, true)
	failed = nil
	for _, e := range got {
		if e.Kind == "replica.failed" {
			failed = append(failed, e)
		}
	}
	if len(failed) != 2 || failed[1].Detail["suppressed"] != "2" {
		t.Fatalf("%+v", failed)
	}
}

func TestTheSameFailureIsToldAgainAfterAnHour(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	var got []Event
	s.SetNotify(func(e Event) { got = append(got, e) })
	fa.mu.Lock()
	fa.always, fa.err = true, errors.New("render failed")
	fa.mu.Unlock()
	b, d := offerOf(t, sharedChanged())
	_ = s.Stage(b, d)
	try := func(after time.Duration) {
		now = now.Add(after)
		_ = s.ApplyStaged("replica", d)
	}
	try(0)
	try(10 * time.Minute)
	if len(got) != 1 {
		t.Fatalf("%d", len(got))
	}
	try(time.Hour)
	if len(got) != 2 || got[1].Detail["suppressed"] != "1" {
		t.Fatalf("%+v", got)
	}
}

func TestAnUncertainApplyKeepsTheCandidate(t *testing.T) {
	s, fa, _, _ := standbyStore(t)
	fa.mu.Lock()
	fa.always, fa.err = true, uncertainErr{}
	fa.mu.Unlock()
	b, d := offerOf(t, sharedChanged())
	_ = s.Stage(b, d)
	_ = s.ApplyStaged("replica", d)
	s.mu.Lock()
	kept := s.cand != nil
	s.mu.Unlock()
	if !kept {
		t.Fatal("the candidate of an apply whose outcome is unknown was discarded")
	}
}

func TestAReasonIsOneLineAndTheCutKeepsWholeCharactersAndEndsInDots(t *testing.T) {
	if got := clip("a\nb\tc\r\nd"); got != "a b c  d" {
		t.Fatalf("%q", got)
	}
	got := clip(strings.Repeat("a", 252) + "ééé")
	if len(got) > 256 || !strings.HasSuffix(got, "...") || !utf8.ValidString(got) {
		t.Fatalf("%d %q", len(got), got)
	}
}

func TestTheReplicaHandlerTakesTheCountOfDialogsOnlyOnTheStandbyAndOnlyWhenItIsRight(t *testing.T) {
	s, _, _, on := standbyStore(t)
	var got []int
	var callsErr error
	s.SetCallsAdopter(func(n int) error { got = append(got, n); return callsErr })
	h := ReplicaHandler(s, "replica", nil, nil)
	r, err := replicaCall(t, h, map[string]any{"op": "calls", "dialogs": 42})
	if err != nil || r["status"] != "adopted" || len(got) != 1 || got[0] != 42 {
		t.Fatalf("%v %v %v", r, err, got)
	}
	if _, err := replicaCall(t, h, map[string]any{"op": "calls", "dialogs": 0}); err != nil || got[len(got)-1] != 0 {
		t.Fatalf("a count of none was refused or not given on: %v %v", err, got)
	}
	if _, err := replicaCall(t, h, map[string]any{"op": "calls"}); err == nil {
		t.Error("a request with no count was taken")
	}
	callsErr = errors.New("calls: the count of dialogs is not a count")
	if _, err := replicaCall(t, h, map[string]any{"op": "calls", "dialogs": -1}); err == nil || !strings.Contains(err.Error(), "not a count") {
		t.Fatalf("a refusal was not told: %v", err)
	}
	callsErr = errors.New("/var/lib/osbc/x: broken")
	if _, err := replicaCall(t, h, map[string]any{"op": "calls", "dialogs": 1}); err == nil || strings.Contains(err.Error(), "/var/lib") {
		t.Fatalf("the host's words went to the active node: %v", err)
	}
	n := len(got)
	*on = false
	if _, err := replicaCall(t, h, map[string]any{"op": "calls", "dialogs": 5}); err == nil || !strings.Contains(err.Error(), "not the standby") {
		t.Errorf("an active node took the count: %v", err)
	}
	if len(got) != n {
		t.Error("an active node adopted the count")
	}
}

func TestWithNoCallsAdopterTheCallsOpIsUnknown(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	h := ReplicaHandler(s, "replica", nil, nil)
	if _, err := replicaCall(t, h, map[string]any{"op": "calls", "dialogs": 1}); err == nil {
		t.Fatal("taken")
	}
}

// The rolling upgrade: a standby takes the offer of an active node one release away, and refuses one that is further (it would be handed a document it may not
// understand). An offer that does not say its release is of an older release than this check, and is taken.
func TestTheStandbyRefusesAnOfferFromAPeerMoreThanOneReleaseAway(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	s.SetRelease("1.5.0")
	h := ReplicaHandler(s, "replica", nil, nil)
	b, d := offerOf(t, sharedChanged())
	for _, rel := range []string{"1.5.0", "1.4.7", "1.6.0"} {
		r, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b), "release": rel})
		if err != nil || r["status"] != "staged" {
			t.Errorf("release %s: %v %v", rel, r, err)
		}
	}
	if _, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b), "release": "v1.5.0"}); err == nil || strings.Contains(err.Error(), "one after the other") {
		t.Errorf("a release that is not three numbers is not a release that is far away: %v", err)
	}
	for _, rel := range []string{"1.3.0", "1.7.0", "2.5.0", "garbage"} {
		_, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b), "release": rel})
		if err == nil || !strings.Contains(err.Error(), "release") {
			t.Errorf("release %s: %v", rel, err)
		}
	}
	if _, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b)}); err != nil {
		t.Errorf("an offer that does not say its release was refused: %v", err)
	}
	// what the apply names is what was staged: a refused offer staged nothing
	s2, _, _, _ := standbyStore(t)
	s2.SetRelease("1.5.0")
	h2 := ReplicaHandler(s2, "replica", nil, nil)
	if _, err := replicaCall(t, h2, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b), "release": "1.9.0"}); err == nil {
		t.Fatal("taken")
	}
	if _, err := replicaCall(t, h2, map[string]any{"op": "apply", "digest": d}); err == nil {
		t.Error("a refused offer was applied")
	}
}

// The management address of a pair is part of the shared configuration, and it is carried on the management link: the standby that takes it
// re-renders its network, and still has its own addresses as they were. That is no change that can cut it off, so the apply of an offer needs no
// time to confirm (without this the standby refused it, and a failover ran an older configuration without the address).
func TestTheStandbyAppliesAnOfferWithTheManagementAddressWithoutATimeToConfirm(t *testing.T) {
	na := &netApplier{fakeApplier: fakeApplier{err: errors.New("the check failed")}}
	s, err := Open(filepath.Join(t.TempDir(), "config"), na)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	base := pairNode()
	base.Interfaces[0].Gateway = "10.0.0.1" // a management link with a gateway: the management address renders routing on it
	if _, err := commitCfg(t, s, base, 0); err != nil {
		t.Fatal(err)
	}
	s.SetStandby(func() bool { return true })
	// the network as the node recorded it differs from what this build renders for the same interfaces (the first apply after an upgrade of the
	// software, or a shared address that is rendered on the link): the node's own interfaces are the same
	s.mu.Lock()
	s.st.NetRender = "rendered by an older build"
	s.mu.Unlock()
	c := base
	c.HA.ManagementVIP = "10.0.0.20/24"
	b, d := offerOf(t, c)
	h := ReplicaHandler(s, "replica", nil, nil)
	if r, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b)}); err != nil || r["status"] != "staged" {
		t.Fatalf("offer: %v %v", r, err)
	}
	if r, err := replicaCall(t, h, map[string]any{"op": "apply", "digest": d}); err != nil || r["status"] != "applied" {
		t.Fatalf("apply: %v %v", r, err)
	}
	// the node's own interfaces are not what an offer may change: that stays a commit with a time to confirm
	l := localChanged()
	l.HA.ManagementVIP = c.HA.ManagementVIP
	if _, err := commitCfg(t, s, l, 0); err == nil || !strings.Contains(err.Error(), "time to confirm") {
		t.Error("a change of the node's own addresses was committed with no time to confirm")
	}
}

func sealedCall(t *testing.T, h func(context.Context, []byte) ([]byte, error), m any) (map[string]string, error) {
	t.Helper()
	raw, _ := json.Marshal(m)
	out, err := h(context.Background(), append([]byte{ha.SealedClass}, raw...))
	if err != nil {
		return nil, err
	}
	var r map[string]string
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatal(err)
	}
	return r, nil
}

func TestTheUsersAreTakenOnlyWhenTheyCameSealedAndOnlyByTheStandby(t *testing.T) {
	s, _, _, on := standbyStore(t)
	var got [][]byte
	var adoptErr error
	s.SetAuthAdopter(func(b []byte) error { got = append(got, append([]byte(nil), b...)); return adoptErr })
	h := ReplicaHandler(s, "replica", nil, nil)
	doc := json.RawMessage(`{"inc":"0123456789abcdef","rev":3}`)
	r, err := sealedCall(t, h, map[string]any{"op": "auth", "auth": doc})
	if err != nil || r["status"] != "adopted" || len(got) != 1 || string(got[0]) != string(doc) {
		t.Fatalf("%v %v %q", r, err, got)
	}
	// in the clear: refused, and the adopter is not asked (a downgrade)
	if _, err := replicaCall(t, h, map[string]any{"op": "auth", "auth": doc}); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("user data in the clear was taken: %v", err)
	}
	// the other ops are not sealed ones
	b, d := offerOf(t, sharedChanged())
	if _, err := sealedCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b)}); err == nil {
		t.Fatal("an offer in the sealed class was taken")
	}
	if _, err := sealedCall(t, h, map[string]any{"op": "auth"}); err == nil {
		t.Fatal("a request with no document was taken")
	}
	adoptErr = errors.New("auth: the document has no administrator")
	if _, err := sealedCall(t, h, map[string]any{"op": "auth", "auth": doc}); err == nil || !strings.Contains(err.Error(), "no administrator") {
		t.Fatalf("a refusal was not told: %v", err)
	}
	adoptErr = errors.New("/var/lib/osbc/auth/auth.json: disk full")
	if _, err := sealedCall(t, h, map[string]any{"op": "auth", "auth": doc}); err == nil || strings.Contains(err.Error(), "/var/lib") {
		t.Fatalf("the host's words went to the active node: %v", err)
	}
	n := len(got)
	*on = false
	if _, err := sealedCall(t, h, map[string]any{"op": "auth", "auth": doc}); err == nil || !strings.Contains(err.Error(), "not the standby") {
		t.Errorf("an active node took the users: %v", err)
	}
	if len(got) != n {
		t.Error("an active node adopted users")
	}
}

func TestWithNoAdopterTheAuthOpIsUnknown(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	h := ReplicaHandler(s, "replica", nil, nil)
	if _, err := sealedCall(t, h, map[string]any{"op": "auth", "auth": json.RawMessage(`{}`)}); err == nil {
		t.Fatal("taken")
	}
}

// A maintenance command of the active node is carried out by the standby alone, only when it is right, and only in the plain class (nothing in it is secret; the key
// of the pair authenticates it).
func TestTheReplicaHandlerTakesAMaintenanceCommandOnlyOnTheStandbyAndOnlyWhenItIsRight(t *testing.T) {
	s, _, _, on := standbyStore(t)
	type asked struct {
		action string
		code   int
	}
	var got []asked
	var doErr error
	s.SetMaintAdopter(func(action string, code int) error { got = append(got, asked{action, code}); return doErr })
	h := ReplicaHandler(s, "replica", nil, nil)
	r, err := replicaCall(t, h, map[string]any{"op": "maint", "action": "quiesce", "code": 486})
	if err != nil || r["status"] != "done" || len(got) != 1 || got[0] != (asked{"quiesce", 486}) {
		t.Fatalf("%v %v %v", r, err, got)
	}
	if r, err = replicaCall(t, h, map[string]any{"op": "maint", "action": "resume"}); err != nil || r["status"] != "done" || got[1] != (asked{"resume", 0}) {
		t.Fatalf("%v %v %v", r, err, got)
	}
	n := len(got)
	for name, m := range map[string]map[string]any{
		"an unknown action":      {"op": "maint", "action": "force"},
		"no action":              {"op": "maint"},
		"a quiesce with no code": {"op": "maint", "action": "quiesce"},
		"a code on a resume":     {"op": "maint", "action": "resume", "code": 503},
		"a code too big":         {"op": "maint", "action": "quiesce", "code": 1 << 40},
		"a negative code":        {"op": "maint", "action": "quiesce", "code": -1},
	} {
		if _, err := replicaCall(t, h, m); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// the sealed class is for user data alone
	b, _ := json.Marshal(map[string]any{"op": "maint", "action": "resume"})
	if _, err := h(context.Background(), append([]byte{ha.SealedClass}, b...)); err == nil {
		t.Error("a sealed maintenance command was taken")
	}
	if len(got) != n {
		t.Errorf("a command that was refused was carried out: %v", got[n:])
	}
	doErr = errors.New("maint: the pair is not healthy (ha.peer.lost): the standby is not quiesced")
	if _, err := replicaCall(t, h, map[string]any{"op": "maint", "action": "quiesce", "code": 503}); err == nil || !strings.Contains(err.Error(), "not healthy") {
		t.Fatalf("a refusal was not told: %v", err)
	}
	doErr = errors.New("/var/lib/osbc-maint/state.json: disk full")
	if _, err := replicaCall(t, h, map[string]any{"op": "maint", "action": "quiesce", "code": 503}); err == nil || strings.Contains(err.Error(), "/var/lib") {
		t.Fatalf("the host's words went to the active node: %v", err)
	}
	doErr = nil
	n = len(got)
	*on = false
	for _, a := range []string{"quiesce", "resume"} {
		m := map[string]any{"op": "maint", "action": a}
		if a == "quiesce" {
			m["code"] = 503
		}
		if _, err := replicaCall(t, h, m); err == nil || !strings.Contains(err.Error(), "not the standby") {
			t.Errorf("%s on an active node: %v", a, err)
		}
	}
	if len(got) != n {
		t.Error("an active node carried out a maintenance command of its peer")
	}
}

func TestWithNoAdopterTheMaintOpIsUnknown(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	h := ReplicaHandler(s, "replica", nil, nil)
	if _, err := replicaCall(t, h, map[string]any{"op": "maint", "action": "resume"}); err == nil {
		t.Fatal("taken")
	}
}

func TestCDRsAreTakenOnlyWhenSealedAndOnlyByTheStandby(t *testing.T) {
	s, _, _, on := standbyStore(t)
	var got [][]cdr.Record
	var adoptErr error
	s.SetCDRAdopter(func(r []cdr.Record) error { got = append(got, r); return adoptErr })
	h := ReplicaHandler(s, "replica", nil, nil)
	doc := json.RawMessage(`[{"id":"000000000000000000000001","call_id":"c","start_time":"2026-12-05T11:00:00Z","end_time":"2026-12-05T11:00:01Z"}]`)
	r, err := sealedCall(t, h, map[string]any{"op": "cdr", "cdr": doc})
	if err != nil || r["status"] != "adopted" || len(got) != 1 || got[0][0].CallID != "c" {
		t.Fatalf("%v %v %v", r, err, got)
	}
	if _, err := replicaCall(t, h, map[string]any{"op": "cdr", "cdr": doc}); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("records in the clear were taken: %v", err)
	}
	if _, err := sealedCall(t, h, map[string]any{"op": "cdr"}); err == nil {
		t.Fatal("a request with no records was taken")
	}
	if _, err := sealedCall(t, h, map[string]any{"op": "cdr", "cdr": json.RawMessage(`[{"id":"a","surprise":1}]`)}); err == nil {
		t.Fatal("a record with a field this node does not know was taken")
	}
	if _, err := sealedCall(t, h, map[string]any{"op": "cdr", "cdr": json.RawMessage(`{"not":"a list"}`)}); err == nil {
		t.Fatal("a document that is not a list was taken")
	}
	adoptErr = errors.New("cdr: a record is not right")
	if _, err := sealedCall(t, h, map[string]any{"op": "cdr", "cdr": doc}); err == nil || !strings.Contains(err.Error(), "not right") {
		t.Fatalf("a refusal was not told: %v", err)
	}
	adoptErr = errors.New("/var/lib/osbc/cdr-peer: disk full")
	if _, err := sealedCall(t, h, map[string]any{"op": "cdr", "cdr": doc}); err == nil || strings.Contains(err.Error(), "/var/lib") {
		t.Fatalf("the host's words went to the active node: %v", err)
	}
	n := len(got)
	*on = false
	if _, err := sealedCall(t, h, map[string]any{"op": "cdr", "cdr": doc}); err == nil || !strings.Contains(err.Error(), "not the standby") {
		t.Errorf("an active node took records: %v", err)
	}
	if len(got) != n {
		t.Error("an active node adopted records")
	}
}

// The history of calls: the active node asks what this node lacks and sends it. Both are accepted as the live records are: only sealed, only by the standby.
func TestTheHistoryOfCallsIsAskedForAndTakenOnlySealedAndByTheStandby(t *testing.T) {
	s, _, _, on := standbyStore(t)
	var asked []cdr.Mark
	var took []cdr.Record
	var fail error
	s.SetCDRHistory(func(m []cdr.Mark) ([]bool, error) { asked = m; return []bool{true, false, true}, fail },
		func(r []cdr.Record) error { took = r; return fail })
	h := ReplicaHandler(s, "replica", nil, &fakeNews{release: "1.2.3"})
	marks := []cdr.Mark{{ID: "000000000000000000000001", End: 1700000000}, {ID: "000000000000000000000002", End: 1700000001}, {ID: "000000000000000000000003", End: 1700000002}}
	ask := map[string]any{"op": "cdrlack", "marks": cdr.MarkBytes(marks)}
	r, err := sealedCall(t, h, ask)
	if err != nil || r["status"] != "told" || len(asked) != 3 || asked[1] != marks[1] {
		t.Fatalf("%v %v %v", r, err, asked)
	}
	b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(r["lack"]))
	if lack, err := cdr.ParseLack(b, 3); err != nil || !lack[0] || lack[1] || !lack[2] {
		t.Errorf("the answer: %v %v", lack, err)
	}
	doc := json.RawMessage(`[{"id":"000000000000000000000001","call_id":"c","start_time":"2026-12-05T11:00:00Z","end_time":"2026-12-05T11:00:01Z","unknown":["ring_time"]}]`)
	old := map[string]any{"op": "cdrold", "cdr": doc}
	if r, err := sealedCall(t, h, old); err != nil || r["status"] != "adopted" || len(took) != 1 || len(took[0].Unknown) != 1 {
		t.Fatalf("%v %v %v", r, err, took)
	}
	for _, m := range []map[string]any{ask, old} {
		if _, err := replicaCall(t, h, m); err == nil || !strings.Contains(err.Error(), "encrypted") {
			t.Errorf("%s in the clear: %v", m["op"], err)
		}
	}
	for _, m := range []map[string]any{{"op": "cdrlack"}, {"op": "cdrlack", "marks": []byte("half a mark")}, {"op": "cdrold"}, {"op": "cdrold", "cdr": json.RawMessage(`{}`)}} {
		if _, err := sealedCall(t, h, m); err == nil {
			t.Errorf("taken: %v", m)
		}
	}
	fail = errors.New("/var/lib/osbc/cdr-peer: disk full")
	for _, m := range []map[string]any{ask, old} {
		if _, err := sealedCall(t, h, m); err == nil || strings.Contains(err.Error(), "/var/lib") {
			t.Errorf("%s: the host's words went to the active node: %v", m["op"], err)
		}
	}
	fail, asked, took, *on = nil, nil, nil, false
	for _, m := range []map[string]any{ask, old} {
		if _, err := sealedCall(t, h, m); err == nil || !strings.Contains(err.Error(), "not the standby") || asked != nil || took != nil {
			t.Errorf("%s on an active node: %v", m["op"], err)
		}
	}
	none, _, _, _ := standbyStore(t)
	h = ReplicaHandler(none, "replica", nil, nil)
	for _, m := range []map[string]any{ask, old} {
		if _, err := sealedCall(t, h, m); err == nil || err.Error() != "the request is of a kind this node does not know" {
			t.Errorf("%s with nothing that takes it: %v", m["op"], err)
		}
	}
}

func TestWithNoAdopterTheCDROpIsUnknown(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	h := ReplicaHandler(s, "replica", nil, nil)
	if _, err := sealedCall(t, h, map[string]any{"op": "cdr", "cdr": json.RawMessage(`[]`)}); err == nil {
		t.Fatal("taken")
	}
}

type fakeNews struct {
	release   string
	upgrading bool
	heard     []string
}

func (f *fakeNews) Own() (string, bool)    { return f.release, f.upgrading }
func (f *fakeNews) Heard(r string, _ bool) { f.heard = append(f.heard, r) }

// While an upgrade is under way an operator changes nothing; what the active node runs still reaches the standby, and a commit that waits can be kept.
func TestAFrozenConfigurationIsNotChanged(t *testing.T) {
	s, _, _, on := standbyStore(t)
	*on = false
	c, _ := s.Running()
	frozen := false
	s.SetFrozen(func(paired bool) bool { return paired && frozen })
	c.Trunks[0].Host = "192.0.2.77"
	rev, err := s.SetCandidate("alice", s.CandidateRevision(), c)
	if err != nil {
		t.Fatal(err)
	}
	frozen = true
	if _, err := s.SetCandidate("alice", rev, c); !errors.Is(err, ErrFrozen) {
		t.Errorf("an edit: %v", err)
	}
	same := func(b config.Config) (config.Config, error) { return b, nil }
	if _, err := s.Import("alice", rev, true, same); !errors.Is(err, ErrFrozen) {
		t.Errorf("an import: %v", err)
	}
	if _, err := s.Import("alice", rev, false, same); err != nil {
		t.Errorf("an import that is only looked at: %v", err)
	}
	if _, err := s.Commit("alice", rev, 0); !errors.Is(err, ErrFrozen) {
		t.Errorf("a commit: %v", err)
	}
	if _, err := s.Rollback("alice", 1); !errors.Is(err, ErrFrozen) {
		t.Errorf("a rollback: %v", err)
	}
	frozen = false
	if _, err := s.Commit("alice", rev, time.Minute); err != nil {
		t.Fatal(err)
	}
	frozen = true
	if err := s.Confirm("alice"); err != nil {
		t.Errorf("a commit that waited is kept: %v", err)
	}
}

func TestAFrozenStandbyStillTakesWhatTheActiveNodeRuns(t *testing.T) {
	s, _, _, _ := standbyStore(t)
	s.SetFrozen(func(bool) bool { return true })
	n := &fakeNews{release: "1.3.0", upgrading: true}
	h := ReplicaHandler(s, "replica", nil, n)
	c, _ := s.Running()
	c.Trunks[0].Host = "192.0.2.78"
	sh, _, err := config.Split(c)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(sh)
	for _, m := range []map[string]any{{"op": "offer", "digest": sh.Digest(), "shared": json.RawMessage(doc), "release": "1.2.0"}, {"op": "apply", "digest": sh.Digest()}} {
		req, _ := json.Marshal(m)
		b, err := h(t.Context(), req)
		if err != nil {
			t.Fatalf("%v: %v", m["op"], err)
		}
		var a ReplicaAnswer
		if err := json.Unmarshal(b, &a); err != nil || a.Release != "1.3.0" || !a.Upgrading || a.Status == "" {
			t.Errorf("%s: %v", b, err)
		}
	}
	if got, _ := s.Running(); got.Trunks[0].Host != "192.0.2.78" {
		t.Errorf("it runs %q", got.Trunks[0].Host)
	}
	if len(n.heard) != 1 || n.heard[0] != "1.2.0" {
		t.Errorf("heard %q", n.heard)
	}
}

func TestTheSSHKeysAreTakenOnlySealedAndOnlyByTheStandby(t *testing.T) {
	s, _, _, on := standbyStore(t)
	h := ReplicaHandler(s, "replica", nil, nil)
	req := map[string]any{"op": "sshkeys", "ssh_keys": json.RawMessage(`{"version":1}`)}
	if _, err := sealedCall(t, h, req); err == nil || !strings.Contains(err.Error(), "does not know") {
		t.Fatal(err)
	}
	n := 0
	s.SetSSHKeysAdopter(func([]byte) error { n++; return nil })
	if r, err := sealedCall(t, h, req); err != nil || r["status"] != "adopted" || n != 1 {
		t.Fatal(r, err, n)
	}
	if _, err := replicaCall(t, h, req); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("keys in the clear were taken: %v", err)
	}
	if _, err := sealedCall(t, h, map[string]any{"op": "sshkeys"}); err == nil {
		t.Fatal("a request with no keys was taken")
	}
	*on = false
	if _, err := sealedCall(t, h, req); err == nil || n != 1 {
		t.Fatal("an active node took keys", err, n)
	}
}

// The records that only the standby has: the active node asks for their marks and then for them. Sealed, and only of the standby.
func TestTheStandbyGivesItsOwnRecordsOnlySealed(t *testing.T) {
	s, _, _, on := standbyStore(t)
	mark := cdr.Mark{ID: "000000000000000000000001", End: 1700000000}
	var starts []bool
	var asked []cdr.Mark
	var fail error
	s.SetCDRSource(func(start bool) ([]cdr.Mark, error) { starts = append(starts, start); return []cdr.Mark{mark}, fail },
		func(m []cdr.Mark) ([]cdr.Record, error) {
			asked = m
			return []cdr.Record{{ID: mark.ID, CallID: "c"}}, fail
		})
	h := ReplicaHandler(s, "replica", nil, nil)
	own, give := map[string]any{"op": "cdrown", "start": true}, map[string]any{"op": "cdrgive", "marks": cdr.MarkBytes([]cdr.Mark{mark})}
	r, err := sealedCall(t, h, own)
	if err != nil || r["status"] != "told" || len(starts) != 1 || !starts[0] {
		t.Fatalf("%v %v", r, err)
	}
	b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(r["marks"]))
	if m, err := cdr.ParseMarks(b); err != nil || len(m) != 1 || m[0] != mark {
		t.Errorf("%v %v", m, err)
	}
	raw, _ := json.Marshal(give)
	out, err := h(context.Background(), append([]byte{ha.SealedClass}, raw...))
	var a ReplicaAnswer
	if err != nil || json.Unmarshal(out, &a) != nil || len(asked) != 1 || asked[0] != mark || len(a.CDR) != 1 || a.CDR[0].ID != mark.ID {
		t.Fatalf("%s %v", out, err)
	}
	many := make([]cdr.Mark, cdr.MaxBatchRecords+1)
	for i := range many {
		many[i] = mark
	}
	for _, m := range []map[string]any{{"op": "cdrgive"}, {"op": "cdrgive", "marks": []byte("half a mark")}, {"op": "cdrgive", "marks": cdr.MarkBytes(many)}} {
		if _, err := sealedCall(t, h, m); err == nil {
			t.Errorf("taken: %v", m)
		}
	}
	fail = errors.New("/var/lib/osbc-cdr: input/output error")
	for _, m := range []map[string]any{own, give} {
		if _, err := replicaCall(t, h, m); err == nil || !strings.Contains(err.Error(), "encrypted") {
			t.Errorf("%s in the clear: %v", m["op"], err)
		}
		if _, err := sealedCall(t, h, m); err == nil || strings.Contains(err.Error(), "/var/lib") {
			t.Errorf("%s: the host's words went to the active node: %v", m["op"], err)
		}
	}
	fail, starts, asked, *on = nil, nil, nil, false
	none, _, _, _ := standbyStore(t)
	h2 := ReplicaHandler(none, "replica", nil, nil)
	for _, m := range []map[string]any{own, give} {
		if _, err := sealedCall(t, h, m); err == nil || !strings.Contains(err.Error(), "not the standby") || starts != nil || asked != nil {
			t.Errorf("%s on an active node: %v", m["op"], err)
		}
		if _, err := sealedCall(t, h2, m); err == nil || err.Error() != "the request is of a kind this node does not know" {
			t.Errorf("%s with nothing that gives it: %v", m["op"], err)
		}
	}
}

func TestABatchOfRecordsIsBounded(t *testing.T) {
	recs := make([]cdr.Record, cdr.MaxBatchRecords+1)
	doc, _ := json.Marshal(recs)
	if _, err := cdrBatch(doc); err == nil {
		t.Error("a batch over the limit was read")
	}
	doc, _ = json.Marshal(recs[1:])
	if _, err := cdrBatch(doc); err != nil {
		t.Error(err)
	}
}
