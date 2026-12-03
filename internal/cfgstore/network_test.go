// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// netApplier is a fakeApplier that also manages the host's network: it keeps the tags it was asked to confirm.
type netApplier struct {
	fakeApplier
	tags []string
	cerr error
}

func (n *netApplier) ConfirmNetwork(tag string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tags = append(n.tags, tag)
	return n.cerr
}

func (n *netApplier) confirmed() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.tags...)
}

func newNetStore(t *testing.T) (*Store, *netApplier, *clock) {
	t.Helper()
	na := &netApplier{fakeApplier: fakeApplier{err: errors.New("the check failed")}}
	s, err := Open(filepath.Join(t.TempDir(), "config"), na)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	s.now = c.now
	return s, na, c
}

// withLinks is cfg(port) with the interfaces that carry its addresses (the listener is 192.0.2.10).
func withLinks(port int, mgmt string) config.Config {
	c := cfg(port)
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	c.Interfaces = []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{mgmt + "/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
	}
	return c
}

func commitCfg(t *testing.T, s *Store, c config.Config, confirm time.Duration) (Version, error) {
	t.Helper()
	rev, err := s.SetCandidate("alice", s.CandidateRevision(), c)
	if err != nil {
		t.Fatal(err)
	}
	return s.Commit("alice", rev, confirm)
}

func TestTheFirstConfigurationWithInterfacesIsConfirmedAtOnce(t *testing.T) {
	s, na, _ := newNetStore(t)
	// nothing to go back to: the change of the network is final (the first-boot setup has the console)
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.5"), 0); err != nil {
		t.Fatal(err)
	}
	if got := na.confirmed(); len(got) != 1 || got[0] != Digest(withLinks(5060, "10.0.0.5")) {
		t.Fatalf("confirmed %v", got)
	}
}

func TestAChangeOfTheInterfacesNeedsACommitThatWaitsForItsConfirmation(t *testing.T) {
	s, na, _ := newNetStore(t)
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.5"), 0); err != nil {
		t.Fatal(err)
	}
	before := na.count()
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.6"), 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a change of the network without a confirmation: %v", err)
	}
	if na.count() != before {
		t.Error("the applier was asked for a change that was refused")
	}
	// the same interfaces with another trunk port need none
	if _, err := commitCfg(t, s, withLinks(5061, "10.0.0.5"), 0); err != nil {
		t.Fatalf("a change that leaves the interfaces alone: %v", err)
	}
	// and one that does not have to wait for it, because the model says nothing about the network, needs none either
	if _, err := commitCfg(t, s, cfg(5062), 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("removing the interfaces is a change of the network too: %v", err)
	}
}

func TestTheNetworkIsConfirmedWithTheCommitAndNotBefore(t *testing.T) {
	s, na, _ := newNetStore(t)
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.5"), 0); err != nil {
		t.Fatal(err)
	}
	next := withLinks(5060, "10.0.0.6")
	if _, err := commitCfg(t, s, next, time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(na.confirmed()) != 1 {
		t.Fatalf("confirmed before the operator did: %v", na.confirmed())
	}
	if err := s.Confirm("alice"); err != nil {
		t.Fatal(err)
	}
	if got := na.confirmed(); len(got) != 2 || got[1] != Digest(next) {
		t.Fatalf("the confirmation did not carry the digest of the configuration: %v", got)
	}
}

func TestAConfirmationThatTheHostRefusesKeepsTheCommitWaiting(t *testing.T) {
	s, na, _ := newNetStore(t)
	_, _ = commitCfg(t, s, withLinks(5060, "10.0.0.5"), 0)
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.6"), time.Minute); err != nil {
		t.Fatal(err)
	}
	na.cerr = errors.New("no change with that tag is waiting")
	if err := s.Confirm("alice"); err == nil {
		t.Fatal("a confirmation the host refused was taken for success")
	}
	if _, ok := s.Pending(); !ok {
		t.Fatal("the commit is not waiting any more: nobody can say whether the network is confirmed")
	}
}

func TestAnUnconfirmedCommitIsRevertedAndTheNetworkOfThePreviousOneConfirmed(t *testing.T) {
	s, na, c := newNetStore(t)
	prev := withLinks(5060, "10.0.0.5")
	_, _ = commitCfg(t, s, prev, 0)
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.6"), time.Minute); err != nil {
		t.Fatal(err)
	}
	c.advance(2 * time.Minute)
	if !s.Tick() {
		t.Fatal("the commit was not reverted")
	}
	got := na.confirmed()
	if got[len(got)-1] != Digest(prev) {
		t.Fatalf("the network of the configuration that came back was not confirmed: %v", got)
	}
}

func TestARollbackThatKeepsTheInterfacesIsConfirmedAtOnce(t *testing.T) {
	s, na, _ := newNetStore(t)
	first := withLinks(5060, "10.0.0.5")
	v1, _ := commitCfg(t, s, first, 0)
	if _, err := commitCfg(t, s, withLinks(5061, "10.0.0.5"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rollback("alice", v1.N); err != nil {
		t.Fatal(err)
	}
	got := na.confirmed()
	if got[len(got)-1] != Digest(first) {
		t.Fatalf("%v", got)
	}
}

func TestARollbackThatChangesTheInterfacesIsRefused(t *testing.T) {
	s, na, _ := newNetStore(t)
	v1, _ := commitCfg(t, s, withLinks(5060, "10.0.0.5"), 0)
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.6"), time.Minute); err != nil {
		t.Fatal(err)
	}
	_ = s.Confirm("alice")
	before := na.count()
	if _, err := s.Rollback("alice", v1.N); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a rollback to other interfaces, with no time to confirm it: %v", err)
	}
	if na.count() != before {
		t.Error("the applier was asked for it")
	}
}

// The tag the store confirms is the digest of the running configuration; the helper tags the change with the digest of the configuration it parsed from
// the spool. They are the same only if a configuration survives its trip through the document.
func TestTheDigestTheStoreConfirmsIsTheOneTheHelperTagsWith(t *testing.T) {
	c := withLinks(5060, "10.0.0.5")
	doc, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	back, err := config.Parse(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if Digest(back) != Digest(c) {
		t.Fatal("a configuration has another digest after the trip through the spool: no confirmation would ever match its change")
	}
}

func TestAnApplierWithNoHostNetworkIsLeftAlone(t *testing.T) {
	s, _, _, _ := newStore(t) // the plain fake has no ConfirmNetwork
	rev, _ := s.SetCandidate("alice", 0, withLinks(5060, "10.0.0.5"))
	if _, err := s.Commit("alice", rev, 0); err != nil {
		t.Fatal(err)
	}
	rev, _ = s.SetCandidate("alice", s.CandidateRevision(), withLinks(5060, "10.0.0.6"))
	if _, err := s.Commit("alice", rev, 0); err != nil {
		t.Fatalf("an applier that cannot manage the network has no reason to ask for a confirmation: %v", err)
	}
}

func TestAChangeInHowTheNetworkIsRenderedNeedsATimeToConfirmToo(t *testing.T) {
	s, na, _ := newNetStore(t)
	if _, err := commitCfg(t, s, withLinks(5060, "10.0.0.5"), 0); err != nil {
		t.Fatal(err)
	}
	// the same interfaces and a plain commit are fine while the rendering is the one that was confirmed
	if _, err := commitCfg(t, s, withLinks(5061, "10.0.0.5"), 0); err != nil {
		t.Fatalf("%v", err)
	}
	// after an upgrade the network files are rendered differently for the same interfaces: the state remembers the digest of the old ones
	s.mu.Lock()
	s.st.NetRender = "rendered by an older SBC"
	s.mu.Unlock()
	before := na.count()
	if _, err := commitCfg(t, s, withLinks(5062, "10.0.0.5"), 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a commit that would re-render the host's network with no time to confirm it: %v", err)
	}
	if na.count() != before {
		t.Error("the applier was asked for it")
	}
	if _, err := commitCfg(t, s, withLinks(5062, "10.0.0.5"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := commitCfg(t, s, withLinks(5063, "10.0.0.5"), 0); err != nil {
		t.Fatalf("after the confirmation the rendering is the confirmed one: %v", err)
	}
}
