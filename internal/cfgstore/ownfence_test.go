// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const (
	ownUUID  = "4c4c4544-0042-3510-8052-b9c04f4d3033"
	peerUUID = "4c4c4544-0042-3510-8052-b9c04f4d3044"
)

func pveFence(uuid string) *config.HAFence {
	return &config.HAFence{Method: config.FenceProxmox, Address: "10.0.0.9", Node: "pve", VMID: 102, User: "fence@pve!osbc", CredentialsFile: "/etc/osbc-ha/fence.cred", SystemUUID: uuid} //nolint:gosec // the path of a file, no credential
}

func ipmiFence(guid string) *config.HAFence {
	return &config.HAFence{Method: config.FenceIPMI, Address: "10.0.0.9", User: "fence", CredentialsFile: "/etc/osbc-ha/fence.cred", SystemGUID: guid} //nolint:gosec // the path of a file, no credential
}

func withFence(f *config.HAFence, port int) config.Config {
	c := pairNode()
	c.HA.Fence = f
	c.Trunks[0].Port = port
	return c
}

// spoolLike has what the client of the spool has for a configuration: Apply, and no Reapply.
type spoolLike struct {
	a    *SystemApplier
	runs int
}

func (s *spoolLike) Apply(c config.Config) error { s.runs++; return s.a.Apply(c) }

// ownFenceStore is a store over the real applier of a machine that says it is ownUUID, with a clock.
func ownFenceStore(t *testing.T) (*Store, *spoolLike, *time.Time) {
	t.Helper()
	a, _, root := haApplier(t)
	d := filepath.Join(root, "sys/class/dmi/id")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "product_uuid"), []byte(strings.ToUpper(ownUUID)+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	ap := &spoolLike{a: a}
	s, err := Open(filepath.Join(t.TempDir(), "store"), ap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := time.Now()
	s.now = func() time.Time { return now }
	return s, ap, &now
}

func says(uuid string) func() (string, error) { return func() (string, error) { return uuid, nil } }

// A person cannot commit a fence that names this very machine: the node would power itself off when it has to take over.
func TestACommitOfAFenceOfTheNodeItselfIsRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		own    func() (string, error)
		fence  *config.HAFence
		refuse bool
	}{
		{"this VM", says(ownUUID), pveFence(ownUUID), true},
		{"this server, by its BMC", says(ownUUID), ipmiFence(ownUUID), true},
		{"this server, by a BMC that turns the first fields round", says(ownUUID), ipmiFence("44454c4c-4200-1035-8052-b9c04f4d3033"), true},
		{"the other node", says(ownUUID), pveFence(peerUUID), false},
		{"no fence", says(ownUUID), nil, false},
		{"a machine that does not say what it is", func() (string, error) { return "", errors.New("no") }, pveFence(ownUUID), false},
		{"rubbish", says("x"), pveFence(ownUUID), false},
		{"nobody to ask", nil, pveFence(ownUUID), false},
	} {
		s, ap, _ := ownFenceStore(t)
		s.SetOwnUUID(c.own)
		_, err := commitCfg(t, s, withFence(c.fence, 5060), 0)
		if got := errors.Is(err, ErrInvalid) && strings.Contains(err.Error(), "this node itself"); got != c.refuse || !c.refuse && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if (ap.runs == 0) != c.refuse {
			t.Errorf("%s: %d applies", c.name, ap.runs)
		}
	}
}

func TestTheUUIDIsAskedForAChangeOfTheFenceOnlyAndWithTheStoreOpen(t *testing.T) {
	s, _, _ := ownFenceStore(t)
	asked := 0
	s.SetOwnUUID(func() (string, error) {
		asked++
		if !s.mu.TryLock() {
			t.Error("asked with the store locked: it may take seconds")
		} else {
			s.mu.Unlock()
		}
		return ownUUID, nil
	})
	for i, c := range []config.Config{withFence(pveFence(peerUUID), 5060), withFence(pveFence(peerUUID), 5061), withFence(nil, 5061)} {
		if _, err := commitCfg(t, s, c, 0); err != nil || asked != 1 {
			t.Fatalf("%d: %v, asked %d", i, err, asked)
		}
	}
}

// A node that runs with such a fence already (two cloned machines with one UUID, whose fence works by the number of the VM) goes on: every other change, the way
// back, the reapply and what the active node sends are never refused for it.
func TestANodeThatRunsWithAFenceOfItsOwnUUIDIsNotStopped(t *testing.T) {
	running := func(t *testing.T) (*Store, *spoolLike, *time.Time) {
		s, ap, now := ownFenceStore(t)
		if _, err := commitCfg(t, s, withFence(pveFence(ownUUID), 5060), 0); err != nil { // before there was a check
			t.Fatal(err)
		}
		s.SetOwnUUID(says(ownUUID))
		return s, ap, now
	}
	port := func(s *Store) int { c, _ := s.Running(); return c.Trunks[0].Port }

	t.Run("a change of something else", func(t *testing.T) {
		s, _, _ := running(t)
		if _, err := commitCfg(t, s, withFence(pveFence(ownUUID), 5070), 0); err != nil || port(s) != 5070 {
			t.Fatalf("%v, port %d", err, port(s))
		}
	})
	t.Run("the reapply for a new revocation list", func(t *testing.T) {
		s, ap, _ := running(t)
		before := ap.runs
		if _, err := s.Reapply("a new list"); err != nil || ap.runs != before+1 {
			t.Fatalf("%v, %d applies", err, ap.runs-before)
		}
	})
	t.Run("the way back of a commit nobody confirmed", func(t *testing.T) {
		s, _, now := running(t)
		if _, err := commitCfg(t, s, withFence(pveFence(peerUUID), 5070), time.Minute); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(2 * time.Minute)
		if !s.Tick() || port(s) != 5060 {
			t.Fatalf("it did not go back: port %d", port(s))
		}
		if c, _ := s.Running(); c.HA.Fence.SystemUUID != ownUUID {
			t.Fatalf("%+v", c.HA.Fence)
		}
	})
	t.Run("the recovery of a change that was cut off", func(t *testing.T) {
		s, _, _ := running(t)
		s.crashAfterApply = true
		if _, err := commitCfg(t, s, withFence(pveFence(ownUUID), 5070), 0); !errors.Is(err, errCrashed) {
			t.Fatal(err)
		}
		s.crashAfterApply = false
		ap, dir := s.applier, s.dir
		_ = s.Close()
		s2, err := Open(dir, ap)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s2.Close() })
		s2.SetOwnUUID(says(ownUUID))
		if !s2.Tick() || port(s2) != 5060 {
			t.Fatalf("not recovered: port %d", port(s2))
		}
	})
	t.Run("what the active node sends", func(t *testing.T) {
		s, _, _ := running(t)
		s.SetStandby(func() bool { return true })
		b, d := offerOf(t, withFence(nil, 5070))
		h := ReplicaHandler(s, "replica", nil, nil)
		if r, err := replicaCall(t, h, map[string]any{"op": "offer", "digest": d, "shared": json.RawMessage(b)}); err != nil || r["status"] != "staged" {
			t.Fatalf("offer: %v %v", r, err)
		}
		if r, err := replicaCall(t, h, map[string]any{"op": "apply", "digest": d}); err != nil || r["status"] != "applied" || port(s) != 5070 {
			t.Fatalf("apply: %v %v", r, err)
		}
	})
	t.Run("a rollback by a person that brings such a fence back", func(t *testing.T) {
		s, _, _ := running(t)
		if _, err := commitCfg(t, s, withFence(pveFence(peerUUID), 5060), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Rollback("a", 1); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "this node itself") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a line in the log", func(t *testing.T) {
		s, _, _ := running(t)
		if out := captureStderr(t, func() { _, _ = s.Reapply("x") }); !strings.Contains(out, "ha.fence.system_uuid is this node itself") {
			t.Errorf("%q", out)
		}
	})
}
