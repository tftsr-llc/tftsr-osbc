// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/replica"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
)

func TestTheStandbyWaitsWhileCallsAreMissing(t *testing.T) {
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	restart := func(kept, lost int, problem string) *cfgstore.Restart {
		return &cfgstore.Restart{At: at, Report: keepcalls.Report{Kept: kept, Lost: lost, Problem: problem}}
	}
	up := func(after time.Duration, n int) *sigstatus.Status {
		return &sigstatus.Status{Kamailio: sigstatus.Service{Active: true}, Calls: &keepcalls.Now{Time: at.Add(after), Up: n}}
	}
	down := up(time.Minute, 100)
	down.Kamailio.Active = false
	again := up(20*time.Second, 40)
	again.Restored = &keepcalls.Result{Time: at, Calls: 40, LeftOut: 60, Problem: "damaged"}
	corrected := up(50*time.Second, 40)
	corrected.Restored = &keepcalls.Result{Time: at.Add(2 * time.Second), Calls: 40, LeftOut: 60, Problem: "not every call came back whole"}
	older := up(50*time.Second, 40)
	older.Restored = &keepcalls.Result{Time: at.Add(-time.Hour), Calls: 1, LeftOut: 99}
	byes := func(kept, lost, byes int, problem string, unknown bool) *cfgstore.Restart {
		return &cfgstore.Restart{At: at, Report: keepcalls.Report{Kept: kept, Lost: lost, Byes: byes, Problem: problem, Unknown: unknown}}
	}
	told := up(20*time.Second, 40)
	told.Restored = &keepcalls.Result{Time: at.Add(2 * time.Second), Calls: 40, LeftOut: 60, Byes: 60, Problem: keepcalls.LostAudio}
	for name, c := range map[string]struct {
		now  time.Duration
		last *cfgstore.Restart
		st   *sigstatus.Status
		held bool
	}{
		"no restart":                                                         {0, nil, nil, false},
		"every call kept, at once":                                           {0, restart(100, 0, ""), nil, false},
		"calls lost, nobody counted yet":                                     {time.Second, restart(40, 60, "damaged"), nil, true},
		"counted before the copies can have come":                            {5 * time.Second, restart(40, 60, "damaged"), up(4*time.Second, 100), true},
		"the copies did not come":                                            {time.Minute, restart(40, 60, "damaged"), up(50*time.Second, 41), true},
		"they are back, and a few calls ended":                               {time.Minute, restart(40, 60, "damaged"), up(50*time.Second, 96), false},
		"the service is down again":                                          {time.Minute, restart(40, 60, "damaged"), down, true},
		"nobody knows how many there were":                                   {time.Second, restart(0, 0, "the table is no table"), nil, true},
		"nobody knows, and the copies had time":                              {time.Minute, restart(0, 0, "the table is no table"), up(50*time.Second, 7), false},
		"not for ever":                                                       {callsHoldMax, restart(40, 60, "damaged"), up(50*time.Second, 41), false},
		"the management service was started again":                           {time.Minute, nil, again, true},
		"the confirmation found fewer calls than the start had put in place": {time.Minute, restart(100, 0, ""), corrected, true},
		"every lost call was ended with a BYE":                               {0, byes(40, 60, 60, keepcalls.LostAudio, false), nil, false},
		"ended with a BYE, as the helper read it":                            {time.Minute, nil, told, false},
		"one call was lost without a BYE":                                    {time.Second, byes(40, 60, 59, "damaged; "+keepcalls.LostAudio, false), nil, true},
		"those with a BYE are not waited for, the others are back":           {time.Minute, byes(40, 60, 50, "damaged; "+keepcalls.LostAudio, false), up(50*time.Second, 50), false},
		"those with a BYE are not waited for, the others are not back":       {time.Minute, byes(40, 60, 50, "damaged; "+keepcalls.LostAudio, false), up(50*time.Second, 41), true},
		"ended with a BYE, and nobody knows how many more there were":        {time.Second, byes(40, 60, 60, "damaged; "+keepcalls.LostAudio, true), nil, true},
		"what the helper read is older than the last restart":                {time.Minute, restart(100, 0, ""), older, false},
	} {
		if got := callsMissing(at.Add(c.now), c.last, c.st); (got != "") != c.held {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// failoverDuring is an applier that restarts nothing: the other node takes the role while it works.
type failoverDuring struct{ during func() }

func (f *failoverDuring) Apply(config.Config) error {
	if d := f.during; d != nil {
		f.during = nil
		d()
	}
	return nil
}

func pairStore(t *testing.T, node int, a cfgstore.Applier) *cfgstore.Store {
	t.Helper()
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func pairNodeConfig(node, port int) config.Config {
	local, peer := "172.16.0.1", "172.16.0.2"
	mgmt, other := "10.0.0.5", "10.0.0.6"
	if node == 2 {
		local, peer, mgmt, other = peer, local, other, mgmt
	}
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.20", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"192.0.2.20"}},
		Trunks:    []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: port, Transport: "udp"}},
		Routes:    []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}},
		Interfaces: []config.Interface{
			{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{mgmt + "/24"}, AllowedSources: []string{"10.0.0.0/24"}},
			{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
			{Name: "eno3", Kind: "ethernet", Role: "ha", Addresses: []string{local + "/30"}},
		},
		HA: &config.HA{NodeID: node, Link: config.HAPath{Local: local, Peer: peer}, Second: config.HAPath{Local: mgmt, Peer: other},
			VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold"},
	}
}

// The active node restarts its signalling service for a commit, and the other node takes over meanwhile, on the configuration of before. The node that is active wins:
// the change leaves the first node by itself, whether or not it waited for its confirmation, and does not come back when that node is the active one again.
func TestAFailoverDuringACommitLeavesTheConfigurationOfTheNodeThatTookOver(t *testing.T) {
	for name, confirm := range map[string]time.Duration{"without a confirmation": 0, "waiting for its confirmation": cfgstore.MinConfirm} {
		t.Run(name, func(t *testing.T) {
			var active atomic.Int32
			active.Store(1)
			ap := &failoverDuring{}
			a, b := pairStore(t, 1, ap), pairStore(t, 2, nopApplier{})
			commit := func(s *cfgstore.Store, c config.Config, confirm time.Duration) {
				t.Helper()
				rev, err := s.SetCandidate("alice", s.CandidateRevision(), c)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := s.Commit("alice", rev, confirm); err != nil {
					t.Fatal(err)
				}
			}
			commit(a, pairNodeConfig(1, 5060), 0)
			commit(b, pairNodeConfig(2, 5060), 0)
			sender := func(self int32, own, peer *cfgstore.Store) *replica.Sender {
				own.SetStandby(func() bool { return active.Load() != self })
				h := cfgstore.ReplicaHandler(peer, "peer", t.Logf, nil)
				return &replica.Sender{Running: own.Running, Settled: own.Settled, Now: time.Now, Logf: t.Logf, Call: h, Role: func() (string, error) {
					if active.Load() == self {
						return "active", nil
					}
					return "standby", nil
				}}
			}
			fromA, fromB := sender(1, a, b), sender(2, b, a)
			port := func(s *cfgstore.Store) int { c, _ := s.Running(); return c.Trunks[0].Port }
			step := func() { fromA.Step(context.Background()); fromB.Step(context.Background()) }
			step()

			ap.during = func() { active.Store(2) }
			commit(a, pairNodeConfig(1, 5070), confirm)
			if !a.LostRole() {
				t.Error("nobody is told that the change does not stay")
			}
			step()
			if port(b) != 5060 {
				t.Fatalf("the change of the node that lost the role reached the active one: %d", port(b))
			}
			if confirm != 0 { // it goes back by itself
				a.SetClock(func() time.Time { return time.Now().Add(2 * confirm) })
				ctx, cancel := context.WithCancel(context.Background())
				done := a.Run(ctx, 10*time.Millisecond)
				for end := time.Now().Add(patience); port(a) != 5060 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				}
				cancel()
				<-done
			}
			if port(a) != 5060 {
				t.Fatalf("the first node still runs its change: %d", port(a))
			}
			active.Store(1)
			step()
			if port(a) != 5060 || port(b) != 5060 {
				t.Errorf("the change came back: %d and %d", port(a), port(b))
			}
			if _, ok := a.Pending(); ok || strings.TrimSpace(a.Versions()[0].Actor) == "" {
				t.Error("something still waits for its confirmation")
			}
		})
	}
}
