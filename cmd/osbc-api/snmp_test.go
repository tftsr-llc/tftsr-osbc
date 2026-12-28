// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestTheTrunksForTheAgent(t *testing.T) {
	c := config.Config{Trunks: []config.Trunk{{Name: "zwei", Host: "SBC.example.com", Port: 5061, Transport: "tls", Alternates: []config.Alternate{{Host: "192.0.2.9", Port: 5061}}},
		{Name: "one", Host: "192.0.2.1", Port: 5060, Transport: "udp", MaxCalls: 5}, {Name: "tcp", Host: "192.0.2.3", Port: 5060, Transport: "tcp"},
		{Name: "two", Host: "SBC.example.com", Port: 5061, Transport: "tls", Alternates: []config.Alternate{{Host: "2001:db8::1", Port: 5061}}}}}
	got := snmpTrunksOf(func() (config.Config, bool) { return c, true })()
	want := []api.SNMPTrunk{{Name: "zwei", TLS: true, Addresses: []string{"2 sip:" + config.CanonicalHost("SBC.example.com") + ":5061;transport=tls", "2 sip:192.0.2.9:5061;transport=tls"}, Host: "sbc.example.com"},
		{Name: "one", Capped: true}, {Name: "tcp"}, {Name: "two", TLS: true, Addresses: []string{"1 sip:" + config.CanonicalHost("SBC.example.com") + ":5061;transport=tls", "1 sip:[2001:db8::1]:5061;transport=tls"}, Host: "sbc.example.com"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	c.Trunks[3].Sources = []string{"192.0.2.77"}
	c.Security.AllowedSources = []string{"PSAP.example.com", "sbc.example.com", "10.0.0.0/8"}
	c.Classification = []config.ClassificationRule{{Name: "out", Action: "reject", Sources: []string{"203.0.113.7"}}}
	var covered []netip.Prefix // everything a call is taken from without a name
	for _, p := range []string{"192.0.2.9/32", "192.0.2.1/32", "192.0.2.3/32", "192.0.2.77/32", "2001:db8::1/128", "10.0.0.0/8"} {
		covered = append(covered, netip.MustParsePrefix(p))
	}
	if named := namedHosts(func() (config.Config, bool) { return c, true })(); !reflect.DeepEqual(named, []api.NamedHost{{Key: "zwei", Host: "sbc.example.com", Trunk: true, Listed: true, Covered: covered},
		{Key: "two", Host: "sbc.example.com", Trunk: true, Listed: true, Covered: covered}, {Key: "psap.example.com", Host: "psap.example.com", Covered: covered}}) {
		t.Errorf("%v", named)
	}
	if snmpTrunksOf(func() (config.Config, bool) { return c, false })() != nil {
		t.Error("no configuration, and trunks")
	}
}

// The file is there while the agent is configured, and a failure is said once.
func TestTheStateIsWrittenOnlyWhileTheAgentIsConfigured(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var on atomic.Bool
	var calls, said atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		publishSNMP(ctx, path, time.Millisecond, func() (config.Config, bool) {
			if on.Load() {
				return config.Config{SNMP: &config.SNMP{}}, true
			}
			return config.Config{}, true
		}, func(string) error { calls.Add(1); return errors.New("full") }, func(error) { said.Add(1) })
	}()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for range 1000 {
			if ok() {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Error(what)
	}
	wait("the file stays", func() bool { _, err := os.Stat(path); return errors.Is(err, os.ErrNotExist) })
	if calls.Load() != 0 {
		t.Error("the state is written and nobody reads it")
	}
	on.Store(true)
	wait("the state is not written", func() bool { return calls.Load() > 3 })
	cancel()
	<-done
	if said.Load() != 1 {
		t.Errorf("the failure is said %d times", said.Load())
	}
}

// Whether there is an agent comes from what runs, not from a file that an agent of an earlier configuration left; and a file that is old or missing is an error.
func TestTheStatusOfTheAgentIsThatOfTheRunningConfiguration(t *testing.T) {
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), nopApplier{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	path := filepath.Join(t.TempDir(), "status.json")
	write := func(at time.Time) {
		t.Helper()
		if err := os.WriteFile(path, fmt.Appendf(nil, `{"version":1,"time":%q,"listening":[],"engine_id":"","boots":1,"answered":7,"refused":0,"bad_auth":0,"limited":0,"dropped":0}`, at.Format(time.RFC3339Nano)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(snmp *config.SNMP) {
		t.Helper()
		c := config.Config{Listen: config.Listen{Address: "192.0.2.10", UDPPort: 5060}, RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"192.0.2.10"}},
			Interfaces: []config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
				{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1", DefaultRoute: true}},
			Trunks: []config.Trunk{{Name: "a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}}, Routes: []config.Route{{Name: "r", Prefix: "1", Trunk: "a"}}, SNMP: snmp}
		rev, err := cs.SetCandidate("alice", cs.CandidateRevision(), c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Commit("alice", rev, 0); err != nil {
			t.Fatal(err)
		}
	}
	get, revision := snmpStatus(cs, path), snmpRevision(cs)
	write(time.Now())
	if _, on, err := get(); on || err != nil || revision() != "" {
		t.Errorf("nothing runs: %v %v %q", on, err, revision())
	}
	commit(nil)
	first := revision()
	if _, on, err := get(); on || err != nil || first == "" {
		t.Errorf("no section: %v %v %q", on, err, first)
	}
	commit(&config.SNMP{AllowedSources: []string{"10.0.0.9"}, Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "p.secret"}}})
	if revision() == first {
		t.Error("another configuration has the same revision")
	}
	if st, on, err := get(); !on || err != nil || st.Answered != 7 {
		t.Errorf("%+v %v %v", st, on, err)
	}
	write(time.Now().Add(-time.Hour))
	if _, on, err := get(); !on || err == nil {
		t.Errorf("an old status: %v %v", on, err)
	}
	_ = os.Remove(path)
	if _, on, err := get(); !on || err == nil {
		t.Errorf("no status: %v %v", on, err)
	}
}

// A host name of a proxy set has its alarm too, and its members that are addresses cover what a name resolves to.
func TestTheNamesOfProxySetsAreNamedHosts(t *testing.T) {
	c := config.Config{ProxySets: []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: "Nodes.example.com"}, {Address: "198.51.100.0/24"}, {Address: "203.0.113.9", Ports: []string{"5060"}}}}},
		Trunks: []config.Trunk{{Name: "a", Host: "192.0.2.1", Port: 5060, Transport: "udp", ProxySets: []string{"nodes"}}}}
	covered := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("198.51.100.0/24")}
	want := []api.NamedHost{{Key: "nodes.example.com", Host: "nodes.example.com", ProxySet: "nodes", Covered: covered}}
	if got := namedHosts(func() (config.Config, bool) { return c, true })(); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

// An element calls are sent to is checked and shown as an alternate is.
func TestTheAgentShowsTheDestinationsInProxySets(t *testing.T) {
	c := config.Config{
		ProxySets: []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: "198.51.100.7", Ports: []string{"5070"}, Protocols: []string{"sip-udp"}}}}},
		Trunks:    []config.Trunk{{Name: "one", Host: "192.0.2.1", Port: 5060, Transport: "udp", ProxySets: []string{"nodes"}, SendToProxySets: true}},
	}
	got := snmpTrunksOf(func() (config.Config, bool) { return c, true })()
	want := []api.SNMPTrunk{{Name: "one", Addresses: []string{"1 sip:192.0.2.1:5060;transport=udp", "1 sip:198.51.100.7:5070;transport=udp"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}
