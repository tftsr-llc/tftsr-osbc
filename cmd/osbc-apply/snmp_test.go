// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func TestSNMPPasswordsAreReadAndLeftOutWhenTheyCannotBe(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, config.SNMPKeyDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.secret"), []byte("pass word one\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a.secret"), filepath.Join(dir, "link.secret")); err != nil {
		t.Fatal(err)
	}
	c := config.Config{SNMP: &config.SNMP{Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "missing.secret"}, {Name: "b", AuthPasswordFile: config.SNMPKeyDir + "link.secret", PrivPasswordFile: config.SNMPKeyDir + "missing.secret"}}}}
	var log bytes.Buffer
	got := snmpPasswords(root, c, &log)
	if len(got) != 1 || got[config.SNMPKeyDir+"a.secret"] != "pass word one" {
		t.Errorf("%d passwords", len(got))
	}
	if strings.Contains(log.String(), "pass word") || strings.Count(log.String(), "cannot be read") != 3 {
		t.Errorf("the log: %s", log.String())
	}
	if snmpPasswords(root, config.Config{}, &log) != nil {
		t.Error("no section, no passwords")
	}
}

type snmpOnly struct {
	applies, snmp int
	err           error
}

func (a *snmpOnly) Apply(config.Config) error     { a.applies++; return a.err }
func (a *snmpOnly) ApplySNMP(config.Config) error { a.snmp++; return a.err }

// The agent alone restarts no service of the calls: it neither waits for the interval between two applies nor starts it.
func TestTheAgentAloneIsNotLimited(t *testing.T) {
	in := &snmpOnly{}
	now := time.Unix(1000, 0)
	l := &limiter{inner: in, file: filepath.Join(t.TempDir(), "last"), min: time.Minute, now: func() time.Time { return now }}
	if err := errors.Join(l.ApplySNMP(config.Config{}), l.Apply(config.Config{}), l.ApplySNMP(config.Config{})); err != nil {
		t.Fatal(err)
	}
	if in.applies != 1 || in.snmp != 2 {
		t.Errorf("%+v", in)
	}
	in.err = errors.New("no")
	if l.ApplySNMP(config.Config{}) == nil {
		t.Error("a failure is not said")
	}
	l.inner = failApplier{}
	if l.ApplySNMP(config.Config{}) == nil {
		t.Error("an applier that cannot do it says nothing")
	}
}

type failApplier struct{}

func (failApplier) Apply(config.Config) error { return nil }

// The whole way of an uploaded password, from the store of the management service through the spool to the applier of the host: each part passes on that it is for the
// agent alone. One that did not know the operation and applied the configuration instead would restart the signalling service without a commit.
func TestAnUploadedPasswordRestartsNothingOfTheCalls(t *testing.T) {
	root, spool := t.TempDir(), filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var ran []string
	say := func(what string) func(context.Context) error {
		return func(context.Context) error { mu.Lock(); defer mu.Unlock(); ran = append(ran, what); return nil }
	}
	took := func() string { mu.Lock(); defer mu.Unlock(); s := strings.Join(ran, " "); ran = nil; return s }
	auth := "auth password"
	ap := &cfgstore.SystemApplier{Root: root, Check: say("check"), Restart: say("kamailio"), Reload: say("reload"), RestartMedia: say("media"), FirewallLoad: say("firewall"), FirewallUnload: say("no firewall"), SNMPSetup: say("snmp"),
		SNMPPasswords: func(config.Config) map[string]string {
			return map[string]string{config.SNMPKeyDir + "a.secret": auth, config.SNMPKeyDir + "p.secret": "priv password"}
		},
		Runtime: func(config.Config) render.Runtime { return render.Runtime{} }}
	l := &limiter{inner: ap, file: filepath.Join(t.TempDir(), "last"), now: time.Now}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if _, err := applyspool.Handle(spool, l, os.Geteuid()); err != nil && !errors.Is(err, applyspool.ErrNoRequest) {
				t.Error(err)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	defer func() { cancel(); <-done }()
	cs, err := cfgstore.Open(filepath.Join(t.TempDir(), "config"), &applyspool.Client{Dir: spool, Timeout: 20 * time.Second, Poll: 2 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	c := config.Config{Listen: config.Listen{Address: "192.0.2.10", UDPPort: 5060}, RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"192.0.2.10"}},
		Trunks: []config.Trunk{{Name: "a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}}, Routes: []config.Route{{Name: "r", Prefix: "1", Trunk: "a"}},
		Interfaces: []config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
			{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1", DefaultRoute: true}},
		SNMP: &config.SNMP{AllowedSources: []string{"10.0.0.9"}, Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "p.secret"}}}}
	rev, err := cs.SetCandidate("alice", cs.CandidateRevision(), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Commit("alice", rev, 0); err != nil {
		t.Fatal(err)
	}
	if got := took(); !strings.Contains(got, "kamailio") {
		t.Fatalf("the commit ran %q", got)
	}
	// something else is due by now: a file of the signalling service is another one than the configuration gives
	if err := os.WriteFile(filepath.Join(root, "etc/kamailio/kamailio.cfg"), []byte("# another"), 0o600); err != nil {
		t.Fatal(err)
	}
	auth = "new auth password"
	if ok, err := cs.ApplySNMP(); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if got := took(); got != "snmp" {
		t.Errorf("an uploaded password ran %q", got)
	}
	if b, err := os.ReadFile(filepath.Join(root, "etc/osbc-snmp/osbc.json")); err != nil || !strings.Contains(string(b), auth) { //nolint:gosec // below the test's own root
		t.Errorf("the agent does not have it: %v", err)
	}
}
