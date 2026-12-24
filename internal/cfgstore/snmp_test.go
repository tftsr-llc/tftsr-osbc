// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/deploy"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

func snmpCfg() config.Config {
	c := cfg(5060)
	c.Interfaces = []config.Interface{{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.0.0.5/24"}, AllowedSources: []string{"10.0.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{c.Listen.Address + "/24"}, Gateway: "192.0.2.1", DefaultRoute: true}}
	c.RTPEngine.MediaAddresses = []string{c.Listen.Address}
	c.SNMP = &config.SNMP{AllowedSources: []string{"10.0.0.9"}, Users: []config.SNMPUser{{Name: "nms", AuthPasswordFile: config.SNMPKeyDir + "a.secret", PrivPasswordFile: config.SNMPKeyDir + "p.secret"}}}
	return c
}

// The agent is set up alone and last: a change of it restarts nothing of the calls, and one that will not start does not undo the configuration.
func TestTheSNMPAgentIsSetUpAloneAndNeverUndoesAConfiguration(t *testing.T) {
	root := t.TempDir()
	ran := &[]string{}
	file := filepath.Join(root, "etc/osbc-snmp/osbc.json")
	a := &SystemApplier{Root: root,
		Runtime: func(config.Config) render.Runtime {
			return render.Runtime{SNMPPasswords: map[string]string{config.SNMPKeyDir + "a.secret": "auth password", config.SNMPKeyDir + "p.secret": "priv password"}}
		},
		Check:        func(context.Context) error { return nil },
		Restart:      func(context.Context) error { *ran = append(*ran, "kamailio"); return nil },
		FirewallLoad: func(context.Context) error { *ran = append(*ran, "firewall"); return nil }, FirewallUnload: func(context.Context) error { return nil },
		SNMPSetup: func(context.Context) error {
			if _, err := os.Stat(file); err == nil {
				*ran = append(*ran, "snmp")
			} else {
				*ran = append(*ran, "snmp gone")
			}
			return errors.New("will not start")
		}}
	if err := a.Apply(snmpCfg()); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "firewall", "kamailio", "snmp")
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
	c := snmpCfg()
	c.SNMP.Location = "Rack 4"
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "firewall", "snmp")
	c.SNMP = nil
	if err := a.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, ran, "firewall", "snmp gone")
}

// snmpHost is a host with the agent and a capture receiver, whose passwords the test changes.
type snmpHost struct {
	*SystemApplier
	ran   *[]string
	snmp  map[string]string // the passwords of the agent's user
	other map[string]string // the password of the capture receiver
	fail  error             // of the set-up
}

const captureKey = "/etc/osbc-capture/homer.secret"

func newSNMPHost(t *testing.T) (*snmpHost, config.Config) {
	t.Helper()
	h := &snmpHost{ran: &[]string{}, snmp: map[string]string{config.SNMPKeyDir + "a.secret": "auth password", config.SNMPKeyDir + "p.secret": "priv password"}, other: map[string]string{captureKey: "capture-password"}}
	say := func(what string) func(context.Context) error {
		return func(context.Context) error { *h.ran = append(*h.ran, what); return nil }
	}
	h.SystemApplier = &SystemApplier{Root: t.TempDir(),
		Runtime:       func(config.Config) render.Runtime { return render.Runtime{SNMPPasswords: h.snmp, CaptureKeys: h.other} },
		SNMPPasswords: func(config.Config) map[string]string { return h.snmp },
		Check:         say("check"), Restart: say("kamailio"), Reload: say("reload"), RestartMedia: say("media"), FirewallLoad: say("firewall"), FirewallUnload: say("no firewall"),
		SNMPSetup: func(context.Context) error { *h.ran = append(*h.ran, "snmp"); return h.fail }}
	c := snmpCfg()
	c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "ops", Type: config.CaptureTypeHEP, Address: "192.0.2.9:9060", Transport: config.CaptureTLS, TLSContext: "cap", SIP: true, Interface: "eno2", AuthKeyFile: captureKey}}}
	writeTLSPair(t, h.Root, "s.crt", "s.key")
	c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
	c.TLSContexts = []config.TLSContext{{Name: "cap", CAFile: "/etc/osbc/tls/s.crt"}, {Name: "server", CertificateFile: "/etc/osbc/tls/s.crt", PrivateKeyFile: "/etc/osbc/tls/s.key"}}
	if err := h.Apply(c); err != nil {
		t.Fatal(err)
	}
	*h.ran = nil
	return h, c
}

func (h *snmpHost) files(t *testing.T) render.Files {
	t.Helper()
	got := render.Files{}
	err := filepath.WalkDir(h.Root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == ".osbc_pair.lock" { // the lock is empty
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // below the test's own root
		got[strings.TrimPrefix(p, h.Root)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The file of the agent is not written while an upgrade or a commit writes the files; the set-up, which takes long, keeps nobody waiting.
func TestTheFileOfTheAgentIsWrittenUnderTheLockOfTheFiles(t *testing.T) {
	h, c := newSNMPHost(t)
	h.snmp[config.SNMPKeyDir+"a.secret"] = "another password"
	h.SNMPSetup = func(context.Context) error {
		unlock, err := deploy.LockPair(h.Root, 50*time.Millisecond)
		if err != nil {
			return err
		}
		unlock()
		return nil
	}
	unlock, err := deploy.LockPair(h.Root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	before := h.files(t)["/etc/osbc-snmp/osbc.json"]
	done := make(chan error, 1)
	go func() { done <- h.ApplySNMP(c) }()
	select {
	case err := <-done:
		t.Errorf("it did not wait: %v", err)
		done <- err
	case <-time.After(300 * time.Millisecond):
	}
	if h.files(t)["/etc/osbc-snmp/osbc.json"] != before {
		t.Error("the file was written while the files were locked")
	}
	unlock()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if h.files(t)["/etc/osbc-snmp/osbc.json"] == before {
		t.Error("the file was not written")
	}
}

// A password of the agent that is uploaded is taken without a commit. Nothing else that would be rendered differently by now goes live with it (a new password of a
// capture receiver, a license): that would restart the signalling service and end the calls that are up.
func TestAPasswordOfTheAgentMakesNothingElseLive(t *testing.T) {
	h, c := newSNMPHost(t)
	before := h.files(t)
	h.other[captureKey] = "new-capture-password"
	h.snmp[config.SNMPKeyDir+"a.secret"] = "new auth password"
	if err := h.ApplySNMP(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran, "snmp")
	after := h.files(t)
	const agent = "/etc/osbc-snmp/osbc.json"
	if !strings.Contains(after[agent], "new auth password") {
		t.Error("the agent does not get the password")
	}
	for _, f := range []string{agent, "/" + snmpMarker} {
		delete(before, f)
		delete(after, f)
	}
	if !maps.Equal(before, after) {
		t.Error("another file than the agent's changed")
	}
	if err := h.ApplySNMP(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran) // nothing new: the agent is not restarted either
}

// On a node of a pair that is quiesced nothing is applied, but the agent takes its password: no call depends on it.
func TestAPasswordOfTheAgentIsTakenOnAQuiescedNode(t *testing.T) {
	h, c := newSNMPHost(t)
	if err := deploy.SetMaintenance(h.Root, 503); err != nil {
		t.Fatal(err)
	}
	c.HA = &config.HA{}
	h.snmp[config.SNMPKeyDir+"a.secret"] = "new auth password"
	if err := h.ApplySNMP(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran, "snmp")
}

// A set-up that failed is made again by whatever comes next, until it succeeds, also when the file is the same by then.
func TestAFailedSetUpOfTheAgentIsMadeAgain(t *testing.T) {
	h, c := newSNMPHost(t)
	h.fail = errors.New("timeout")
	c.SNMP.Location = "Rack 4"
	if err := h.Apply(c); err != nil {
		t.Fatal(err)
	}
	*h.ran = nil
	if err := h.ApplySNMP(c); err == nil {
		t.Error("the failure is not said")
	}
	wantRan(t, h.ran, "snmp")
	if err := h.Apply(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran, "firewall", "snmp")
	h.fail = nil
	if err := h.ApplySNMP(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran, "snmp")
	if err := h.ApplySNMP(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran)
	// an upgrade writes the files alone: the set-up is owed
	c.SNMP.Location = "Rack 5"
	if err := h.InstallFiles(c); err != nil {
		t.Fatal(err)
	}
	*h.ran = nil
	if err := h.ApplySNMP(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran, "snmp")
	// and the end of the section, which the agent did not take
	h.fail, c.SNMP = errors.New("timeout"), nil
	if err := h.Apply(c); err != nil {
		t.Fatal(err)
	}
	h.fail, *h.ran = nil, nil
	if err := h.ApplySNMP(c); err != nil {
		t.Fatal(err)
	}
	wantRan(t, h.ran, "snmp")
}

// Without a way to read the passwords no file is written: it would be one without users, and the monitoring system would be locked out.
func TestTheAgentAloneNeedsThePasswords(t *testing.T) {
	h, c := newSNMPHost(t)
	before := h.files(t)
	h.SNMPPasswords = nil
	if err := h.ApplySNMP(c); err == nil || !maps.Equal(before, h.files(t)) {
		t.Errorf("%v", err)
	}
	wantRan(t, h.ran)
}

type snmpApplier struct {
	fakeApplier
	snmp int
	err  error
}

func (a *snmpApplier) ApplySNMP(config.Config) error { a.snmp++; return a.err }

// The store passes the running configuration on when nothing is unfinished, and says whether it did: a commit that waits for its confirmation is no failure.
func TestTheStoreAppliesTheAgentAlone(t *testing.T) {
	s, _, _, _ := newStore(t)
	a := &snmpApplier{}
	s.applier = a
	if ok, err := s.ApplySNMP(); ok || err != nil || a.snmp != 0 {
		t.Errorf("nothing runs: %v %v", ok, err)
	}
	mustCommit(t, s, 5060)
	n := a.count()
	if ok, err := s.ApplySNMP(); !ok || err != nil || a.snmp != 1 || a.count() != n {
		t.Errorf("%v %v: %d for the agent, %d applies", ok, err, a.snmp, a.count()-n)
	}
	a.err = errors.New("no")
	if ok, err := s.ApplySNMP(); ok || err == nil {
		t.Errorf("a failure is not said: %v", err)
	}
	a.err = nil
	rev := mustCandidate(t, s, 5061)
	if _, err := s.Commit("test", rev, time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ApplySNMP(); ok || err != nil || a.snmp != 2 {
		t.Errorf("while a commit waits: %v %v", ok, err)
	}
	s.applier = &fakeApplier{}
	if err := s.Confirm("test"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ApplySNMP(); ok || err == nil {
		t.Error("an applier that cannot do it says nothing")
	}
}

// Where there never was an agent there is nothing to set up, and nothing is noted.
func TestAHostThatNeverHadAnAgentRunsNoSetUp(t *testing.T) {
	ran := 0
	a := &SystemApplier{Root: t.TempDir(), SNMPSetup: func(context.Context) error { ran++; return nil }}
	if err := a.ApplySNMP(config.Config{}); err != nil || ran != 0 {
		t.Errorf("%d set-ups, %v", ran, err)
	}
	if _, err := os.Stat(filepath.Join(a.Root, snmpMarker)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a note was made: %v", err)
	}
}
