// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
)

const hostDoc = `{"interfaces":[{"name":"eth0","kind":"ethernet","role":"management","addresses":["10.0.0.5/24"],"gateway":"10.0.0.1","default_route":true,"allowed_sources":["10.0.0.0/24"]},
{"name":"eth1","kind":"ethernet","role":"service","addresses":["192.0.2.10/24"]}],
"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},"trunks":[],"routes":[]}`

func hostConfigDir(t *testing.T) (run func(stdin string, args ...string) (int, string), dir string, ap *countingApplier) {
	t.Helper()
	d := t.TempDir()
	key := filepath.Join(d, "audit.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"audit", "auth", "config"} {
		if err := os.MkdirAll(filepath.Join(d, p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ap = &countingApplier{}
	old := firstApplier
	t.Cleanup(func() { firstApplier = old })
	firstApplier = func(string) (cfgstore.Applier, error) { return ap, nil }
	return func(stdin string, args ...string) (int, string) {
		var out strings.Builder
		n := configCommand(t.Context(), append(args, "-state-dir", d, "-audit-key-file", key, "-config-dir", filepath.Join(d, "config"), "-ha-status", filepath.Join(d, "none")), strings.NewReader(stdin), &out, &out, func() int { return 2 })
		return n, out.String()
	}, d, ap
}

func seed(t *testing.T, dir string, ap cfgstore.Applier) {
	t.Helper()
	c, err := config.Parse(strings.NewReader(hostDoc))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := cfgstore.Open(filepath.Join(dir, "config"), ap)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	rev, err := cs.SetCandidate("admin", 0, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Commit("admin", rev, 0); err != nil {
		t.Fatal(err)
	}
}

func inForce(t *testing.T, dir string) config.Config {
	t.Helper()
	c, _, err := cfgstore.ReadOnly(filepath.Join(dir, "config"))
	if err != nil || c == nil {
		t.Fatal(err)
	}
	return *c
}

func TestTheConsoleChangesTheConfiguration(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	if n, out := run("", "export"); n != 1 || !strings.Contains(out, "no configuration yet") {
		t.Fatal(n, out)
	}
	seed(t, d, ap)

	n, doc := run("", "export")
	if n != 0 || !strings.Contains(doc, "192.0.2.10") {
		t.Fatal(n, doc)
	}
	if n, out := run("", "set-address", "-link", "eth0", "-address", "10.9.0.5/16", "-gateway", "10.9.0.1"); n != 0 {
		t.Fatal(out)
	}
	if m := inForce(t, d).Management(); m.Addresses[0] != "10.9.0.5/16" || m.Gateway != "10.9.0.1" || !m.DefaultRoute {
		t.Fatalf("%+v", m)
	}
	if n, out := run("", "web-allow", "-sources", "10.9.0.0/16,198.51.100.7/32"); n != 0 || len(inForce(t, d).Management().AllowedSources) != 2 {
		t.Fatal(n, out)
	}
	if n, out := run("", "versions"); n != 0 || strings.Count(out, "\n") != 3 || !strings.Contains(out, "in force") {
		t.Fatal(n, out)
	}
	if n, out := run("", "rollback", "-version", "1"); n != 0 || inForce(t, d).Management().Addresses[0] != "10.0.0.5/24" {
		t.Fatal(n, out) // with its network: the web interface refuses that, and here it is the way back
	}
	if n, out := run(strings.Replace(doc, "192.0.2.10/24", "192.0.2.77/24", 1), "import"); n != 0 || !strings.Contains(out, "already") || inForce(t, d).Interfaces[1].Addresses[0] != "192.0.2.10/24" {
		t.Fatal("the addresses of the document were taken without being asked for:", n, out)
	}

	before := ap.n
	for _, bad := range [][]string{{"set-address", "-link", "eth1", "-address", "10.9.0.5/16"}, {"set-address", "-link", "eth0", "-address", "x"}, {"rollback", "-version", "99"}, {"web-allow", "-sources", "nobody"}, {"import"}, {"set-web", "-address", "10.0.0.6", "-port", "8443"}, {"set-web", "-address", "192.0.2.10", "-port", "8443"}, {"set-web", "-address", "10.0.0.5", "-port", "22"}, {"set-web", "-address", "10.0.0.5", "-port", "99999"}, {"confirm"}, {"back"}} {
		if n, out := run("{}", bad...); n != 1 {
			t.Errorf("%v: %d %s", bad, n, out)
		}
	}
	if n, _ := run("", "exec"); n != 2 {
		t.Error("an unknown subcommand ran")
	}
	if ap.n != before {
		t.Error("a refused change was applied")
	}
	ap.err = errors.New("the helper refused")
	if n, _ := run("", "set-address", "-link", "eth0", "-address", "10.9.0.5/16"); n != 1 {
		t.Error("a change the helper refused is said to be in force")
	}
	cs, err := cfgstore.Open(filepath.Join(d, "config"), &countingApplier{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	if _, _, ok := cs.Candidate(); ok {
		t.Error("the refused change waits as a candidate")
	}
	if _, ok := cs.Pending(); ok {
		t.Error("a change waits for its confirmation")
	}
	b, err := os.ReadFile(filepath.Join(d, "audit", "audit.log")) //nolint:gosec // a test file
	if err == nil && !strings.Contains(string(b), "cli.config.rollback") {
		t.Error("the audit log has no record of it")
	}
}

const pairDoc = `{"interfaces":[{"name":"eth0","kind":"ethernet","role":"management","addresses":["10.0.0.5/24"],"allowed_sources":["10.0.0.0/24"]},
{"name":"eth1","kind":"ethernet","role":"service","addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","default_route":true},
{"name":"eth2","kind":"ethernet","role":"ha","addresses":["172.16.0.1/29"]}],
"listen":{"address":"192.0.2.20","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.20"]},"trunks":[],"routes":[],
"ha":{"node_id":1,"link":{"local":"172.16.0.1","peer":"172.16.0.2"},"second":{"local":"10.0.0.5","peer":"10.0.0.6"},"vips":["192.0.2.20/24"],"gateway":"192.0.2.1","on_fence_failure":"hold"}}`

var ringRe = regexp.MustCompile(`"ring_seconds": \d+`)

// ringing is a document with a change of what both nodes of a pair share.
func ringing(doc string) string { return ringRe.ReplaceAllString(doc, `"ring_seconds": 77`) }

func seedPair(t *testing.T, dir string, ap cfgstore.Applier) {
	t.Helper()
	c, err := config.Parse(strings.NewReader(pairDoc))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := cfgstore.Open(filepath.Join(dir, "config"), ap)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	rev, err := cs.SetCandidate("admin", 0, c)
	if err == nil {
		_, err = cs.Commit("admin", rev, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// The console has every gate of the service: a heartbeat path that is up, a standby, and two releases.
func TestTheConsolePassesTheGatesOfTheService(t *testing.T) {
	old := hostUIDOf
	defer func() { hostUIDOf = old }()
	hostUIDOf = func(string) (int, error) { return 0, errors.New("no such user") }
	run, d, ap := hostConfigDir(t)
	seedPair(t, d, ap)
	_, doc := run("", "export")
	path := strings.Replace(doc, "172.16.0.2", "172.16.0.3", 1)
	if path == doc {
		t.Fatal(doc)
	}
	before := ap.n
	for _, c := range [][]string{{"import", "-host-settings"}, {"import", "-host-settings", "-check"}} {
		if n, out := run(path, c...); n != 1 || !strings.Contains(out, "heartbeat path") {
			t.Errorf("%v: the path on which the peer is heard was changed: %d %s", c, n, out)
		}
	}
	other := ringing(doc)
	if other == doc {
		t.Fatal(doc)
	}
	if n, out := run(other, "import", "-check"); n != 0 || ap.n != before || inForce(t, d).Timers.RingSeconds == 77 {
		t.Fatal("a check changed something, or refused what fits:", n, out)
	}

	release := filepath.Join(d, "peer-release.json")
	if err := os.WriteFile(release, []byte(`{"release":"v1.2.3","upgrading":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"import"}, {"import", "-check"}} {
		if n, out := run(other, c...); n != 1 || ap.n != before {
			t.Errorf("%v: changed while the other node is upgraded: %s", c, out)
		}
	}
	if err := os.Remove(release); err != nil {
		t.Fatal(err)
	}

	hostUIDOf = func(string) (int, error) { return os.Geteuid(), nil }
	status := statusFile(t, "standby", 0)
	for _, c := range [][]string{{"import"}, {"import", "-check"}} {
		var out strings.Builder
		n := configCommand(t.Context(), append(c, "-state-dir", d, "-audit-key-file", filepath.Join(d, "audit.key"), "-config-dir", filepath.Join(d, "config"), "-ha-status", status), strings.NewReader(other), &out, &out, func() int { return 2 })
		if n != 1 || ap.n != before {
			t.Errorf("%v: the standby took a change of what the active node gives: %s", c, out.String())
		}
	}
	if n, out := run(other, "import"); n != 0 || inForce(t, d).Timers.RingSeconds != 77 {
		t.Fatal(n, out)
	}
}

func TestTheGatesAskTheHAService(t *testing.T) {
	cs := testStore(t)
	o := opts(t, "none", os.Geteuid()+1, nil)
	o.ctlSock, o.freeze = filepath.Join(t.TempDir(), "none"), freeze.New("v1", func() bool { return false }, time.Now, "")
	setGates(t.Context(), cs, o)
	c, err := config.Parse(strings.NewReader(pairDoc))
	if err != nil {
		t.Fatal(err)
	}
	commit := func() error {
		rev, err := cs.SetCandidate("a", cs.CandidateRevision(), c)
		if err == nil {
			_, err = cs.Commit("a", rev, 0)
		}
		return err
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	pair := *c.HA
	pair.DeadMS = 4000
	c.HA = &pair
	if err := commit(); err == nil || !strings.Contains(err.Error(), "did not say which settings") {
		t.Fatal(err)
	}
}

func TestAnUnfinishedEditOfTheWebInterfaceStays(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	edit := inForce(t, d)
	edit.Listen.UDPPort = 5099
	cs, err := cfgstore.Open(filepath.Join(d, "config"), ap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.SetCandidate("vera", cs.CandidateRevision(), edit); err != nil {
		t.Fatal(err)
	}
	_ = cs.Close()
	if n, out := run("", "web-allow", "-sources", "10.0.0.0/16"); n != 0 || !strings.Contains(out, "unfinished edit") {
		t.Fatal(n, out)
	}
	cs, err = cfgstore.Open(filepath.Join(d, "config"), ap)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	if c, _, ok := cs.Candidate(); !ok || c.Listen.UDPPort != 5099 {
		t.Error("the edit is gone")
	}
}

func TestAChangeOfTheNetworkCanWait(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	state := func() (st hostState) {
		t.Helper()
		n, out := run("", "state")
		if err := json.Unmarshal([]byte(out), &st); err != nil || n != 0 {
			t.Fatal(out)
		}
		return st
	}
	if st := state(); st.Pending || st.Version != 1 || st.Port != 8443 || !slices.Equal(st.Addresses, []string{"10.0.0.5"}) || !slices.Equal(st.Allow, []string{"10.0.0.0/24"}) {
		t.Fatalf("%+v", st)
	}
	if n, out := run("", "web-allow", "-sources", "10.9.0.0/16", "-wait"); n != 0 {
		t.Fatal(out)
	}
	if st := state(); !st.Pending || st.Deadline.IsZero() || !slices.Equal(st.Allow, []string{"10.9.0.0/16"}) {
		t.Fatalf("%+v", st)
	}
	if n, _ := run("", "web-allow", "-sources", "10.8.0.0/16"); n != 1 {
		t.Error("a change while one waits")
	}
	if n, out := run("", "back"); n != 0 || state().Pending || !slices.Equal(state().Allow, []string{"10.0.0.0/24"}) {
		t.Fatal(n, out)
	}
	if n, out := run("", "set-web", "-address", "10.0.0.5", "-port", "9443", "-wait"); n != 0 || state().Port != 9443 {
		t.Fatal(n, out)
	}
	if n, out := run("", "confirm"); n != 0 || state().Pending || state().Port != 9443 {
		t.Fatal(n, out)
	}
	// what is no change of the network does not wait
	_, doc := run("", "export")
	if n, out := run(ringing(doc), "import", "-wait"); n != 0 || state().Pending || inForce(t, d).Timers.RingSeconds != 77 {
		t.Fatal(n, out)
	}
}
