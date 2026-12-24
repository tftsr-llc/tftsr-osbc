// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/applyspool"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/filesweb"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/sigstatus"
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

// auditLines are the records of the audit log of the folder.
func auditLines(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "audit", "audit.log")) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// With no HA service the addresses of a path change after one wait, and the record says that nobody was asked. A "no" stays a no.
func TestAPathWithNobodyToAskIsNotedInTheAuditLog(t *testing.T) {
	oldUID, oldWait := hostUIDOf, pathsWait
	defer func() { hostUIDOf, pathsWait = oldUID, oldWait }()
	hostUIDOf = func(string) (int, error) { return os.Geteuid() + 1, nil }
	pathsWait = 300 * time.Millisecond
	run, d, ap := hostConfigDir(t)
	seedPair(t, d, ap)
	_, doc := run("", "export")
	path := strings.Replace(doc, "172.16.0.2", "172.16.0.3", 1)
	n, out := run(path, "import", "-host-settings", "-ha-control-socket", "/nonexistent/none.sock")
	if n != 0 || strings.Count(out, "without a check") != 1 || inForce(t, d).HA.Link.Peer != "172.16.0.3" {
		t.Fatal(n, out)
	}
	l := auditLines(t, d)
	if !strings.Contains(l[len(l)-1], `"ha_paths":"unchecked"`) {
		t.Error("the record does not say it:", l[len(l)-1])
	}
	if n, out := run(ringing(doc), "import"); n != 0 {
		t.Fatal(out)
	}
	if l = auditLines(t, d); strings.Contains(l[len(l)-1], "ha_paths") {
		t.Error("a change of something else says it too")
	}
}

// A commit that is made, and a command that then fails, is told as what it is.
type noConfirm struct{ *countingApplier }

func (noConfirm) ConfirmNetwork(string) error { return errors.New("the helper did not answer") }

func TestAnErrorAfterTheCommitSaysThatTheChangeIsInForce(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	firstApplier = func(string) (cfgstore.Applier, error) { return noConfirm{ap}, nil }
	n, out := run("", "web-allow", "-sources", "10.9.0.0/16")
	var st hostState
	_, s := run("", "state")
	if err := json.Unmarshal([]byte(s), &st); err != nil || n != 1 || !strings.Contains(out, "in force as version 2, but") || !st.Pending || st.Version != 2 || !strings.HasPrefix(st.By, "host:") {
		t.Fatal(n, out, s)
	}
	if l := auditLines(t, d); !strings.Contains(l[len(l)-1], `"version":"2"`) || !strings.Contains(l[len(l)-1], "did not answer") {
		t.Error(l[len(l)-1])
	}
}

func TestTheStateSaysWhichChangesWereTakenBack(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	if n, out := run("", "web-allow", "-sources", "10.9.0.0/16", "-wait"); n != 0 {
		t.Fatal(out)
	}
	if n, out := run("", "back"); n != 0 {
		t.Fatal(out)
	}
	if n, out := run("", "web-allow", "-sources", "10.8.0.0/16"); n != 0 {
		t.Fatal(out)
	}
	var st hostState
	_, s := run("", "state")
	if err := json.Unmarshal([]byte(s), &st); err != nil || !slices.Equal(st.Reverted, []int{2}) || st.Version != 4 {
		t.Fatal(s)
	}
}

type loader struct {
	*countingApplier
	loads int
	err   error
}

func (l *loader) Reapply(config.Config) error { l.loads++; return l.err }

// The files of a backup beside a configuration that is in force already: the TLS profile is loaded again, and nothing is applied (that would end every call).
func TestTheCertificatesAreLoadedAgainWithoutAnApply(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	l := &loader{countingApplier: ap}
	firstApplier = func(string) (cfgstore.Applier, error) { return l, nil }
	if n, out := run("", "load-tls"); n != 0 || l.loads != 0 || !strings.Contains(out, "uses no certificate") {
		t.Fatal("a configuration without TLS:", n, out)
	}
	_, doc := run("", "export")
	tls := strings.Replace(doc, `"tls_contexts": []`, `"tls_contexts": [{"name": "sip", "certificate_file": "/etc/osbc/tls/sip.crt", "private_key_file": "/etc/osbc/tls/sip.key", "ca_file": "/etc/osbc/tls/ca.crt"}]`, 1)
	tls = strings.Replace(tls, `"listen": {`, `"listen": {"tls_context": "sip",`, 1)
	tls = strings.Replace(tls, `"tls_port": 0`, `"tls_port": 5061`, 1)
	if n, out := run(tls, "import", "-host-settings"); n != 0 || tls == doc {
		t.Fatal(out)
	}
	before := ap.n
	if n, out := run("", "load-tls"); n != 0 || l.loads != 1 || ap.n != before {
		t.Fatal(n, out, l.loads, ap.n-before)
	}
	l.err = errors.New("the certificate and the key do not match")
	if n, out := run("", "load-tls"); n != 1 || !strings.Contains(out, "do not match") || ap.n != before {
		t.Fatal(n, out)
	}
	a := auditLines(t, d)
	if !strings.Contains(a[len(a)-1], "cli.config.load-tls") || !strings.Contains(a[len(a)-1], `"result":"error"`) {
		t.Error(a[len(a)-1])
	}
	// the real applier of the command offers it
	if _, ok := any(&applyspool.Client{}).(cfgstore.Reapplier); !ok {
		t.Error("the client of the spool cannot load the certificates")
	}
	if n, out := run("", "web-allow", "-sources", "10.8.0.0/16", "-wait"); n != 0 {
		t.Fatal(out)
	}
	if n, _ := run("", "load-tls"); n != 1 {
		t.Error("while a change waits nothing is loaded, and that is no success")
	}
}

// The answer of the HA service decides, in the command and in the service.
func TestTheAnswerOnThePathsDecides(t *testing.T) {
	oldUID, oldAsk := hostUIDOf, askHAPaths
	defer func() { hostUIDOf, askHAPaths = oldUID, oldAsk }()
	hostUIDOf = func(string) (int, error) { return os.Geteuid() + 1, nil }
	run, d, ap := hostConfigDir(t)
	seedPair(t, d, ap)
	_, doc := run("", "export")
	asked, may := 0, false
	var peer string
	askHAPaths = func(_ context.Context, _ string, _ int, link, _ ha.RuntimePath) (bool, error) {
		asked++
		peer = link.Peer.String()
		return may, nil
	}
	path := strings.Replace(doc, "172.16.0.2", "172.16.0.3", 1)
	if n, out := run(path, "import", "-host-settings"); n != 1 || asked != 1 || peer != "172.16.0.3" || !strings.Contains(out, "would not hear its peer") || inForce(t, d).HA.Link.Peer != "172.16.0.2" {
		t.Fatal("a healthy peer could be powered off:", n, out, asked, peer)
	}
	may = true
	if n, out := run(path, "import", "-host-settings"); n != 0 || asked != 2 || inForce(t, d).HA.Link.Peer != "172.16.0.3" {
		t.Fatal(n, out, asked)
	}
	c, err := config.Parse(strings.NewReader(pairDoc))
	if err != nil {
		t.Fatal(err)
	}
	may = false
	ask := askPaths(t.Context(), "", 1, func() bool { return true }, nil)
	if err := ask(c); err == nil {
		t.Error("the service does not take the answer")
	}
	// a yes is kept for the same change only, and a no for none
	n := 0
	one := once(func(config.Config) error {
		if n++; n == 2 {
			return errors.New("no")
		}
		return nil
	})
	other := c
	other.Listen.UDPPort = 5099
	for i, want := range []struct {
		c     config.Config
		ok    bool
		asked int
	}{{c, true, 1}, {c, true, 1}, {other, false, 2}, {c, true, 3}, {other, true, 4}} {
		if err := one(want.c); (err == nil) != want.ok || n != want.asked {
			t.Errorf("%d: %v, asked %d", i, err, n)
		}
	}
}

func TestTheStateNamesTheCertificatesOfTheConfiguration(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	files := func() []string {
		var st hostState
		if _, s := run("", "state"); json.Unmarshal([]byte(s), &st) != nil {
			t.Fatal(s)
		}
		return st.Files
	}
	if l := files(); len(l) != 0 {
		t.Error(l)
	}
	cs, err := cfgstore.Open(filepath.Join(d, "config"), ap)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := cs.Running()
	c.TLSContexts = []config.TLSContext{{Name: "a", CertificateFile: "/etc/osbc/tls/a.pem", PrivateKeyFile: "/etc/osbc/tls/a.key", CAFile: "/etc/osbc/tls/ca.pem"}, {Name: "b", CAFile: "/etc/osbc/tls/ca.pem"}}
	if _, _, err := put(cs, "vera", c, false); err != nil {
		t.Fatal(err)
	}
	if err := cs.Close(); err != nil {
		t.Fatal(err)
	}
	l := files()
	slices.Sort(l)
	if !slices.Equal(l, []string{"/etc/osbc/tls/a.key", "/etc/osbc/tls/a.pem", "/etc/osbc/tls/ca.pem"}) {
		t.Error(l)
	}
}

// noAnswer is what an applier says that did its work, and whose answer did not come.
type noAnswer struct{}

func (noAnswer) Error() string   { return "no answer" }
func (noAnswer) Uncertain() bool { return true }

func TestTheStateSaysThatAChangeIsNotFinished(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	state := func() (st hostState) {
		if _, s := run("", "state"); json.Unmarshal([]byte(s), &st) != nil {
			t.Fatal(s)
		}
		return st
	}
	if st := state(); st.Unfinished || st.Version == 0 {
		t.Errorf("%+v", st)
	}
	was := state().Version
	ap.err = noAnswer{}
	if n, s := run("", "web-allow", "-sources", "10.9.0.0/16"); n == 0 {
		t.Fatal(s)
	}
	if st := state(); !st.Unfinished || st.Version != was || st.Pending {
		t.Errorf("%+v", st)
	}
	ap.err = nil
	cs, err := cfgstore.Open(filepath.Join(d, "config"), ap) // what the management service does at its start
	if err != nil {
		t.Fatal(err)
	}
	cs.Tick()
	if err := cs.Close(); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.Unfinished {
		t.Errorf("%+v", st)
	}
}

// reporter is an applier that says what its restart did to the calls.
type reporter struct{ countingApplier }

func (*reporter) TakeRestartReport() *keepcalls.Report {
	return &keepcalls.Report{Kept: 7, Cut: 2, CutUrgent: 1, WaitedSeconds: 60}
}

// A change of the console says what it does to the calls before it is made, and what it did, as the web interface does.
func TestTheConsoleSaysWhatAChangeDoesToTheCalls(t *testing.T) {
	run, d, ap := hostConfigDir(t)
	seed(t, d, ap)
	_, doc := run("", "export")
	firstApplier = func(string) (cfgstore.Applier, error) { return &reporter{}, nil }
	sig := filepath.Join(d, "signalling.json")
	b, err := json.Marshal(sigstatus.Status{Version: 1, Time: time.Now(), Kamailio: sigstatus.Service{Active: true, State: "active"}, Calls: &keepcalls.Now{Time: time.Now(), Up: 9, SetUp: 2, Urgent: 1}})
	if err == nil {
		err = os.WriteFile(sig, b, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"import"}, {"rollback", "-version", "1"}} {
		n, out := run(ringing(doc), append(args, "-signalling-status", sig)...)
		if n != 0 {
			t.Fatal(args, n, out)
		}
		before := strings.Index(out, "9 calls are up, 2 are being set up (1 of them emergency calls)")
		after := strings.Index(out, "7 calls that were up go on")
		if before < 0 || after < before || !strings.Contains(out, "The signalling service restarts") || !strings.Contains(out, "2 calls that were being set up were cut") {
			t.Errorf("%v: %s", args, out)
		}
	}
	// what waits for a new login goes back, and says it too
	if n, out := run("", "set-address", "-link", "eth0", "-address", "10.0.0.6/24", "-gateway", "10.0.0.1", "-wait"); n != 0 {
		t.Fatal(n, out)
	}
	if n, out := run("", "back"); n != 0 || !strings.Contains(out, "7 calls that were up go on") {
		t.Error(n, out)
	}
	// how many calls there are is not known when the helper does not run, and that keeps nothing away
	if n, out := run(ringing(doc), "import", "-signalling-status", filepath.Join(d, "none")); n != 0 || !strings.Contains(out, "How many calls there are now is not known.") {
		t.Error(n, out)
	}
}

// A fence that names this very machine is refused in the console as in the web interface, before anything is changed; when nobody says what machine this is, the person
// and the audit log hear it.
func TestTheConsoleRefusesAFenceOfThisNode(t *testing.T) {
	oldUID, oldFiles := hostUIDOf, hostFiles
	defer func() { hostUIDOf, hostFiles = oldUID, oldFiles }()
	hostUIDOf = func(string) (int, error) { return 0, errors.New("no such user") }
	const own, peer = "4c4c4544-0042-3510-8052-b9c04f4d3033", "4c4c4544-0042-3510-8052-b9c04f4d3044"
	h := &uuidHelper{res: filesweb.Result{OK: true, UUID: own}}
	hostFiles = func(string) api.FileHelper { return h }
	run, d, ap := hostConfigDir(t)
	seedPair(t, d, ap)
	_, doc := run("", "export")
	with := func(id string) string {
		s := strings.Replace(doc, `"node_id":`, `"fence": {"method": "proxmox", "address": "10.0.0.9", "node": "pve", "vmid": 102, "user": "osbc@pve!fence", "credentials_file": "/etc/osbc-ha/pve.cred", "system_uuid": "`+id+`"}, "node_id":`, 1)
		if s == doc {
			t.Fatal(doc)
		}
		return s
	}
	before := ap.n
	for _, c := range [][]string{{"import", "-host-settings", "-check"}, {"import", "-host-settings"}} {
		if n, out := run(with(own), c...); n != 1 || !strings.Contains(out, "is this node itself") || ap.n != before {
			t.Errorf("%v: %d %s", c, n, out)
		}
	}
	if n, out := run(with(peer), "import", "-host-settings"); n != 0 || strings.Contains(out, "could not be checked") || inForce(t, d).HA.Fence == nil {
		t.Fatal("the fence of the other node:", n, out)
	}
	h.err = filesweb.ErrNoAnswer
	n, out := run(with("4c4c4544-0042-3510-8052-b9c04f4d3055"), "import", "-host-settings")
	l := auditLines(t, d)
	if n != 0 || strings.Count(out, "could not be checked") != 1 || !strings.Contains(l[len(l)-1], `"fence":"not_checked"`) {
		t.Error("nobody was told that it was not checked:", n, out, l[len(l)-1])
	}
}
