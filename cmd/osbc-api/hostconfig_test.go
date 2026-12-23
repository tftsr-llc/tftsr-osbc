// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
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
		n := configCommand(append(args, "-state-dir", d, "-audit-key-file", key, "-config-dir", filepath.Join(d, "config"), "-ha-status", filepath.Join(d, "none")), strings.NewReader(stdin), &out, &out, func() int { return 2 })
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
	if n, out := run(strings.Replace(doc, "192.0.2.10/24", "192.0.2.77/24", 1), "import"); n != 1 || !strings.Contains(out, "already") {
		t.Fatal("the addresses of the document were taken without being asked for:", n, out)
	}

	before := ap.n
	for _, bad := range [][]string{{"set-address", "-link", "eth1", "-address", "10.9.0.5/16"}, {"set-address", "-link", "eth0", "-address", "x"}, {"rollback", "-version", "99"}, {"web-allow", "-sources", "nobody"}, {"import"}} {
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
