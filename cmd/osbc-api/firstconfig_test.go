// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/audit"
	"github.com/tftsr-llc/tftsr-osbc/internal/cfgstore"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

type countingApplier struct {
	n   int
	err error
}

func (a *countingApplier) Apply(config.Config) error { a.n++; return a.err }

func TestTheInstallersConfigurationIsAppliedOnce(t *testing.T) {
	d := t.TempDir()
	key := filepath.Join(d, "audit.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.LoadKey(key); err != nil {
		t.Fatalf("the test's key is not in the form of the log: %v", err)
	}
	for _, p := range []string{"audit", "auth", "config"} {
		if err := os.MkdirAll(filepath.Join(d, p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ap := &countingApplier{err: errors.New("the helper refused")}
	old := firstApplier
	t.Cleanup(func() { firstApplier = old })
	firstApplier = func(string) (cfgstore.Applier, error) { return ap, nil }
	file := filepath.Join(d, "first.json")
	put := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil { //nolint:gosec // the test's own temporary directory
			t.Fatal(err)
		}
	}
	const good = `{"listen":{"address":"192.0.2.10","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["192.0.2.10"]},"trunks":[],"routes":[]}`
	try := func() (int, string) {
		var out strings.Builder
		n := firstConfig([]string{"-file", file, "-state-dir", d, "-audit-key-file", key, "-config-dir", filepath.Join(d, "config")}, &out, &out, func() int { return 2 })
		return n, out.String()
	}
	there := func() bool { _, err := os.Lstat(file); return err == nil }

	put(`{"listen":`)
	if n, out := try(); n != 1 || !there() || ap.n != 0 {
		t.Fatalf("a broken file: %d %s", n, out)
	}
	put(good)
	if n, out := try(); n != 1 || !there() || ap.n != 1 {
		t.Fatalf("a refusal must be tried again at the next boot: %d %s", n, out)
	}
	ap.err = nil
	if n, out := try(); n != 0 || there() || ap.n < 2 {
		t.Fatalf("%d %s", n, out)
	}
	applied := ap.n
	if n, out := try(); n != 0 || ap.n != applied { // nothing left to do
		t.Fatalf("%d %s", n, out)
	}
	put(strings.ReplaceAll(good, "192.0.2.10", "192.0.2.99")) // a node that has a configuration keeps it
	if n, out := try(); n != 0 || there() || !strings.Contains(out, "already") {
		t.Fatalf("%d %s", n, out)
	}
	cs, err := cfgstore.Open(filepath.Join(d, "config"), ap)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	if c, ok := cs.Running(); !ok || c.Listen.Address != "192.0.2.10" {
		t.Errorf("%v %+v", ok, c.Listen)
	}
	if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Symlink(key, file); err != nil {
		t.Fatal(err)
	}
	if n, _ := try(); n != 1 {
		t.Error("a link was followed")
	}
}
