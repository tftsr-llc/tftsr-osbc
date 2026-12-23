// SPDX-License-Identifier: AGPL-3.0-only

package hostnet

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// What the installer wrote is the SBC's own: the first configuration finds the host as it wants it, changes nothing and asks for no confirmation.
func TestTheFilesOfTheInstallerAreTheSBCsOwn(t *testing.T) {
	d := t.TempDir()
	m := NewManager(d, filepath.Join(d, "state"))
	m.Lookup = nil
	m.Run = func(_ context.Context, argv []string) error { t.Errorf("it ran %v", argv); return nil }
	links := []config.Interface{{Name: "eno1", Kind: "ethernet", Role: config.RoleManagement, Addresses: []string{"10.0.0.5/24"}}}
	if err := m.WriteFirst(links); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(d, Dir, FileName("eno1")))
	if err != nil || fi.Mode().Perm() != FileMode {
		t.Fatal(fi, err)
	}
	p, err := m.Apply(context.Background(), links, "a-digest")
	if err != nil || p.Tag != "" {
		t.Errorf("%+v %v", p, err)
	}
	if err := m.WriteFirst(links); err == nil {
		t.Error("a host whose network the SBC has was written again")
	}
	// a file somebody else made is never taken over
	d = t.TempDir()
	m = NewManager(d, filepath.Join(d, "state"))
	f := filepath.Join(d, Dir, FileName("eno1"))
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte("theirs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.WriteFirst(links); err == nil {
		t.Error("a file of an administrator was overwritten")
	}
	if b, _ := os.ReadFile(f); string(b) != "theirs" { //nolint:gosec // a test file
		t.Errorf("%q", b)
	}
}
