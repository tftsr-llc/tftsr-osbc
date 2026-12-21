// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func me(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func TestUsage(t *testing.T) {
	var o, e bytes.Buffer
	if c := run(nil, &o, &e, 0); c != 2 {
		t.Errorf("%d", c)
	}
	if c := run([]string{"run"}, &o, &e, 0); c != 2 {
		t.Errorf("%d", c)
	}
}

func TestRootOnly(t *testing.T) {
	var o, e bytes.Buffer
	if c := run([]string{"run", "-spool", t.TempDir(), "-owner", me(t)}, &o, &e, 1000); c != 1 || !strings.Contains(e.String(), "root") {
		t.Errorf("%d %s", c, e.String())
	}
}

func TestNothingWaiting(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	c := run([]string{"run", "-spool", dir, "-owner", me(t)}, &o, &e, 0)
	if os.Geteuid() == 0 {
		if c != 1 || !strings.Contains(e.String(), "must not be root") {
			t.Errorf("a root service user: %d %s", c, e.String())
		}
		return
	}
	if c != 0 {
		t.Errorf("%d %s", c, e.String())
	}
}

func TestReadSystemUUID(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if g, err := readSystemUUID(write("ok", "4C4C4544-0042-3510-8052-B9C04F4D3033\n")); err != nil || g != "4c4c4544-0042-3510-8052-b9c04f4d3033" {
		t.Errorf("%q %v", g, err)
	}
	for name, body := range map[string]string{"zero": "00000000-0000-0000-0000-000000000000\n", "junk": "To Be Filled By O.E.M.\n", "empty": "", "big": strings.Repeat("a", 100000)} {
		if g, err := readSystemUUID(write(name, body)); err == nil {
			t.Errorf("%s accepted as %q", name, g)
		}
	}
	if _, err := readSystemUUID(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "system UUID") {
		t.Errorf("%v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "ok"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := readSystemUUID(filepath.Join(dir, "link")); err == nil {
		t.Error("a link is not followed")
	}
}

func TestCaptureFlagIsKnown(t *testing.T) {
	var o, e bytes.Buffer
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if c := run([]string{"run", "-spool", dir, "-owner", me(t), "-capture", t.TempDir()}, &o, &e, 1000); c != 1 || strings.Contains(e.String(), "usage") {
		t.Errorf("%d %s", c, e.String())
	}
}

func TestNoBMCSaysAVirtualMachineUsesRedfish(t *testing.T) {
	if !strings.Contains(errNoBMC.Error(), "a virtual machine has no BMC: use the redfish method") {
		t.Error(errNoBMC)
	}
}
