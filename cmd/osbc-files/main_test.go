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
