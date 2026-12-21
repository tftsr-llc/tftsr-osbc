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

func TestUsageIsRefusedWithoutTheSpoolAndTheOwner(t *testing.T) {
	for _, args := range [][]string{nil, {"run"}, {"run", "-spool", "/x"}, {"run", "-owner", "x"}, {"verify"}, {"run", "-spool", "/x", "-owner", "x", "extra"}} {
		var out, errb bytes.Buffer
		if c := run(args, &out, &errb, 0); c != 2 {
			t.Errorf("%v: %d", args, c)
		}
	}
}

func TestTheHelperRunsAsRootOnly(t *testing.T) {
	var out, errb bytes.Buffer
	if c := run([]string{"run", "-spool", t.TempDir(), "-owner", me(t)}, &out, &errb, 1000); c != 1 || !strings.Contains(errb.String(), "root") {
		t.Errorf("%d %s", c, errb.String())
	}
}

func TestNothingWaitingIsNotAnError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	c := run([]string{"run", "-spool", dir, "-owner", me(t), "-work", t.TempDir()}, &out, &errb, 0)
	if os.Geteuid() == 0 {
		// where the tests run as root (CI), the service user is root: the helper refuses that, which is what it must do
		if c != 1 || !strings.Contains(errb.String(), "must not be root") {
			t.Errorf("a root service user: %d %s", c, errb.String())
		}
		return
	}
	if c != 0 {
		t.Errorf("%d %s", c, errb.String())
	}
}

func TestMountOptionsAreTheOnesTheUpgradeToolRequires(t *testing.T) {
	// osbc-upgrade refuses a medium that is not its own mount point, read-only with nodev, nosuid and noexec
	for _, want := range []string{"loop", "ro", "nodev", "nosuid", "noexec"} {
		if !strings.Contains(","+mountOptions+",", ","+want+",") {
			t.Errorf("the medium is mounted without %s", want)
		}
	}
}
