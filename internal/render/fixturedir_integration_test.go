// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"os"
	"testing"
)

// The scratch directory handed to a container must be traversable by whoever runs inside it. The containers here run with every capability
// dropped, so even their root user needs real permission: os.MkdirTemp's 0700 (owned by the host user) is enough on a Mac, where Docker's file
// sharing maps ownership, and fails on a Linux host such as a CI runner ("Permission denied" reading kamailio.cfg).
func TestTheFixtureDirectoryCanBeReadByAContainer(t *testing.T) {
	dir := mkFixtureDir(t, "kamailio-mode-")
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got&0o055 != 0o055 {
		t.Errorf("the fixture directory is %o: group and others must be able to read and enter it (at least 0555)", got)
	}
	if got := fi.Mode().Perm(); got&0o002 != 0 {
		t.Errorf("the fixture directory is %o: it must not be writable by others", got)
	}
}
