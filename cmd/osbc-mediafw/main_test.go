// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestItNeedsItsFileAndRefusesOneThatIsNoJSON(t *testing.T) {
	if got := run(nil, io.Discard); got != 2 {
		t.Errorf("no file: %d", got)
	}
	bad := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{bad, bad + ".none"} {
		if got := run([]string{f}, io.Discard); got != 1 {
			t.Errorf("%s: %d", f, got)
		}
	}
}
