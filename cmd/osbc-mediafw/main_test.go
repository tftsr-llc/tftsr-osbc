// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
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

// Root with CAP_NET_ADMIN alone may not enter the folders of the signalling service's resolver without its group.
func TestTheUnitMayReadWhatTheResolverKnows(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/osbc-mediafw.service")
	if err != nil || !strings.Contains(string(b), "\nSupplementaryGroups=kamailio\n") {
		t.Errorf("%v", err)
	}
}
