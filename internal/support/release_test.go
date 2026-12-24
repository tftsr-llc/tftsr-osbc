// SPDX-License-Identifier: AGPL-3.0-only

//go:build release

package support

import (
	"os"
	"testing"
)

// TestReleaseBuildsDoNotSealForTheTestKey fails until support.pub holds the public half of the key in Vault: anybody can open what is sealed with the test key.
// Run it with `make release-check`.
func TestReleaseBuildsDoNotSealForTheTestKey(t *testing.T) {
	k, err := Key()
	if err != nil {
		t.Fatal(err)
	}
	if k.Test() {
		t.Fatalf("internal/support/support.pub is the test key (%s): put the public key of support there before a release (docs/SUPPORT-BUNDLE.md)", k.ID)
	}
	b, err := os.ReadFile("testdata/support-test.key")
	if err != nil {
		t.Fatal(err)
	}
	if opens(t, k, b) {
		t.Fatal("internal/support/support.pub is the test key under another name: its private half is in the repository")
	}
}
