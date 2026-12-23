// SPDX-License-Identifier: AGPL-3.0-only

//go:build release

package license

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// developmentFingerprint is the SHA-256 of the text of the development vendor.pub (the public half of the signing key whose seed lives on
// the developer's machine). It is the fingerprint and not the key so that a secret scanner has nothing to mistake for a secret.
const developmentFingerprint = "80d47728e5ca377cc367748f15feea44a9fe4c383f08902503f9a4478cd9f2f5"

// TestReleaseBuildsDoNotTrustTheDevelopmentKey fails until vendor.pub holds the production license server's public key: anyone who holds the
// development seed could otherwise mint licenses that verify on every release build. Run it with `make release-check`.
func TestReleaseBuildsDoNotTrustTheDevelopmentKey(t *testing.T) {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(vendorKeyHex))))
	if hex.EncodeToString(sum[:]) == developmentFingerprint {
		t.Fatal("internal/license/vendor.pub is the development key: put the production public key there before a release")
	}
}
