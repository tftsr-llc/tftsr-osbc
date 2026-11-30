// SPDX-License-Identifier: AGPL-3.0-only

//go:build release

package license

import (
	"strings"
	"testing"
)

// developmentKey is the public half of the development signing key whose seed lives on the developer's machine. It is not a secret.
const developmentKey = "0a54904509807266363eed6f107e005abac4a19ad40d70b4d7f4a3cc800b6c4c"

// TestReleaseBuildsDoNotTrustTheDevelopmentKey fails until vendor.pub holds the production license server's public key: anyone who holds the
// development seed could otherwise mint licenses that verify on every release build. Run it with `make release-check`.
func TestReleaseBuildsDoNotTrustTheDevelopmentKey(t *testing.T) {
	if strings.TrimSpace(vendorKeyHex) == developmentKey {
		t.Fatal("internal/license/vendor.pub is the development key: put the production public key there before a release")
	}
}
