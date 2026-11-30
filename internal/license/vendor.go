// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"crypto/ed25519"
	_ "embed" // the vendor public key
	"encoding/hex"
	"strings"
)

// vendorKeyHex is the public key licenses are verified against: 64 hexadecimal digits in vendor.pub, compiled into the binary (never read
// from the configuration or from disk at run time, so that a host cannot be pointed at another issuer).
//
// THE FILE IN THE REPOSITORY IS A DEVELOPMENT KEY: its private half is on the developer's machine and signs the licenses used in tests and on
// the bench. Before a release, replace vendor.pub with the production public key of the license server's signing key (docs/LICENSING.md):
// no code changes.
//
//go:embed vendor.pub
var vendorKeyHex string

// VendorKey returns a copy of the compiled-in vendor public key.
func VendorKey() ed25519.PublicKey {
	b, err := hex.DecodeString(strings.TrimSpace(vendorKeyHex))
	if err != nil || len(b) != ed25519.PublicKeySize {
		panic("license: vendor.pub is not an Ed25519 public key in hexadecimal") // a build with a bad key must not run
	}
	return ed25519.PublicKey(b)
}
