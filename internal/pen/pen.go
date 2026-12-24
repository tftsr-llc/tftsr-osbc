// SPDX-License-Identifier: AGPL-3.0-only

// Package pen holds the enterprise number of the product, in one place: the root of its SNMP objects and notifications (the MIBs, internal/mib), the engine IDs it
// makes and the name of its structured data in syslog are all built from it.
package pen

// Number is the enterprise number (IANA, "Private Enterprise Numbers"). Until the product has its own, it is Documentation, and a release is refused with that one
// (make release-check, the installer medium). To change it, write the new number here and run `go run ./cmd/osbc-snmp mibs -dir docs`.
const Number = "32473"

// Documentation is the number RFC 5612 reserves for examples in documentation: a product must not be released under it.
const Documentation = "32473"

// Arc is the root of all enterprise numbers.
const Arc = "1.3.6.1.4.1"

// OID is the root of the product's objects.
const OID = Arc + "." + Number

// Registered says whether the number is the product's own.
func Registered() bool { return Number != Documentation }
