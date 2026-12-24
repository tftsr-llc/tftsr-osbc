// SPDX-License-Identifier: AGPL-3.0-only

// Package pen holds the enterprise number of the product, in one place: the root of its SNMP objects and notifications (the MIBs, internal/mib), the engine IDs it
// makes and the name of its structured data in syslog are all built from it.
package pen

// Number is the enterprise number that IANA gave TFTSR ("Private Enterprise Numbers", 2026-12-24). Customers have it in their monitoring: it never changes. The files
// in docs are made from it with `go run ./cmd/osbc-snmp mibs -dir docs`.
const Number = "68265"

// Documentation is the number RFC 5612 reserves for examples in documentation: a product must not be released under it, and the checks of a release refuse it (make release-check, the installer medium).
const Documentation = "32473"

// Arc is the root of all enterprise numbers.
const Arc = "1.3.6.1.4.1"

// OID is the root of the product's objects.
const OID = Arc + "." + Number

// Registered says whether the number is the product's own.
func Registered() bool { return Number != Documentation }
