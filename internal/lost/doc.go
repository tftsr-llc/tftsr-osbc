// SPDX-License-Identifier: AGPL-3.0-only

// Package lost is the LoST (RFC 5222) client of an emergency call's location based routing (NENA-STA-010): it takes the location out of a SIP
// request, asks an ECRF where a call from there goes, and answers with the name of a configured trunk.
//
// Everything it reads (the SIP request, the ECRF's answer) is untrusted: sizes, depth and counts are bounded, document type declarations
// are refused, and nothing a server says becomes a next hop: Decision can only hold a trunk name of the caller's own table or a Reason.
// The location is never logged: the package logs nothing, its errors are fixed texts, and the types that hold a location print redacted.
// Location references (HELD, SUBSCRIBE) are returned to the caller and never fetched here.
//
// Calls that ask the same (service and exact location) while a query is under way share it: the server sees only the first call's
// call and incident identifiers. The process needs an RLIMIT_NOFILE of at least about (MaxInFlight + 1) x servers (6001 x servers by
// default) plus its other sockets, the SIP ones included.
package lost
