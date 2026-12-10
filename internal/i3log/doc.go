// SPDX-License-Identifier: AGPL-3.0-only

// Package i3log builds, signs and delivers NENA i3 LogEvents (NENA-STA-010.3f 4.12.3.1, 5.10) to a Logging Service. It is self-contained: nothing
// in the SBC's configuration, rendering or services uses it yet.
//
//   - event.go: typed events with strict builders. An event holds the data meant for the Logging Service only; whatever prints it (fmt, log/slog,
//     encoding/json, text marshalling) gets a fixed redacted text. Only Payload gives the content out.
//   - jws.go, signer.go: the flat JWS of section 5.10, unsigned ("none") or signed with Ed448 ("EdDSA"), the certificate by value (x5c) or by
//     reference (x5u with x5t#256), and the choice of algorithm from the service's Versions answer.
//   - client.go: the HTTP client (POST LogEvents, GET Versions) and the classification of every outcome for the spool that comes later.
//
// The package logs nothing. Its errors are fixed texts that name a field and never repeat a value.
package i3log
