# SNMPv3 INFORM: confirmed alarm notifications

## Description
A trap is sent and forgotten: the SBC cannot tell whether it arrived. An SNMPv3 channel can now send INFORM requests (`"notify": "inform"`), which the receiver confirms, so an unconfirmed alarm is an undelivered event that is retried and raised like a webhook's.

## Acceptance Criteria
- The channel sends an InformRequest and succeeds only when the receiver's authenticated Response arrives; the same message is sent again at each timeout (three tries of five seconds).
- The receiver is the authoritative engine: the SBC discovers its engine ID, boots and time (RFC 3414), localizes the keys to it, keeps its clock, and learns it again when the receiver reports a changed engine or time window.
- Responses that are not authenticated with the channel's keys, or are at a lower security level, are ignored; reports (wrong digest, unknown user, security level) are returned as errors that name the cause.
- An error status in the Response makes the event "refused", skipped after three tries like a webhook 422; no answer and reports leave the event queued and raise the delivery alarm.
- No engine state is kept for informs; `engine_id` is refused with them; channel settings are still checked per type.
- net-snmp's `snmptrapd` confirms informs for SHA-1/224/256/384/512 with AES and for SHA-256 without encryption, and a wrong password is reported as `usmStatsWrongDigests`.

## Work Implemented
- `internal/snmpv3/inform.go` (client, discovery, message reader with HMAC check and decryption, reports), `snmpv3.go` (shared message builder, master key split from localization, `ValidOID`), `internal/alarm/snmp.go` and `channels.go` (`notify`), `test/snmpsend` (`-inform`).
- `docs/ALARMS.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test -race ./...`, `make lint`, `make integration` (includes the live snmptrapd test; Docker).
- With a real NMS: create the user without an engine ID, set `"notify": "inform"`, raise an alarm and see it confirmed; block the reply path and see the delivery alarm.
