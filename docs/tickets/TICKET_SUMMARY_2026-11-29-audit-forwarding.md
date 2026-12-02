# OSBC: forwarding the audit log to a remote collector (RFC 5424 over TLS)

## Description
A copy of every audit record now leaves the machine: the management service forwards the log to a syslog collector over TLS, so that
whoever holds this machine's disk cannot rewrite history unseen.

## Acceptance Criteria
- Records go out in order as RFC 5424 messages with RFC 5425 octet-counting framing; severity follows the result; the structured data carries the sequence number, the fields, `prev` and `mac`; values and names are escaped.
- The collector's certificate is always verified (given CA or system roots, expected name); an untrusted collector gets nothing. A client certificate can be presented, its key refused unless private.
- The audit log is the spool: the sent position (sequence number and MAC) is kept in a private state file; a restart sends nothing twice; a collector that was away is caught up; a dropped connection loses nothing (records can be sent twice).
- Every record is checked against its MAC and the chain before it is sent; a changed log is not forwarded past the change; a state ahead of the log stops the forwarding; records removed by a prune are skipped and audited as `audit.forward.gap`.
- `GET /v1/status` shows `audit_forward` (acked, head, connected, failing) without the error text.
- `osbc-api serve` takes `-syslog-addr/-server-name/-ca/-cert/-key/-state`, refuses an incomplete setup, and stops the forwarder before it closes the log.

## Work Implemented
`internal/auditfwd` (forwarder, message format, state), `internal/audit/tail.go` (`RecordsAfter`, `Changed`, `PrunedError`), `internal/api` (status), `cmd/osbc-api` (flags, wiring), docs (API, OPERATIONS, ROADMAP), tests including a real TLS collector end to end.

- Security review fixed: the position is sealed with the audit key and must be a position (a number with its MAC), `RecordsAfter` demands and checks the MAC of the record it follows (also at the head and at a pruned base) and refuses a sealed segment that ends in half a record, continues at a cursor instead of rescanning, the timestamp has at most 6 digits, details are one JSON parameter and the chain fields come first, the gap record is written before the position moves, the key is checked on the descriptor that is read, the kernel send queue must be empty (Linux), stopping interrupts a blocked write and a last bounded pass sends the records of the shutdown, and `osbc-audit prune` keeps unforwarded segments.

## Testing Needed
`make test lint`, the full live suite; on a real collector (rsyslog or syslog-ng with a TLS listener) check the messages and the status. Open: no acknowledgement exists in RFC 5425 (documented), delivery for the other logs and alarms (alarm engine item).
