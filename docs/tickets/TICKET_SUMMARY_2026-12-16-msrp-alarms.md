# MSRP relay: alarms and metrics

## Description
The MSRP relay counted what it refused but nothing read the counts: a full relay or an unreadable revocation list went unnoticed.

## Acceptance Criteria
- Alarms for a relay that does not report, refused and nearly exhausted sessions, failed connections, refused certificates and a revocation list the relay does not hold.
- Metrics on the management API.
- Nothing of a session (address, path, message) in the status, alarms or metrics.

## Work Implemented
- `osbc-msrp -status FILE`: writes counters and the state of its revocation lists every 5 seconds (`/run/osbc-msrp/status.json`).
- `osbc-api`: six `msrp.*` alarms and the `osbc_msrp_*` metrics.
- `Stats.RefusedFull`; manuals updated.

## Testing Needed
- Unit and live suite.
- On the lab pair: stop `osbc-msrp` and confirm `msrp.status.unknown`; check the metrics.
