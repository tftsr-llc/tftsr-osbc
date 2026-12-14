# i3 logging: alarms

## Description
Nothing told an operator that the record of emergency calls was not being made or delivered.

## Acceptance Criteria
- An alarm for a logging service whose status is missing or stale, for a Logging Service that cannot be reached, for lost events (critical) and for refused events.
- Alarms end when the cause ends, or when the i3_logging section is removed; a stale status ends none.
- The management service gets no access to the logging service's keys.

## Work Implemented
- `osbc-i3log` reports the events its spool dropped; `service.ReadStatus` reads a current status.
- Four `i3log.*` alarms in `osbc-api`; the status file and its folder are world-readable (counts and server names only).
- Manual pages (`docs/ALARMS.md`, `docs/CONFIG.md`, `docs/I3-LOGGING.md`) and tests.

## Testing Needed
- On the lab pair: point a server at a closed port and see `i3log.server_unreachable`; stop osbc-i3log and see `i3log.status.unknown`.
