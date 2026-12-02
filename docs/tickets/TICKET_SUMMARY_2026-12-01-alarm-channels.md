# Alarm channels: a place in the queue for each destination, and the webhook

## Description
The alarm engine had one cursor in its event queue and one built-in destination (the audit collector). Several destinations need to be independent: a broken one must not hold up another. This change gives each channel its own cursor, adds a channels file, and adds the webhook channel (HTTPS POST of JSON, signed with an HMAC) next to syslog.

## Acceptance Criteria
- An event is kept until every registered channel has taken it; a channel set up later starts with the oldest event that is still kept; a channel taken away stops holding events; no channel means no event is kept. The cursors survive a restart; a cursor beyond the events is refused.
- The channels file is strict (unknown fields, wrong-type fields, duplicate or bad names, more than 16 channels, trailing data are refused), is not written by others, and holds no secret.
- A webhook is https only, checks the server's certificate, signs the body, sends a bearer token when given, takes any non-2xx as a failure and does not follow redirects or use a proxy; an error does not carry the URL.
- A channel can carry only the alarms at or above a severity.

## Work Implemented
- `internal/alarm`: `Register`, `PendingFor`, `DoneFor`, per-channel cursors; `webhook.go`, `channels.go`, the shared TLS configuration; `Run` per channel and `RunRepeat` once.
- `cmd/osbc-api`: `-alarm-channels`, one delivery goroutine per channel, the audit collector as the channel `syslog`.
- `docs/ALARMS.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- With a test endpoint: `osbc-api serve -alarm-channels FILE`, raise an alarm (stop the signalling service), see the POST with a valid signature; stop the endpoint and see `alarm.delivery.failing` for it and the alarms of the other channel still delivered.
