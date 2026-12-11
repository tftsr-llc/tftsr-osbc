# Ticket summary: NENA i3 logging, slice 3 (durable spool and sender)

## Description
Third slice of NENA i3 logging ([docs/I3-LOGGING.md](docs/I3-LOGGING.md)): the on-disk spool and the sender, as a library (`internal/i3log/spool`). Nothing
in Kamailio, rendering, configuration or the services uses it yet.

## Acceptance Criteria
- An event is written to one append-only queue per Logging Service, with fsync, and survives a crash: a torn last record is dropped, earlier records are never changed.
- The spool directory is 0700 and its files 0600, owned by the service's user; nothing is opened through a symbolic link; a loose or foreign directory or file is refused.
- The spool is capped at the lesser of `spool_max_mb` and the free space less a reserve, and by `max_age_hours`.
- On overflow SIP-message events are dropped first, then media events, and call, LoST, location and route events only when nothing else remains; every drop is counted by reason and type and surfaced for an alarm.
- Submit never blocks a caller beyond a few milliseconds: when the memory intake is full it drops and counts.
- One sender per Logging Service, ordered, every event to every server; retry with jittered capped backoff; permanent refusals are quarantined in a bounded folder; shutdown leaves unsent events spooled; restart resumes without repeats beyond at-least-once.
- Per-server health (up, last success, depth, oldest age, counters) is a struct.
- The private signing key keeps following symlinks (secret mounts) and its owner is checked; URN element FQDNs are written in lower case.

## Work Implemented
- `internal/i3log/spool`: `record.go` (record format, decoder), `queue.go` (segments, cursor, recovery, shedding, expiry), `spool.go` (intake, writer, budget, stats), `sender.go` (per-server sender, backoff, quarantine, health), `unix.go` (O_NOFOLLOW opens, ownership and mode checks, statfs).
- `internal/i3log/signer.go`: key owner check (symlinks still followed). `internal/i3log/event.go`: `MakeURN`.
- `docs/I3-LOGGING.md`: the spool and sender section, decisions, open points.

## Testing Needed
- `make lint`, `go test -race ./internal/i3log/...`, `go vet -tags integration ./...`, `go test -fuzz FuzzDecodeRecord ./internal/i3log/spool`.
- The integration suite was not run for this slice (nothing is wired in).
- When wired: kill the service mid-write on a real disk and restart; fill the disk to the reserve; stop one Logging Service and check the other keeps receiving.
