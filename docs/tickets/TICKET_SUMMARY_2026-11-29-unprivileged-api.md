# OSBC: the management service runs unprivileged; a root helper applies configurations

## Description
The management API ran as root because a commit installs files under /etc and restarts Kamailio, so any flaw in the network-facing
service was a root flaw. The service now runs as the user osbc with no capabilities and cannot change anything outside its state; a
small root helper does the privileged part, from a request that it validates again.

## Acceptance Criteria
- `osbc-api` runs as osbc, with an empty capability set, writing only `/var/lib/osbc` and the spool; it cannot write /etc/kamailio or restart a service (proved under systemd).
- A commit leaves a request (random id, configuration) in `/var/spool/osbc-apply`; the helper `osbc-apply`, started as root by `osbc-apply.path`, parses the configuration with the strict reader, renders, installs, checks, restarts and writes the answer; the service waits for it (5 minutes) and returns the helper's error as `apply_failed`.
- The helper trusts nothing in the spool: the directory and the request must be the service user's, others cannot reach them, the request is a regular file of bounded size (no link), is removed before it is acted on (never run twice), has an id of 32 hex digits and a valid configuration; the spool is opened as an `os.Root`; the helper needs no capability (setgid spool directory, group osbc).
- A request the helper never takes is withdrawn when the service gives up.
- The helper's journal says whether each request was applied or refused and why.

## Work Implemented
`internal/applyspool` (client and helper side), `cmd/osbc-apply`, `cmd/osbc-api` (`-apply-spool`, `-root` is now single-process mode), `packaging/sbc` (units `osbc-api`, `osbc-apply`, `osbc-apply.path`, tmpfiles, the user osbc, binaries in the image), `audit.DefaultKeyFile` moved to the state directory, docs (OPERATIONS, API, ROADMAP), tests including the systemd integration test.

- Security review fixed: a request is moved to a private name before it is read (a FIFO or a killed helper cannot make it run twice or loop the path unit) and opened without blocking; a fault of the spool makes the helper wait before it fails (no start-limit spin) while a bad request is a refusal that does not fail the unit; applies are limited to one every 10 s and every request is a journal line with the configuration's digest (an independent witness of what was applied); a helper that took a request and did not answer makes the commit's outcome unknown, so the store keeps the intent and settles it at the next tick instead of recording a failure; the client waits longer than the helper's own limit; the user osbc has a fixed id (250); the service's files moved to `/etc/osbc-api` so `/etc/osbc` stays closed (0710 root:kamailio); the helper has `IPAddressDeny=any`.

## Testing Needed
`make sbc-image`, `go test -tags integration ./cmd/osbc-api`, the full live suite. Open: the license is not passed to the helper (free edition rendered), `/etc/sysconfig` is still writable for the helper.
