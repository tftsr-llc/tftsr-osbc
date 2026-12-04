# Revocation lists: alarms, and the running configuration applied again

## Description
Third part of the CRL work (owner decisions of 2026-12-03). The management service reads what the fetcher and the installer publish, raises the alarms the owner's fail-open rule needs, and makes the running configuration live again when the lists that are good are not the lists the rendered profile names.

## Acceptance Criteria
- `tls.crl.missing` (major) when a configured context has no list kept for an hour (the fail-open case, said out loud); `tls.crl.fetch.failing`, `tls.crl.stale`, `tls.crl.expired` (critical), `tls.crl.status.unknown`; each with the context as its key, ended when the condition ends; an alarm that was raised before a restart is not held again.
- An old or odd published state (older than 3 hours or 30 minutes, from the future, unknown fields, over 1 MiB, not a regular file) is not believed.
- The running configuration is applied again, with no new version, when what is good differs from what the profile names (a list newly kept, or one that ended and is still named), at most every 10 minutes, never while a commit waits to be confirmed; the audit log records `config.reapply` and `config.reapply.failed`.

## Work Implemented
`internal/crl` (`ReadFetchStatus`, `ReadInstallStatus`), `internal/api/crlalarm.go` and its wiring in `SyncAlarms`, `cfgstore.Store.Reapply`, the catalogue, `cmd/osbc-api` flags, `docs/ALARMS.md`, README and roadmap.

## Testing Needed
Unit tests cover the tracker, the readers, `Reapply` and the server wiring (race-checked). The live suite and a run under systemd are still to do: a context's list ending on a real host and the profile being rendered without it.

## Security review (round 1)
Fixed: a change of the TLS profile alone is a reload of the signalling service (`systemctl reload kamailio`, whose unit runs `kamcmd tls.reload`), not a restart that drops every call; attempts to apply again back off (10 minutes, doubling, 6 hours at most) and stop after 6 with `tls.crl.apply.failing`; one attempt at a time, in the background, never waiting behind a commit; the installer not reporting no longer ends the alarms about the contexts; a context that had its list (or whose fetch failed) is fail-open with no hold; the ended-list text says whether the profile still names it; the apply confirms the network as a revert does; the fetcher's text in an alarm is short plain words or "the fetch failed"; an alarm raised before a restart is not held again; a first fetch starts when the sources change (`osbc-crl-fetch.path`).
Known: the reload path has not run under systemd; a reapply renders with everything the host knows now (documented).

## Security review (round 2)
Fixed: the load of the TLS profile is `systemctl reload-or-restart` (a service that is not running is started, so a fix of a profile can still bring it back); it is done only by the automatic apply for the lists, an operator's commit is a restart as ever (a peer just made untrusted must not stay connected on the old context); kamcmd exits 0 on a fault, so `osbc-crl reload` reads the reply and the installer's load does the same (proved live: a reload takes a named list into use and a dropped one out of use, and a profile that cannot be read answers `error: 500` with exit 0); a new reason is not made to wait for the last attempt; a panic of the applier does not stop the service; state of a context that leaves the configuration is forgotten; no start limit on the fetch service. Known and documented: connections that are up keep their old context after a reload; the installer's load is not serialised with an apply by a lock.
