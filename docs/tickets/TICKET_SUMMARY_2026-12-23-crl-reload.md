# A new revocation list no longer restarts the signalling service

## Description
When a certificate revocation list arrived for the first time, or ended, the SBC applied its running configuration again. The documents said that this is a load of the TLS profile and that calls go on. On an installed SBC it was a restart of the signalling service, which ends calls: the management service asks a helper through a spool, and that request could not say "load". The tests used the applier directly and did not see it.

Anything else that the host would render differently since the last commit (a new license, a new password of a capture receiver) went live with it as well.

## Acceptance Criteria
- A revocation list that arrives or ends never restarts the signalling service or the media relay, and ends no call.
- Nothing but the TLS profile changes with it. Everything else waits for a commit.
- Where the profile cannot be loaded without a restart, the attempt fails and is reported. It never becomes an apply.
- A profile that is refused is taken back.
- A license that has lapsed does not keep an ended list in use (it refuses every peer of the trunk, a carrier's 911 trunk too).

## Work Implemented
- The request to the helper has an operation of its own (`reapply`), and the client, the rate limit and the applier pass it on.
- `SystemApplier.Reapply` replaces the TLS profile only, has it checked and loads it. The host's network, the firewall, the relay and the other services are not touched.
- Only the lines that name revocation lists may differ from the installed profile. It is loaded also when the file is right already, because that does not prove that the service read it.
- `systemctl reload`, not `reload-or-restart`. The load has a rate limit of its own.
- A test goes the whole way of an installed SBC, through the spool. On the old code it shows one restart and no load.
- `docs/ALARMS.md` says what happens now.

## Testing Needed
- The integration tests of revocation lists and TLS in `internal/render`.
- On an installed SBC: a call in progress while a new list arrives and while one ends; the call goes on, and the journal of the signalling service shows a load and no start.
