# Release one relay session by hand (2026-12-26)

## Description

Under the rule that no call is ever dropped unless a person ends it or a BYE arrives, a session of the media relay whose call cannot be proven ended held its ports until the relay was restarted, which ends the audio of every call. The owner approved a manual release of one such session. Three Low findings of the review of the relay ownership fix are fixed in a commit of their own.

## Acceptance Criteria

- An administrator can list the sessions without a dialog that the SBC does not release by itself, with age, ports, last packet time, Call-ID and whether they are of an emergency call.
- One session, chosen by its Call-ID, can be released after a typed phrase that says its audio is cut if it is in use. An emergency session needs a phrase of its own after its own warning. There is no release of several at once and nothing is chosen automatically.
- A session whose call the SBC holds a dialog of is refused, checked again just before the release. A listing that cannot be read or is stale refuses.
- The role checks are those of `calls end`; every release is in the audit log, refused attempts through the API too.
- The session of every dialled 911 call carries the emergency label, with or without the `emergency` section.
- A release is refused only when the session is not the one that was shown (another creation time). Audio that flows does not refuse it (owner decision).
- The last packet time at the release is shown and audited. The console list asks the relay for it as it lists.

## Work Implemented

- `osbc-reaper` publishes the sessions no run releases (`/run/osbc-reaper/held.json`): unproven ones, emergency ones, and ones whose times do not agree. Nothing on a standby.
- API `GET /v1/media/sessions` (`maintenance.read`) and `POST /v1/media/sessions/release` (`maintenance.manage`, audited).
- `osbc-cli`: `media sessions`, `media release CALL-ID`. Console: `media sessions`, `media release CALL-ID SEEN`.
- The release is made by the root helper `osbc-maint` (spool operation `release-session`), which asks the signalling service for its dialogs before and just before the delete, requires the session to be in the current list, and refuses on the standby of a pair or when the relay holds sessions of the other node.
- `osbc-maint.service` now reaches the loopback (it had no network at all). That reaches everything that listens on 127.0.0.1, not only the relay. `osbc-reaper.service` has a runtime directory.
- Review fixes of the release: the label also on a 911 call admitted by the guarantee only; the warning that no mark does not prove the call is not 911; the `seen` mark (the creation time); `osbc-maint.service` in no group of the relay, to 127.0.0.1 only and able to listen on nothing; audit text made to match.
- Alarm texts (`media.ports.high`, `media.ports.critical`, `media.sessions.unproven`, `ha.sessions.unproven`) and the documents name the commands.
- Review fixes: the comment and guide that said the reaper releases the session of a removed ringing copy; `media.sessions.unproven` among the alarms of the status; the 16 MiB limit of the dialog listing, which now is above the largest listing possible.
- Security: a separate review found the points fixed above; the fixes have had a self-review only. The list is written by another user than the one that reads it as root: it is opened without following links, size-bounded, and a Call-ID that is not printable refuses the whole list. The API service could already reach the relay's port; the new root path adds the checks, it does not add reach to it.

Not built: a page in the web interface; a release on a relay on another host. A moment remains between the last look and the delete in which a call with the same Call-ID could be set up or a packet could come. PSAP call-backs without an emergency mark are not labelled. `osbc-cli` and the API show the last packet as of the list, not fresh: the API service cannot read the relay's control address. PSAP call-backs stay unlabelled (owner decision).

## Testing Needed

- Unit tests, vet and lint are run (see the commit).
- Integration tests against the real relay are written (`internal/render/release_session_integration_test.go`) and vetted, but have NOT been run: `go test -tags integration -count=1 -run '^(TestAPersonReleasesExactlyTheRelaySessionThatWasSeen|TestTheSessionOfA911CallIsShownAsSuchAndNeedsItsOwnPhrase)$' ./internal/render/` (after `make sbc-image`). They drive the root helper the console runs, not the API or `osbc-cli`.
- The seen mark is the creation time the relay gives, to the microsecond, so a session replaced under the same Call-ID is told from the one shown.
- A second look of the security reviewer at the fixes.
- On a lab SBC: restart the signalling service with a call up, wait a minute, `media sessions`, release it with audio flowing, hear it stop and see the ports freed; try it for a 911 call; try a session with a call (refused).
- On a lab SBC: `osbc-maint.service` starts with its new sandbox, reaches the relay, and `maintenance quiesce` / `resume` and `calls end` still work; `osbc-reaper.service` writes the list and the console and API read it.
- On a pair: the standby lists and releases nothing; after a takeover the active node lists the unproven sessions.
