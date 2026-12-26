# Release one relay session by hand (2026-12-26)

## Description

Under the rule that no call is ever dropped unless a person ends it or a BYE arrives, a session of the media relay whose call cannot be proven ended held its ports until the relay was restarted, which ends the audio of every call. The owner approved a manual release of one such session. Three Low findings of the review of the relay ownership fix are fixed in a commit of their own.

## Acceptance Criteria

- An administrator can list the sessions without a dialog that the SBC does not release by itself, with age, ports, last packet time, Call-ID and whether they are of an emergency call.
- One session, chosen by its Call-ID, can be released after a typed phrase that says its audio is cut if it is in use. An emergency session needs a phrase of its own after its own warning. There is no release of several at once and nothing is chosen automatically.
- A session whose call the SBC holds a dialog of is refused, checked again just before the release. A listing that cannot be read or is stale refuses.
- The role checks are those of `calls end`; every release is in the audit log.

## Work Implemented

- `osbc-reaper` publishes the sessions no run releases (`/run/osbc-reaper/held.json`): unproven ones, emergency ones, and ones whose times do not agree. Nothing on a standby.
- API `GET /v1/media/sessions` (`maintenance.read`) and `POST /v1/media/sessions/release` (`maintenance.manage`, audited).
- `osbc-cli`: `media sessions`, `media release CALL-ID`. Console: the same two commands.
- The release is made by the root helper `osbc-maint` (spool operation `release-session`), which asks the signalling service for its dialogs before and just before the delete, requires the session to be in the current list, and refuses on the standby of a pair or when the relay holds sessions of the other node.
- `osbc-maint.service` now reaches the loopback (it had no network at all) and is in the group `ngcp-rtpengine`, to read the address of the relay's control port. `osbc-reaper.service` has a runtime directory.
- Alarm texts (`media.ports.high`, `media.ports.critical`, `media.sessions.unproven`, `ha.sessions.unproven`) and the documents name the commands.
- Review fixes: the comment and guide that said the reaper releases the session of a removed ringing copy; `media.sessions.unproven` among the alarms of the status; the 16 MiB limit of the dialog listing, which now is above the largest listing possible.
- Security: self-review only (no separate reviewer was run). The list is written by another user than the one that reads it as root: it is opened without following links, size-bounded, and a Call-ID that is not printable refuses the whole list. The API service could already reach the relay's port; the new root path adds the checks, it does not add reach to it.

Not built: a page in the web interface; a release on a relay on another host. A moment remains between the last look at the dialogs and the delete in which a call with the same Call-ID could be set up.

## Testing Needed

- Unit tests, vet and lint are run (see the commit). Integration tests were not run; none were added.
- Separate security review.
- On a lab SBC: restart the signalling service with a call up, wait a minute, `media sessions`, release it, hear the audio stop and see the ports freed; try it for a 911 call; try a session with a call (refused).
- On a lab SBC: `osbc-maint.service` starts with its new sandbox, reaches the relay, and `maintenance quiesce` / `resume` and `calls end` still work; `osbc-reaper.service` writes the list and the console and API read it.
- On a pair: the standby lists and releases nothing; after a takeover the active node lists the unproven sessions.
