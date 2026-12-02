# Relay session reaper and port-usage alarm

## Description

A restart of the signalling service loses its dialogs, so the BYE of a call that was up finds none and the relay is never told to release the session: it holds its ports until its own timeout (up to half a day), and about 2500 such sessions fill the default range, after which every new call, an emergency call too, is refused with 503. `osbc-reaper` releases those sessions, and two alarms say when the range fills.

## Acceptance Criteria

- A relay session whose call ID is a dialog of the signalling service is never released.
- A session without a dialog is released only when it has had no signalling and no media packet for an hour; at 90% of the relay's ports, for five minutes. A call that lost its dialog in a restart and still has audio is left alone.
- Nothing is released without a listing of the dialogs that is at most 90 seconds old, or when the relay does not answer; at most 500 sessions in one run.
- The session of an emergency call (label `osbc-emergency` at the relay) is never released, and one that gives no times is left alone.
- The listing of the dialogs is the brief one, checked against the dialog counts; the relay is read over its TCP control port (a busy relay's list does not fit a datagram).
- The reaper is a user of its own with no group, can reach only the loopback, and the relay's control socket address must be on the loopback.
- `media.ports.high` (major, 70%) and `media.ports.critical` (critical, 90%, with the first still raised) are raised from the published status and end 5 points lower; unknown ports are neither an alarm nor an end of one; the use is that of the fullest address, and none for a relay not on this host.

## Work Implemented

- `internal/relay`: the ng client (bencode, cookie, loopback only, bounded answers), `List`, `Query`, `Delete`, `Reap`, `PortsInUse`, `PortRange`.
- `internal/sigstatus`: the use of the ports in the status, `ParseDialogs` (the `call-id` of every dialog of `kamcmd dlg.list`), `CollectDialogs`, `PublishDialogs`, `ReadDialogs`; `osbc-sigstatus publish` writes `/run/osbc-sigstatus/dialogs.json`.
- `cmd/osbc-reaper`, `osbc-reaper.service` and `.timer`, the user `osbc-reaper` in the image.
- `internal/api`: the two alarms; `internal/alarm`: the catalogue; docs: CONFIG.md, ALARMS.md, README.md, ROADMAP.md.
- `test/ngtool`, `test/reaptool` and live tests against a real Kamailio and RTPEngine: a held call, a held emergency call (labelled, never released) and 2000 sessions listed over TCP.
- Second round: the late-offer session labelled too, times that disagree make a session unknown, a closing comma accepted, the control socket's reply size raised, the alarm `media.reaper.stalled`, hysteresis kept across a restart, port alarms ended when the relay is gone, no Call-ID limit of 256.
- Security review (two rounds): 6 high, 10 medium, 12 low; fixed or documented (TCP transport, brief listing and counts, emergency label, no times, per-address ports, hysteresis, relay address from its configuration, sandbox).

## Testing Needed

- `go test -race ./...`, `make lint`.
- `make integration`: `TestTheReaperKeepsTheSessionOfADialogAndReleasesOneWithoutIt` (the dialog's call ID is the relay's, a session with a dialog is kept, a recent one without is kept, an idle one without is released and its ports freed). The live test found that `dlg.list` prints `call-id`, not `callid`.
- On a host: restart the signalling service with calls up, hang them up, and watch `osbc-reaper` release the sessions after the idle time.
