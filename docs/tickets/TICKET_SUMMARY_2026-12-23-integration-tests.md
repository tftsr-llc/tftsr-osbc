# The Docker integration tests pass again, and a malformed INVITE no longer writes log lines before the limits

## Description

`make integration` failed 16 tests on `main`. CI does not run that suite on a pull request (the job is manual), so nobody saw it.

- One failure was a defect. `route[CDR_ENTRY]` runs before the ban and rate checks and read `$rU`, which makes Kamailio parse the Request-URI and log an ERROR when it cannot. Any address, a banned one too, could write a log line with every packet.
- One was the test host: with Rosetta on an Arm Mac the LoST sidecar cannot start under `ProcSubset=pid`.
- The others were out of date: they expected the behaviour from before "a call to 911 is always routed" (#246), or changed script text that is no longer there.

## Acceptance Criteria

- An INVITE whose Request-URI cannot be parsed, or is longer than 8 kB, writes no ERROR line, from a trusted source or an untrusted one.
- The number in a call record is the one Kamailio's parser gives.
- The refusal of an emergency call known only by its marker, at a full trunk, is still tested; so is a dialled 911 that goes on over the cap.
- The mutation tests that were repaired fail when the text they change is not in the script.
- `make integration` passes.

## Work Implemented

- `internal/render/cdr.go`: `route[CDR_RUSER]` reads the number called from the text of the Request-URI; `CDR_ENTRY` and `CDR_HEAD` use it. No `re.subst`, which logs an ERROR for a text over 8 kB.
- Tests: `cdr_ruri_test.go`; the record's number compared with the parser's; long and malformed Request-URIs in the log test, from an untrusted address too; a dialled 911 is not limited, not counted as a licensed emergency call, and never ended to make room.
- The tests of the cap, the rate limit, preemption, the retransmission, strangers and LoST updated to the documented behaviour.
- The image tests name the platform, so that Docker's warning is not read as output. The time limit of `make integration` is 180 minutes (an emulated run needed 119 of the 120 it had).

## Testing Needed

- Done: unit tests, lint, the repaired tests in containers, and the new log test against a version with the 8 kB flaw (it failed, as it must).
- The full `make integration` before the merge.
- A run on x86-64: only there is the LoST unit tested with `ProcSubset=pid`.

## Open

- Run `make integration` on a schedule, so that it cannot fail unseen.
- Other log lines a packet can cause before the limits, all older than this change: Kamailio's own parser errors (`sip_parser_log`), a banned source's in-dialog request without a From tag, and `$rU`, `$fU` and `$tU` in `route[TRACE_MATCH]` while a trace by number runs.
- A call record of `sip:911;phone-context=+1@...` has no emergency marker when the licensed class does not cover the call.
