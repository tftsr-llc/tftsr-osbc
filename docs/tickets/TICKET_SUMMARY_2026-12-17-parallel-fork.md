# Parallel forking of a routing rule

## Description
A routing rule could only try its destinations one after the other. A rule can now ring all of them at once (`mode: parallel`, 2 to 4 trunks); the first
to answer takes the call. Owner decisions (2026-12-17): 911 stays serial; a trunk that answers second is acknowledged and hung up; trunks with
`max_calls`/`max_cps` are allowed, counting only the winner; the first trunk that sends media is the one the caller hears.

## Acceptance Criteria
- Every destination of a parallel rule gets the INVITE; the first 200 has the call and every later request goes to that trunk.
- The branches that rang are cancelled; a refusal from one branch does not end the call another answers; when all fail the caller gets one final reply.
- The caller's CANCEL cancels every branch.
- A trunk that answers after the winner is sent an ACK and a BYE of its own dialog, and the caller is told of one answer only (`fork_loser_answered`).
- The caller hears the first branch that sends media; other branches' provisional replies cross without a body.
- The call is counted (`max_calls`) at the trunk that answered only; each branch gets its own trunk's outbound number edit.
- An emergency number is refused in a parallel rule; a marked call is not forked; an INVITE with no offer goes to the first destination only.
- Trunks that differ in what a fork cannot tell apart (alternates, msrp, transport, local address, TLS, replay body, redirects) are refused at validation.
- Counters `fork_started`, `fork_won`, `fork_all_failed`, `fork_loser_answered`, `fork_late_offer`; the i3 record says `parallel` for later addresses.

## Work Implemented
`routing[].mode` and its validation (internal/config/routing.go); the rule test, `route[FORK_BRANCHES]`, `route[FORK_WIN]`, `route[FORK_ELECT]`,
`route[FORK_LOSER]` (ACK and BYE through the transaction module's RPC, because the `uac` module cannot set the tags of a dialog) and the early-media rule
in the generated script; a shared table that elects the winner by To-tag; a fork probe in test/siprobe/fork.go; docs/CONFIG.md and docs/ROADMAP.md.

## Testing Needed
- Unit and live suites (the fork live tests are in internal/render/routing_parallel_integration_test.go, with mutation tests).
- Against real carriers: a fork where two carriers answer within milliseconds; early media from two carriers; a carrier that sends 183 only after the other answered.
- Not covered: copying the state of a call in parallel to the standby node (a failover of the pair while branches ring ends the call).
