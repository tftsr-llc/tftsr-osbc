# Manual switchover of an HA pair (M4.8e)

## Description
An operator needs to move the active role to the standby on purpose (maintenance of the active node) without waiting for a failure and without fencing. The node already hands over on a planned stop and on gateway loss; this adds an operator's request for it.

## Acceptance Criteria
- An administrator (or an admin token) can ask the active node to hand over; every other role gets 403, no token 401.
- The node hands over only when the standby is seen on both heartbeat paths, is ready, reaches the gateway and answered since this node last lost the gateway; otherwise it refuses at once with the reason (409).
- The hand-over has no fence, and a request that is not carried out expires after 30 s and is spent once it is.
- Only the management service's user can use the control socket; any other request on it is refused.
- A host that is not a node of a pair answers 404; an unreachable HA service answers 503 without the socket path in the answer.
- The request is in the audit log.
- A node that became active less than 2 minutes ago refuses the request (no ping-pong from a retried request); a node that handed over and sees its peer stay a standby past the hold-down takes the role back; a time-out or busy socket is not reported as a refusal.

## Work Implemented
- `internal/ha` arbiter: `Input.Switchover`, a new Demote rule; `Node.RequestSwitchover` (any goroutine) with a 30 s stand; table rows and node tests.
- `internal/ha/control.go`: the control socket and `AskSwitchover`; wired through `Wiring.Control`, `Service.Run` (restarted when it cannot be made) and `osbc-ha -control-socket` (default beside the replication socket, no unit change).
- `internal/api`: `POST /v1/ha/switchover` (`maintenance.manage`, audited), `SwitchRefused`; `cmd/osbc-api`: `switchoverOf`, flag `-ha-control-socket`.
- Docs: API.md, MAINTENANCE.md (M4.8e), ROADMAP.md.

## Testing Needed
- Unit tests above (run).
- Live on the lab pair sbc-1/sbc-2: ask the active node, watch the role and the virtual addresses move with no fence; ask a standby (refused); ask with the standby stopped (refused); ask twice quickly.
- Not covered: calls up at the moment are lost (call replication is M4.6); a quiesced node of a pair is still refused.
