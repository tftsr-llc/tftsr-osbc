# Routing: a first destination that cannot be sent to

## Description
A routing rule with several destinations moved a call on only after the INVITE was sent. A first destination whose host name does not resolve was never sent to: tm answered `478` itself, ended the call and ran no failure route, so the call failed although later destinations were good.

## Acceptance Criteria
- A call whose first destination does not resolve goes to the next destination that can take it, before anything is sent, and is counted (`route_skipped`, `route_failover`).
- The last destination of a list is always tried (a failed lookup never refuses a call, an emergency call included); a name is `down` only on "not found".
- Addresses (IPv4, IPv6 literals) are never looked up; rules with one destination render nothing new.
- An emergency call's preemption gate runs only for a destination that can be reached.

## Work Implemented
- `osbc-dns.sh` also records, for each host name a routing list names, whether it resolves (`dnsdest` table: `up` or `down`, 5 min lifetime). No SIP worker waits on a lookup.
- Each such destination's setup (`reachGate`) passes a call over when its name is `down` and another destination follows, ahead of its call-limit checks: the call goes to the next destination (`route[NEXT_TRUNK]`). The same setup is used by the moves from the failure route and from the emergency gate (`route[DISPATCH_ALT]`), so a destination that cannot be reached is never sent to, and the gate does not end a call for it.
- Live tests (first destination, all destinations, a move from the failure route; the first two failed before with `478`); static tests; `docs/CONFIG.md`, `docs/ROADMAP.md`.

## Testing Needed
- `go test ./...`, `make lint`, the live tests above, and the full integration run (`make integration`).
- Known limit: the table is renewed every 30 s, so a name is skipped for up to that long after it starts to work again; a name only in `/etc/hosts` is `up` here but the relay cannot resolve it (as for trusted names).
