# M4.6c spike: media sessions of the relay on the standby

## Description
Find out how the relay's sessions can be known to the standby, so that calls with media survive a failover, and which set-up works with rtpengine mr26.3.1.5.

## Acceptance Criteria
- A call offered on one node's relay is known to the other node's relay.
- The set-up needs no switching of a master and a replica at a failover.
- The packages come from a signed source with a free licence; the open work is listed.

## Work Implemented
- A throwaway two-container test: rtpengine with Valkey 8.1; the replica set-up is refused by rtpengine, a standalone Valkey per node (read your own, write the peer's) works.
- `docs/HA-REPLICATION.md` has the section and the list of what to build; `docs/ROADMAP.md` M4.6 says what is done and open. No code changed.

## Testing Needed
- The slices listed in the document, then the failover tests with media (M4.7).
