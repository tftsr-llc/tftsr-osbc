# The configuration of a pair split into what the pair shares and what each node keeps (M4.5, first slice)

## Description
The two nodes of a pair do not have the same configuration: each has its own links and addresses, its own end of the heartbeat paths and the BMC of the other. Owner decision (2026-12-05): the active node owns and pushes the shared part; each node keeps and edits its own part. This slice is the pure model: `Shared`, `Local`, `Split`, `Join`, the digest of the shared part and a strict parser of a shared document. No transport and no store change yet.

## Acceptance Criteria
- `Split` then `Join` gives the configuration back, for a pair node, the other node, a single SBC with interfaces and an empty configuration.
- The shared part of the two nodes of one pair has the same digest; the local parts differ. The shared part has no node id, heartbeat path address, BMC address, GUID, credentials path or interface.
- A change of the shared part (a trunk, the virtual addresses) changes its digest; a change of a local value does not.
- The parts share no memory with the configuration or with each other.
- A pair listens, relays and sends from its virtual addresses only (`listen`, `rtpengine.media_addresses`, each trunk's `local_address`/`media_address`): a node's own address in a pair is refused by `Validate`, so the shared part of one node is valid on the other (tested with a node 2 that has its own addresses on the service link).
- Every field of `Config` and of `HA` is in exactly one part (a test over the JSON names: a field added later must be put in a part).
- `Join` refuses parts that disagree on whether the node is one of a pair.
- `ParseShared` refuses a field it does not know (a node's own value among them), a key twice, data after the document, `null`/an array and a document over `MaxConfigBytes`.

## Work Implemented
`internal/config/shared.go` and `shared_test.go`.

## Testing Needed
The result of `Join` goes through `Validate` on the node that holds it (only the node knows its links): the next slices (the protocol between the nodes, and the standby's store: read-only, refusing commits with the reason, applying only when told) do that. A shared part may name only addresses both nodes have (the virtual ones); a configuration that listens on a node's own address cannot be shared, and the standby's `Validate` refuses it.

## Security review (round 1)
Found and fixed: the shared part could carry one node's own service addresses (listen, media, trunk local/media) to the other, where they are not addresses of any link: the fixtures hid it (node 2 had node 1's addresses). `Validate` now requires the virtual addresses for them in a pair; fixtures (the full sample and the golden document of the HA section, which no release has) moved to the virtual addresses. Added the test that joins node 1's shared part with node 2's own part and validates it, and the test that every field is in one part. Noted: the files behind the TLS paths are not replicated (the standby must have them); an empty and a missing list give different digests (a needless push, harmless).
