# M4.5b1: the replication transport between the nodes of a pair

## Description
The active node of an HA pair must push the shared part of the configuration to the standby (owner decision, M4.5). This slice adds the authenticated
transport it will travel on, and the design of the whole of M4.5b (`docs/HA-REPLICATION.md`): `osbc-ha`, the only program that can read the pair key,
carries opaque frames; the management service decides what is sent and validates what is received.

## Acceptance Criteria
- A request and one answer travel over TCP between the two nodes; neither side sends or reads a request before the other has proved that it holds the key.
- A peer without the key, a connection from another address, a frame over the limit, a frame that is not authentic and a frame of another session are all refused, and the handler is not run.
- A slow or silent peer is cut off by a deadline; a failing peer is slowed.
- The key is derived from the pair key with a label, so a heartbeat and a replication message cannot stand for each other.
- A refusal from the handler reaches the caller with its reason (printable ASCII, 300 bytes at most).

## Work Implemented
- `internal/ha/sync.go`: `SyncServer` (serves one connection at a time, from the peer's address only), `SyncClient.Call`, `SyncRefused`, `MaxSyncFrame`; mutual HMAC-SHA256 handshake with a nonce from each side and role labels, a session key from both nonces, one MAC per frame (with its direction), lengths checked before bodies are read.
- Security review fixes: the node ids are in every proof (a node's own connection bounced back to it is refused); a 3 s handshake deadline; a handler that ignores its context is timed out; the client waits longer than the server's worst case; zone-aware address pin; the design now fixes the unix-socket access (mode, `SO_PEERCRED`), the TLS-path confinement on the standby and the rule on unconfirmed versions; `TestSharedHoldsNoSecret` guards the clear-text payload.
- `checkKey` is shared with the heartbeat tracker.
- `config.HASyncPort` (7912).
- `docs/HA-REPLICATION.md`: the protocol, the split of work between `osbc-ha` and the management service, and the slices that follow.

## Testing Needed
- `go test -race ./internal/ha` (the `TestSync*` tests), with a hand-made peer for the frame cases and mutation runs of the checks (a check removed makes a test fail).
- The two-node live test (M4.7) once the sender and the receiver exist (M4.5b2, M4.5b3).
