# M4.5b3b: the replication relay in osbc-ha

## Description
`osbc-ha` alone can read the pair key. The relay carries the replication between the management service and the peer's: a request on `sync.sock` is sent to the peer over the link (TCP 7912, authenticated with the key), a request that comes from the peer is handed to the management service on `replica.sock`.

## Acceptance Criteria
- A request travels management service, relay, link, peer's relay, peer's management service, and the answer back; a peer with another key reaches no one.
- The peer's own reasons reach the caller; what the host said (paths, errors) stays in the log of the node that had it; a standby that did not answer in time is "the outcome is not known", not "unreachable".
- The relay never stops a failover: a relay that cannot run is logged (once a minute) and tried again every 10 s; it stops with the signal to stop, and the stop of the service waits at most 5 s for it and the heartbeats together.
- The sockets are in folders made by tmpfiles (setgid, one service's folder with the other's group), and the unit may write them.
- Without the management service's user (or with root, the unmapped user or the service's own) the node runs without the relay and says why.

## Work Implemented
- `internal/ha/relay.go` (`Relay`, `Keep`, `RelaySetup`, the nested times), `Wiring.Relay` and `Service.Relay`, `-api-user`, `-out-socket`, `-in-socket` of `osbc-ha run`, tmpfiles and unit paths, `LocalServer` in hand of a few connections at once (a second request is told "busy" at once, not queued), `ErrOutcomeUnknown`.
- Security review: the unknown outcome, the queue, the paths and folders, the nested times named and tested, the relay's own user and spellings of one socket refused, the cause logged, the TCP port opened only after the socket is made, the relay stops with the stop signal.

## Testing Needed
- `go test -race ./internal/ha ./cmd/osbc-ha` (two relays over loopback with a stand-in management service on each side).
- The two-node live test (M4.7) after the sender (M4.5b3c).
