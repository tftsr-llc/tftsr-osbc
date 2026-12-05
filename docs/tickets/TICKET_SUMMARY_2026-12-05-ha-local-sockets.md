# M4.5b3a: the unix sockets between osbc-ha and the management service

## Description
The pair key can be read by `osbc-ha` only, and the configuration is the management service's. They meet on two unix sockets (docs/HA-REPLICATION.md). This slice is the socket layer: a server that serves one user, a client that checks the server's user, and the creation of the socket.

## Acceptance Criteria
- A request and an answer travel as length-limited frames; a frame over the limit is refused without its body being taken.
- The server checks the caller's user (kernel credentials) before reading; the client checks the server's user before sending; another user gets nothing.
- A socket is made only in a folder of the service that others cannot write to; only a socket left over from an earlier run is replaced, never one that is serving, a file, or a link.
- One handler at a time: after a timeout further requests are answered "busy" and the timeout answer says the outcome is not known.

## Work Implemented
- `internal/ha/local.go`, `peercred_linux.go`, `peercred_other.go`; the same busy rule in `SyncServer`; design notes in `docs/HA-REPLICATION.md`.
- Security review: busy rule and "outcome not known" (M1), folder check and live-socket check (L1, L2), the overflow user refused, `Serve` tells a closed listener; the trust boundary (the user id) is written down (L3).

## Testing Needed
- `go test -race ./internal/ha` (`TestLocal*`; `local_linux_test.go` uses the kernel's credentials and runs on Linux, in CI and in the integration run).
