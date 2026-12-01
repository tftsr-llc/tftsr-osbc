# Alternate addresses on a TLS trunk (each address has its own certificate check)

## Description
A trunk with alternate addresses (failover) was refused when its transport was TLS, because the SBC checks the trunk's certificate name by a script probe that was kept per trunk, not per address. Each address of a TLS trunk now has its own probe and its own entry, and the dispatcher's state for an address follows that entry.

## Acceptance Criteria
- A TLS trunk may have `alternates` when its host and alternates are IP addresses and `tls_server_name` is a host name.
- Every address is probed over TLS with the trunk's client profile and name; it is in service only while its last probe showed a verified certificate naming the trunk; all start out of service.
- A call goes only to such an address (the dispatcher's choice is checked; an address with no entry is put out of service and the next is looked at; none left: 503); a failover retry follows the same rule.
- The answer to the call is checked again; a certificate that no longer names the trunk ends the entry of the address the answer came from, takes it out of service and the media is refused.
- A TLS trunk without alternates renders and behaves as before.

## Work Implemented
- `internal/config/config.go`: TLS alternates allowed with `tls_server_name` (host name) required.
- `internal/render/tls_probe.go`: per-address probes (`tlsa|<trunk>|<set>|<host:port>`), the probe answer sets the entry and the dispatcher state, `tlsAltLoop`/`tlsAddrGate`, `TLSALTDOWN`, `TLSALTNEXT`, the answer check keyed by the reply's source.
- `internal/render/failover.go`: TLS addresses listed inactive; the plain probe skips them (and an empty route ends in `return;`); `dispatcher.set_state` sends the set as a JSON number (a string made the module log "destination set [0] not found" and change nothing).
- `internal/render/kamailio.go`: wiring in the call route and the failure route.
- Tests: config and render unit tests; live scenarios `tls-alt` (primary with another name, then the right one, then the alternate restarted and called over a new connection) and `tls-alt-none`; a mutation test for the gate; `test/siprobe/tlsalt.go`. Docs: CONFIG.md, ROADMAP.md.

## Testing Needed
- `go test ./...`, `make lint`, `make integration`.
- On a test SBC: a TLS trunk with two addresses; stop the primary; the call goes to the alternate within the probe interval; present a certificate for another name on the alternate and see it leave service (`kamcmd dispatcher.list`).
