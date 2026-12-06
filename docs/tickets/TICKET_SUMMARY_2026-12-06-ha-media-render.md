# M4.6c1: the relay's session database, renderer and image

## Description
The sessions of the media relay must be known to the other node of a pair so that calls with media survive a failover. The spike (M4.6c) found the set-up: every node has its own Valkey; the relay reads its own and writes the peer's. This slice makes the SBC write the settings and ship the database.

## Acceptance Criteria
- A node of a pair gets `redis`, `redis-write` (the peer on the HA link, IPv6 in brackets), `subscribe-keyspace` and error limits in `rtpengine.conf`, and a `valkey.conf` that listens on the loopback and the node's HA address only, keeps nothing on disk and announces key events.
- A single SBC gets neither; a relay on another host is not touched.
- The relay starts without a database; the real daemons accept both files.
- The image holds the database and the bill of materials says so.

## Work Implemented
- `internal/render/rtpengine.go` (`rtpengineSessions`, `valkeyConf`), `kamailio.go` (the file set), `internal/deploy/deploy.go` (install target), `packaging/sbc/Containerfile` (`valkey`), `docs/bom` regenerated (also picks up packages the earlier list lacked), docs.
- Live check by hand: both files read by Valkey 8.1 and rtpengine 26.3.1.5, with an IPv4 and an IPv6 peer, and the relay starting with the peer down.

## Testing Needed
- Unit tests (done), `make integration`, CI.
- Next slices: the unit and its hardening, the firewall rule for TCP 6379 from the peer, an alarm when the peer's database cannot be written, the password and its pairing, then the failover tests with media (M4.7).
- Known: the database is unauthenticated until the password slice (same trust as the DMQ on the HA link).
