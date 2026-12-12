# Ticket summary: vendor-neutral capture feed (HEP)

## Description
A troubleshooting copy of the SBC's signalling and RTCP statistics to HEP receivers (Homer and others), under generic names (`capture`, `feeds[]`), with privacy
by default (headers only), udp/tcp/tls transports, per-feed rate cap, alarms and metrics, and a guarantee that a dead or slow feed never delays or drops a call.

## Acceptance Criteria
- A `capture` section with named `hep` feeds; SIP (Kamailio siptrace) and RTCP (RTPEngine) switchable per feed; HEP v3, v2 for one SIP feed.
- `include_bodies` defaults to false: a PIDF-LO and an SDP never reach the feed; true (tls only) sends them. The real message is never changed.
- Transports verified; unsupported ones refused when the configuration is checked; plain udp/tcp only with `insecure_plaintext`; TLS verified against the CA of a context.
- Optional `capture_id` and a password file (never in world-readable files, logs, API or export); `interface` and a firewall `output` rule per feed.
- Dead or slow feed: bounded queue, counted drops, alarms `capture.feed_unreachable` and `capture.feed_dropping`, per-feed metrics.
- Loopback, link-local and metadata receivers refused unless `allow_local`.
- Docs: CAPTURE.md, CONFIG, ALARMS, MONITORING, NETWORK, ROADMAP, README, I3-LOGGING, TESTING.

## Work Implemented
- `internal/config/capture.go` (validation), registered in config, shared (HA replication), configdoc (golden), CLI completion, API and metrics, alarm catalogue.
- `internal/render/capture.go`: queue plus one sender process per feed, header-only copy, rate cap, probe of connection feeds, TLS client profile, RTPEngine homer options, nftables output rules; `osbc-apply` reads the password file into `capture-secret.cfg`.
- `test/heprecv`: a HEP v3/v2 receiver and decoder for tests.
- Integration harness: a lab feed (172.0.0.93:9060, tcp, no bodies) on every SBC container of the suite unless `OSBC_IT_CAPTURE=off`; the feed is deliberately left in place.
- Licensing: not gated (a diagnostic copy that neither places nor routes calls). Decision for the owner.

## Testing Needed
- `make lint`, `go vet -tags integration ./...`, `go test -race ./...`.
- Integration (own image tag): headers-only vs bodies over udp, tcp and tls; HEP v2; password chunk; untrusted TLS receiver; two feeds; dead feed does not delay calls; rate cap; RTPEngine started with the receiver.
- RTCP end to end: RTP and RTCP sender reports through the relay reach the receiver as payload type 5 correlated to the Call-ID.
- Render mutation checks: removing the body cut, the rate cap, the password and include_bodies TLS rules, the egress rule or the homer lines each fails a test.
- Not exercised: the lab receiver's own display of the copies (the lab feed is headers only: the receiver has no TLS).
