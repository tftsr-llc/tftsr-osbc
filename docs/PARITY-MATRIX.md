# AudioCodes parity matrix

| Capability | Component | Milestone | Status |
|-----------|-----------|-----------|--------|
| SIP trunking, IP-to-IP routing | Kamailio + config engine | M1 | [~] prefix and ordered routing to UDP/TCP/TLS trunks, failover, parallel forking, source ACL (deny by default) and flood limits built; digest authentication open |
| Number/SIP header manipulation | Kamailio + config engine | M1 | [~] rules for the called number built; calling number, headers and declarative manipulation open |
| Topology hiding, media anchoring | Kamailio, RTPEngine | M1 | [x] media anchoring built; topology hiding built 2026-12-18 (internal addresses only; the real headers stay on the SBC, see [TOPOLOGY.md](TOPOLOGY.md)) |
| TLS/SRTP | Kamailio, RTPEngine | M1 | [x] TLS, mutual TLS, SRTP toward a trunk and on the caller leg built |
| Registrar / remote users | Kamailio usrloc | M1 | [ ] |
| CAC, rate limits, flood protection | pike, secfilter, htable | M2 | [~] per-trunk CAC, rate limits and flood protection built; `secfilter` open |
| NENA i3 BCF (PIDF-LO, headers) | Kamailio + Go | M2 | [~] preservation guarantee stated and tested; LoST routing built; HELD and event packages open; no conformance testing |
| LoST routing (ESRP-lite, licensed `lost`) | Kamailio + Go sidecar | M2 | [~] routing by location and by HTTPS reference built, tried against a simulator without TLS; SIP/PRES SUBSCRIBE open ([LOST.md](LOST.md)) |
| SIPREC (licensed `siprec`, Enterprise) | our own client (Kamailio 6.1 packages have no `siprec` module), RTPEngine | M2 | [~] built over UDP, TCP and TLS; SRTP to the recorder, early-media start and the license stream count open ([SIPREC.md](SIPREC.md)) |
| Transcoding: G.711, G.722, Opus; G.729 add-on (licensed) | RTPEngine | M4 | [ ] not built |
| WebRTC gateway (licensed) | Kamailio, RTPEngine | M4 | [ ] |
| Web GUI, SIP/RTP trace, CDR/KPI | static files served by `osbc-api`, `osbc-trace` | M3 | [~] GUI, SIP trace and call history built; RTP statistics of a live call open |
| CLI (AudioCodes-style) | osbc-cli, console | M1+ | [x] built |
| REST API + OpenAPI | Go API | M1+ | [x] built, OpenAPI document generated from the route table |
| HA active/standby (licensed `ha`, Enterprise) | own HA service `osbc-ha` (no keepalived), fencing, replication | M4 | [~] built; encrypted HA link, fence against real hardware and TLS/SRTP failover runs open |
| Licensing + license server | license package | M4 | [~] built; the production key chain is not on `main` |
| Emergency class: identification, cap exemption | Kamailio dialog/htable + config engine | M2 | [x] built; preemption removed (no call is ended for another; over the limit instead); see [gap analysis](AUDIOCODES-GAP-ANALYSIS.md) |
| Classification rules, multi-address trunks with keep-alive and failover | Kamailio dispatcher + config engine | M1/M2 | [~] built; SRV/NAPTR and parking open |
| CAC with reserved capacity | dialog profiles, htable | M2 | [x] |
| NIC roles, per-NIC routing, nftables per role | config engine, nftables | M1/M4 | [~] built; the encrypted HA link open |
| HA state replication (calls survive failover) | Kamailio DMQ, RTPEngine sessions in Valkey, alarm state | M4 | [~] dialogs, call slots, media sessions and alarm state built and run on a lab pair; DMQ has no authentication of its own; no registrations (no registrar) |
| Roles/RBAC, audit log, alarms, CDR, syslog | Go API | M3 | [x] roles, audit log, alarms, syslog, journal shipping and call history built |
| TLS contexts, mutual TLS, CRL/OCSP | Kamailio tls | M2 | [x] TLS contexts, mutual TLS, CRL and OCSP of pinned trunk certificates built |
| MSRP relay, RTT pass-through | own relay in Go, RTPEngine | M2 | [~] MSRP relay built, not yet tried with a real client; RTT/T.140 kept in the SDP only, not proven live |
| NENA i3 items AudioCodes lacks (Geolocation, Call-Info, event packages, LogEvents, i3 PKI) | Kamailio + Go | M2 | [~] Geolocation and Call-Info preserved; some LogEvents sent; event packages open |
| In-place upgrade from a mounted ISO; configuration export/import | osbc-upgrade, config engine | M5 | [~] both built; signed RPMs and the release key open |
