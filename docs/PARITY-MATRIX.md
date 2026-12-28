# AudioCodes parity matrix

| Capability | Component | Milestone | Status |
|-----------|-----------|-----------|--------|
| SIP trunking, IP-to-IP routing | Kamailio + config engine | M1 | [~] prefix routing to UDP/TCP/TLS trunks, source ACL (deny by default) and flood limits built; digest authentication open |
| Number/SIP header manipulation | Kamailio + config engine | M1 | [ ] |
| Topology hiding, media anchoring | Kamailio, RTPEngine | M1 | [x] media anchoring built; topology hiding built 2026-12-18 (internal addresses only; the real headers stay on the SBC, see [TOPOLOGY.md](TOPOLOGY.md)) |
| TLS/SRTP | Kamailio, RTPEngine | M1 | [~] TLS, mutual TLS and SRTP toward a trunk built; the caller leg's SRTP open |
| Registrar / remote users | Kamailio usrloc | M1 | [ ] |
| CAC, rate limits, flood protection | pike, secfilter, htable | M2 | [~] per-trunk CAC, rate limits and flood protection built; `secfilter` open |
| NENA i3 BCF (PIDF-LO, headers) | Kamailio + Go | M2 | [~] preservation guarantee stated and tested; LoST, HELD, event packages open |
| LoST routing (ESRP-lite, licensed `lost`) | Kamailio + Go sidecar | M2 | [~] configuration and license gate; no routing yet ([LOST.md](LOST.md)) |
| SIPREC (licensed `siprec`, Enterprise) | **No `siprec` module exists in Kamailio 6.1 packages**; build the SRC role (forked INVITE, multipart SDP + recording metadata, RTPEngine recording) ourselves | M2 | [ ] |
| Transcoding: G.711, G.722, Opus; G.729 add-on (licensed) | RTPEngine | M4 | [ ] |
| WebRTC gateway (licensed) | Kamailio, RTPEngine | M4 | [ ] |
| Web GUI, SIP/RTP trace, CDR/KPI | React/TS | M3 | [ ] |
| CLI (AudioCodes-style) | osbc-cli | M1+ | [~] built |
| REST API + OpenAPI | Go API | M1+ | [~] built, OpenAPI document generated from the route table |
| HA active/standby (licensed `ha`, Enterprise) | own HA service `osbc-ha` (no keepalived), fencing, replication | M4 | [~] built; encrypted HA link, fence against a real BMC and TLS/SRTP failover runs open |
| Licensing + license server | license package | M4 | [~] |
| Emergency class: identification, cap exemption, preemption | Kamailio dialog/htable + config engine | M2 | [~] identification and cap exemption built, preemption removed (no call is ended for another; over the limit instead) (2026-12-10); see [gap analysis](AUDIOCODES-GAP-ANALYSIS.md) |
| Classification rules, multi-address trunks with keep-alive and failover | Kamailio dispatcher + config engine | M1/M2 | [~] multi-address trunks with failover built |
| CAC with reserved capacity | dialog profiles, htable | M2 | [x] |
| NIC roles, per-NIC routing, nftables per role | config engine, nftables | M1/M4 | [~] built; the encrypted HA link open |
| HA state replication (calls survive failover) | Kamailio DMQ, RTPEngine sessions in Valkey, alarm state | M4 | [~] dialogs, call slots, media sessions and alarm state built; first live pair runs done, no registrations (no registrar) |
| Roles/RBAC, audit log, alarms, CDR, syslog | Go API | M3 | [~] roles, audit log, alarms, syslog and journal shipping built; CDR first slice built (docs/CDR.md) |
| TLS contexts, mutual TLS, CRL/OCSP | Kamailio tls | M2 | [x] TLS contexts, mutual TLS, CRL and OCSP of pinned trunk certificates built |
| MSRP relay, RTT pass-through | Kamailio msrp or Go relay, RTPEngine | M2 | [ ] |
| NENA i3 items AudioCodes lacks (Geolocation, Call-Info, event packages, LogEvents, i3 PKI) | Kamailio + Go | M2 | [~] Geolocation and Call-Info preserved; the rest open |
| In-place upgrade from a mounted ISO; configuration export/import | osbc-upgrade, config engine | M5 | [~] configuration export/import built; the in-place upgrade open |

