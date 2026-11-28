# AudioCodes parity matrix

| Capability | Component | Milestone | Status |
|-----------|-----------|-----------|--------|
| SIP trunking, IP-to-IP routing | Kamailio + config engine | M1 | [~] prefix routing to UDP/TCP trunks renders and passes `kamailio -c`; no ACL yet |
| Number/SIP header manipulation | Kamailio + config engine | M1 | [ ] |
| Topology hiding, media anchoring | Kamailio, RTPEngine | M1 | [ ] |
| TLS/SRTP | Kamailio, RTPEngine | M1 | [ ] |
| Registrar / remote users | Kamailio usrloc | M1 | [ ] |
| CAC, rate limits, flood protection | pike, secfilter, htable | M2 | [ ] |
| NENA i3 BCF (PIDF-LO, headers) | Kamailio + Go | M2 | [ ] |
| LoST routing (ESRP-lite, licensed `lost`) | Kamailio lost + http_client | M2 | [ ] decided 2026-11-28 |
| SIPREC (licensed `siprec`, Enterprise) | **No `siprec` module exists in Kamailio 6.1 packages**; build the SRC role (forked INVITE, multipart SDP + recording metadata, RTPEngine recording) ourselves | M2 | [ ] |
| Transcoding: G.711, G.722, Opus; G.729 add-on (licensed) | RTPEngine | M4 | [ ] |
| WebRTC gateway (licensed) | Kamailio, RTPEngine | M4 | [ ] |
| Web GUI, SIP/RTP trace, CDR/KPI | React/TS | M3 | [ ] |
| CLI (AudioCodes-style) | osbc-cli | M1+ | [ ] |
| REST API + OpenAPI | Go API | M1+ | [ ] |
| HA active/standby (licensed `ha`, Enterprise) | keepalived + sync | M4 | [ ] |
| Licensing + license server | license package | M4 | [~] |
| Emergency class: identification, cap exemption, preemption | Kamailio dialog/htable + config engine | M2 | [ ] see [gap analysis](AUDIOCODES-GAP-ANALYSIS.md) |
| Classification rules, multi-address trunks with keep-alive and failover | Kamailio dispatcher + config engine | M1/M2 | [ ] |
| CAC with reserved capacity | dialog profiles, htable | M2 | [ ] |
| NIC roles, per-NIC routing, nftables per role | config engine, nftables | M1/M4 | [ ] design settled |
| HA state replication (calls survive failover) | keepalived, Kamailio DMQ, RTPEngine | M4 | [ ] largest risk |
| Roles/RBAC, audit log, alarms, CDR, syslog | Go API | M3 | [ ] designed in the gap analysis |
| TLS contexts, mutual TLS, CRL/OCSP | Kamailio tls | M2 | [ ] |
| MSRP relay, RTT pass-through | Kamailio msrp or Go relay, RTPEngine | M2 | [ ] |
| NENA i3 items AudioCodes lacks (Geolocation, Call-Info, event packages, LogEvents, i3 PKI) | Kamailio + Go | M2 | [ ] |
| In-place upgrade from a mounted ISO; configuration export/import | osbc-upgrade, config engine | M5 | [ ] |

