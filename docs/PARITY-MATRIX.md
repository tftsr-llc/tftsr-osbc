# AudioCodes parity matrix

| Capability | Component | Milestone | Status |
|-----------|-----------|-----------|--------|
| SIP trunking, IP-to-IP routing | Kamailio + config engine | M1 | [~] prefix routing to UDP/TCP trunks renders and passes `kamailio -c`; no ACL yet |
| Number/SIP header manipulation | Kamailio + config engine | M1 | [ ] |
| Topology hiding, media anchoring | Kamailio, RTPEngine | M1 | [ ] |
| TLS/SRTP | Kamailio, RTPEngine | M1 | [ ] |
| Registrar / remote users | Kamailio usrloc | M1 | [ ] |
| CAC, rate limits, flood protection | pike, secfilter, htable | M2 | [ ] |
| NENA i3 BCF (LoST, HELD, PIDF-LO, headers) | Kamailio lost | M2 | [ ] |
| SIPREC (licensed) | **No `siprec` module exists in Kamailio 6.1 packages**; build the SRC role (forked INVITE, multipart SDP + recording metadata, RTPEngine recording) ourselves | M2 | [ ] |
| Transcoding: G.711, G.722, Opus; G.729 add-on (licensed) | RTPEngine | M4 | [ ] |
| WebRTC gateway (licensed) | Kamailio, RTPEngine | M4 | [ ] |
| Web GUI, SIP/RTP trace, CDR/KPI | React/TS | M3 | [ ] |
| CLI (AudioCodes-style) | osbc-cli | M1+ | [ ] |
| REST API + OpenAPI | Go API | M1+ | [ ] |
| HA active/standby (licensed) | keepalived + sync | M4 | [ ] |
| Licensing + license server | license package | M4 | [~] |
