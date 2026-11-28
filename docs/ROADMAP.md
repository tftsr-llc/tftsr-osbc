# Roadmap

Status key: [ ] not started, [~] in progress, [x] done. Update this file in every PR.

## M1 Foundation [~]

- [x] Repo `tftsr-osbc` created on gogs.tftsr.com
- [x] License package: free tier (5 concurrent calls, no time limit), signed offline licenses (TDD)
- [x] Docs skeleton (this directory)
- [x] CI (lint + test) in Gitea Actions on the self-hosted runner (golang container, manual token fetch; the runner has no node)
- [ ] Extract TFTSR theme/logo from `tftsr-infra/TFTSR-Branding` into a shared package
- [x] Callgen client (`internal/callgen`) and smoke tests (`test/smoke`), see [TESTING.md](TESTING.md)
- [ ] Prove two-way RTP smoke test end to end once the SBC baseline exists (needs two callgen instances in k3s)
- [x] Kamailio 6.1.5 on Rocky 9 from the official RPM repo (`packaging/kamailio`)
- [x] RTPEngine mr26.3.1.5 built from a pinned, SHA-verified tag into an RPM (`packaging/rtpengine`, [RTPENGINE-BUILD.md](RTPENGINE-BUILD.md)); userspace only, runs with `--table=-1`
- [x] Config model (`internal/config`) with allow-list validation, and Kamailio renderer (`internal/render`) verified by the real `kamailio -c` (`make integration`)
- [x] Baseline SBC image `osbc-sbc:dev` (Kamailio + RTPEngine), driven by the renderer and exercised by real call-flow tests (`make integration`)
- [ ] End-to-end smoke with callgen: callgen A -> SBC -> callgen B with two-way RTP (local containers first, then k3s via tftsr-infra IaC). The SIP-level flow is already tested with `test/siprobe`; this adds real RTP.
- [ ] Baseline hardening: source ACL / no open relay, topology hiding, TLS (renderer rejects TLS with ErrUnsupported until then)
- [x] Source ACL, flood protection and rate limits (`security` in the config; [CONFIG.md](CONFIG.md#security-source-acl-and-flood-limits)): only trunk addresses and `allowed_sources` may send initial INVITEs (403 otherwise); per-source limits with a ban for unknown sources and 503/Retry-After for trusted ones; a global INVITE cap; rate-limited warnings; an explicit shared-memory size. Open: a per-address TCP limit that exempts trunks (the core has none), digest authentication, and the RTPEngine port-less call objects an unparseable offer leaves behind (not addressed by the flood limits alone).
- [ ] **ACTION ITEM (own PR + security review): SDP inside a nested multipart.** RTPEngine only finds an SDP in a top-level `multipart/mixed` (or a plain `application/sdp`), so `multipart/alternative`, `multipart/related` or a multipart inside a multipart is refused (503) rather than relayed unanchored. NG911 (RFC 6442) uses top-level `multipart/mixed`, so real calls are not affected, but other peers' calls would be. Fix: parse the MIME structure in the egress script, hand only the SDP part to RTPEngine (NG protocol, or a flattened temporary message) and splice the rewritten part back before the egress check.
- [x] Packaging: the image build fails when a tool `osbc-dns.sh` needs is missing (`render.DNSScriptTools`, checked in `packaging/sbc/Containerfile`, kept equal to the script by tests). Still open for the future RPM: declare the same tools as requirements.
- [ ] **ACTION ITEM (M2, own PR + security review): MSRP relay for text-to-911 and RCS.** RTPEngine cannot relay MSRP, so the SBC currently refuses any SDP with an MSRP stream (488) rather than leak the sender's address. Build an MSRP relay (RFC 4976 back-to-back: terminate the caller's TCP/TLS MSRP session, open one to the callee, forward SEND/REPORT frames, enforce size and rate limits) and rewrite `a=path` and `c=` to the relay's address in the SDP, so the egress check passes. Test with callgen, which already has an MSRP engine (`server/internal/msrp`, RCS sessions, listener 2855): callgen A -> SBC -> callgen B with MSRP, plus audio+MSRP calls. Until then text-to-911 over MSRP is refused.
- [ ] RTPEngine transcoding (needs ffmpeg-devel and spandsp-devel, not in Rocky/EPEL) and the kernel forwarding module (per-kernel build)
- [ ] Sign our RPMs. (The Kamailio repo is already pinned with gpgcheck and repo_gpgcheck, and its key fingerprint is verified at build time.)
- [x] `osbc-render` (`cmd/osbc-render`, `internal/deploy`): strict config parse, render, atomic install of the generated files. Open: a VM role / package that runs it at boot and on change, with `kamailio -c` and a reload.
- [ ] Config engine and API v1 (trunks, routes, manipulation); OpenAPI spec
- [ ] CLI core (`osbc-cli`)
- [ ] Callgen smoke test: register, call, media

### License hardening follow-ups (from security review)

- [ ] Clock-rollback defence: persist highest-seen time (HMAC'd state) and reject backwards jumps; re-check expiry periodically (needs the config engine's state store)
- [ ] Compile the license public key into the binary (never load from config); dedicated license signing key
- [ ] Host ID derivation from several hashed sources; callers must pass `NormalizeHostID` output
- [ ] Bound license-file reads with `io.LimitReader`; log verify errors locally only

### Known baseline limitations (deliberate, tracked; not bugs)

The M1 baseline routes by prefix and relays media but is **not safe to expose to untrusted networks yet**:

- [x] Source ACL: initial INVITEs only from trunk addresses and `allowed_sources` (deny by default).
- [ ] No digest authentication for registered endpoints.
- [ ] No topology hiding (`topoh`/`topos`): internal addresses leak in Via and Record-Route.
- [x] Flood protection (per-source and global limits, bans, rate-limited warnings) and an explicit `-m`. [ ] `secfilter`, and a TCP limit with a trunk exemption.
- [ ] No TLS listener or trunks (renderer returns `ErrUnsupported`).
- [ ] Request-URI must equal the SBC address (`uri == myself`); FQDN/alias support needs a config field.
- [ ] Media is released on BYE, CANCEL and failed calls, but not when a dialog times out or Kamailio restarts (`event_route[dialog:end]` only frees the call slot), and not reliably under shared-memory exhaustion: a failure route that cannot run (`fake_req failed`) leaves the RTPEngine session until RTPEngine's own offer timeout (about an hour). Needs flood protection (pike/ratelimit) and an explicit `-m` shared-memory size.
- [ ] Dialogs live in memory only. A Kamailio restart makes in-progress calls' BYE get 404 and loses the call-slot table; until the call ends, a new INVITE reusing the Call-ID and From-tag can then rebind the call's media and, once its dialog also fails, receive the trunk's BYE for the original call. Needs dialog and slot persistence (database or DMQ) and an HA story (M4).
- [ ] Kamailio runs as root in the test image. The runtime unit must run it as an unprivileged user (`-u`/`-g`) before this ships.
- [ ] In-dialog Request-URIs are not rewritten: the next hop is pinned to the dialog's stored peers, but the Request-URI an in-dialog sender writes is forwarded to the trunk as is. A trusted trunk ignores it; topology hiding (`topos`) removes the question.
- [ ] A chain of requests can keep a deleted dialog matchable for a short time after BYE; requests are still only ever relayed to the stored peers.
- [ ] UDP source addresses can be forged by an attacker on the network path. In-dialog requests are bound to the caller's source IP (and the trunk's reply source IP), which stops other hosts but not an on-path spoofer; TLS and a source ACL address that.
- [ ] Trunk source pinning assumes the trunk's requests come from the address it first replied from. Carriers that answer from one address and send requests from another need a configured list of trunk source addresses.
- [ ] TCP callers: the return address stored for a call includes the caller's ephemeral port. `tcp_connection_lifetime` is 3700 s so connections outlive typical calls, but a closed connection still makes trunk-originated requests fail (477/408). Needs connection reuse or a Contact-based return path.
- [ ] REFER, NOTIFY, MESSAGE, SUBSCRIBE and PUBLISH in a dialog are refused (405). Call transfer (REFER) has to be designed on purpose: the Refer-To target is a toll-fraud vector.
- [ ] A provisional reply whose media cannot be anchored, or whose To-tag equals the caller's From-tag, is dropped. A final reply cannot be dropped (Kamailio forwards it regardless), so it is relayed with its SDP replaced by a media-less one and the call is left without media until it times out or ends. A friendlier failure (BYE to the callee, 503 to the caller) is not built.
- [ ] Hostname trunks are only checked at runtime for address family (IPv6 listener plus an IPv4-only hostname fails when the call is placed).
- [ ] `rtpengine.conf` `interface` is a placeholder (127.0.0.1); the config engine must render the real interface, including IPv6.
- [ ] The call-slot check reveals whether a Call-ID and From-tag pair is live (482 versus 404 for a routable number). Exploiting it needs both values; flood protection and TLS reduce the exposure.
- [ ] Attackers can trigger noisy Kamailio log lines (for example a BYE in an early dialog). Add rate-limited logging and the flood protection above.
- [ ] Linear regex dispatch is capped at 1000 routes; move to `mtree` or `dialplan` before raising.
- [ ] IPv6 for the RTPEngine socket (`udp6:` form) is rejected until verified.
- [ ] Source and image signing: RTPEngine RPMs are unsigned.
- [ ] Call duration cap (configurable, `timers.max_call_seconds`, default 12 h, up to 48 h): the dialog lasts at most that long from the ACK (in-dialog requests do not stretch it). An answered call whose ACK never arrives ends 70 to 160 s after the answer (`noack_timeout` is 60 s, but Kamailio only checks every 90 s and that interval is not configurable). The call slot lasts the call cap plus an hour from the answer, so it ends at least 55 minutes after the dialog. At the cap Kamailio forgets the call (no BYE is sent), frees its slot, and the RTPEngine session lives on until RTPEngine times it out: until then a new INVITE reusing the Call-ID and From-tag can rebind that media. Needs the dialog-end media release and persistence work below.
- [ ] An answered call whose ACK never arrives keeps its dialog and slot until the dialog times out (the slot is extended when the 200 is seen, not on the ACK). The trunk is expected to BYE after its own ACK timeout.
- [ ] When RTPEngine cannot anchor a final reply, the replacement SDP has an `o=` line but no media lines, which does not answer the offer's media (RFC 3264 section 6); caller user agents may react unpredictably until the call ends.
- [ ] RTPEngine does not roll back a refused offer: after a re-INVITE that changes an address is refused (for example 491 on glare), RTPEngine keeps the endpoints from the refused offer.
- [ ] Replies must match one of our transactions (a forged reply that matches none is dropped), but are accepted from any source address once they do: matching needs the transaction's Via branch, so only an on-path attacker can exploit this. Only an accepted reply pins the trunk address used for later in-dialog requests.
- [ ] Request validation is thorough but not complete: an initial INVITE is refused (400) for a missing Contact, a missing or blank or non-printable Call-ID, a NUL byte in Call-ID, From, To, Contact or the Request-URI, a missing From-tag, more than one tag parameter in From (counted outside quoted display names and angle brackets), and a Via branch that is empty, lacks the RFC 3261 magic cookie (case-sensitive), or exceeds 128 bytes. Everything else relies on `sanity_check` and the core parser. A From header the parser itself rejects (comma-separated, `tag=a=b`) is dropped with no reply, and the parser logs the raw attacker bytes.

- [x] Ring and queue time (`timers.ring_seconds`, default 300 s, 30 s to 1 h) and the answered-call cap are configuration, not constants. A PSAP can queue a call far longer than an enterprise. The INVITE transaction timers are in milliseconds, the dialog and call-slot timers in seconds; a unit mistake once ended every call after 180 ms and is now pinned by tests.
- [ ] Defaults still to review for a 911 deployment: `tcp_connection_lifetime`, the 16 worker processes (a hung media relay blocks a worker for up to 2 s per command), RTPEngine's own `timeout`/`silent-timeout`/offer timeout, and the RTPEngine `interface` placeholder.
- [ ] When RTPEngine restarts, calls are refused for up to about 3 s (the module's ping interval) and then recover; sessions that existed before the restart are gone.

## M2 NENA i3 BCF [ ]

LoST/ECRF, HELD, PIDF-LO multipart preservation, NENA headers, Call-Info/ADR, SIPREC, STA-010 protection, TLS mutual auth.

## M3 GUI [ ]

Modern TFTSR-themed UI with logo; config, status, SIP/RTP trace, CDR/KPI, RBAC.

## M4 HA and licensing [ ]

keepalived VIP, config/registration/dialog sync, failover tests; license server image; GUI/CLI license pages.

## M5 Images and hardening [ ]

Rocky 9 ISO (Kickstart) and qcow2 (Packer) for SBC and license server; RHEL opt-in workflow; SELinux/CIS; upgrades.

## Open decisions

- HA database: PostgreSQL streaming replication vs SQLite + Litestream.
