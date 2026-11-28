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
- [ ] **ACTION ITEM (own PR + security review): configuration export and import.** One versioned JSON document (the same one `osbc-render` consumes, with a `version` field and migrations for older ones) that the API, CLI (`copy`/`write`, batch mode) and GUI can export and import, so a configuration can be backed up, moved to another SBC, cloned for a lab, diffed, and carried across an upgrade.
  - Export: the whole configuration or chosen sections; secrets (TLS keys, API tokens, license files, Vault or HA credentials) are excluded by default and only included in a passphrase-encrypted bundle; host-bound items (the license, host ID, interface addresses) are marked so they are not blindly copied to another host.
  - Import: strict parse (the `config.Parse` rules), full validation, a dry run that shows a diff against the running configuration, atomic apply with an automatic rollback if `kamailio -c` or the reload fails, an audit log entry, and a clear refusal for a newer document than this build understands.
  - Tests: export then import renders byte-identical files; golden documents from every released version still import; a hostile document (duplicate keys, huge, wrong types, path-like values) is refused and changes nothing; secrets never appear in a plain export.
  - Used by the in-place upgrade below (export before, import to roll back) and by HA config sync (M4).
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
- [x] The service runs unprivileged and cannot rewrite its configuration: the packaged unit starts Kamailio as `kamailio` but grants it CAP_CHOWN, which would let it chown its config back to itself, so the image ships a drop-in (`packaging/sbc/osbc-hardening.conf`: no capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`) and makes `/etc/kamailio` root-owned. `TestDeployedConfigurationRunsAsTheServiceUser` installs with osbc-render, starts Kamailio with exactly the capabilities the unit and its drop-ins grant, and checks that every process has none, the resolver works, and the service user can neither chown nor write the config (it fails if the drop-in loses its `AmbientCapabilities=` line). `TestTheHardenedServiceRunsUnderSystemd` boots the image with systemd as PID 1 and checks what systemd applied (no capabilities, `NoNewPrivs`, read-only `/etc/kamailio` inside the service's mount namespace, writable `/run/kamailio`, resolver working). The template unit `kamailio@.service` gets the same drop-in. A package upgrade (`dnf update kamailio`) resets `/etc/kamailio` to service-owned: rebuild the image instead of upgrading in place, or add a post-upgrade check (osbc-render refuses such a directory, and the drop-in's read-only mount still protects the running service). The harness image still runs Kamailio as root for its tests.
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

- [ ] **ACTION ITEM (own PR + security review): in-place upgrade from a mounted ISO, without rebuilding the SBC.** There is **no internet-based upgrade**: the SBC never reaches out for software. A new OSBC ISO is mounted on the host (a virtual CD in a VM, a loop-mounted file, or a USB stick on bare metal) and `osbc-upgrade --iso <device or file>` (also reachable from the CLI, API and GUI) upgrades the OSBC, Kamailio and RTPEngine packages from the repository the ISO carries. The same ISO that installs a new SBC is the upgrade medium.
  - Trust: the ISO carries a signed manifest (version, the oldest version it can upgrade from, file hashes) and signed packages; the tool verifies both against a key already on the host before it changes anything, and refuses an unsigned, tampered, wrong-architecture or older (downgrade) ISO. The key is part of the installed image, never fetched. Needs the RPM signing item.
  - Pre-flight: check disk space and license compatibility, export the configuration (see the export item above), keep the previous packages, then render the current configuration with the NEW binaries and run `kamailio -c` before anything is restarted.
  - Re-assert the hardening a package upgrade undoes: the kamailio RPM makes `/etc/kamailio` service-owned again and may restore its unit, so a post-upgrade step (RPM `%posttrans` plus a check the service runs before it starts) puts back the root ownership and the systemd drop-ins and fails closed if it cannot.
  - Calls: a Kamailio restart loses its dialogs and call slots, so the upgrade has a maintenance mode that stops accepting new calls (503 with Retry-After), waits for calls to end up to a limit, then restarts; on an HA pair it upgrades the standby first, fails over, then upgrades the former active node (M4). Each node is upgraded from its own mounted ISO.
  - Rollback: restore the previous packages (kept on the host) and the exported configuration automatically when the new version fails its health check (service up, `kamailio -c` clean, a self-test OPTIONS and INVITE through the SBC).
  - Tests: upgrade from the previous release's image to the current one using only a mounted ISO and no network (configuration, license, hardening intact), a failed upgrade rolls back, a tampered or older ISO is refused.

- [ ] **ACTION ITEM (design first, then own PRs + security review): network interface roles.** The SBC separates its networks by NIC and each service listens only where it belongs:
  - **Management NIC (exactly one logical interface, for the internal network only):** a single interface, a VLAN or a bond, at the operator's discretion. Management access only: GUI, REST API, CLI over SSH, the license server connection if any, NTP/DNS/syslog the operator configures. **No SIP or media on it**, and nothing in the signaling or media path may listen on or be reachable through it.
  - **Service NICs (one or more; typically 1 to 4, as many as the hardware has):** SIP signaling, media (RTP/SRTP) and the other SBC tasks (for example NENA i3 services, SIPREC recording, MSRP). A service NIC may carry signaling and media together or only one of them, and is assigned the roles it may carry, so a deployment can put trunks, PSAP-facing traffic and recording on different NICs or networks. Like the management NIC, each may be an interface, a VLAN or a bond. **No management service listens on a service NIC.**
  - **HA NIC (exactly one when HA is enabled):** the heartbeat and state-sync link to the peer, on an isolated network that carries nothing else. The heartbeat and the sync of configuration (an operator configures one SBC and it replicates to the other), registrations and dialogs use it only; the SBC's other services do not listen on it. It has no floating address: it exists to tell each node whether the other is alive.
  - **Floating (VRRP) addresses, one set per link:** the management NIC and every service NIC each get their own virtual address (their own VRRP instance and VRID), so operators reach the active node at one management address and carriers and PSAPs reach it at one address per service network. The HA NIC has none. Settled (see Open decisions): the per-link instances are kept in one sync group, so the node that owns one link's address owns them all (signaling on one node and media on the other would break every call), and the HA link's heartbeat is the tie-breaker that prevents two active nodes when a data link fails.
  - Config model: `interfaces[]` with a role and an address per NIC, validated (one management NIC, no address shared across roles, HA NIC present exactly when HA is on, no service role on the management NIC); `listen`, RTPEngine `interface`/`media_addresses` and the egress allow-list are derived from the service NICs instead of a single address. nftables defaults to drop and opens, per NIC, only that role's ports (SSH/HTTPS on management; SIP/RTP ports on service NICs; VRRP and the sync port on the HA NIC), so a mistake in one service's `listen` cannot expose it on the wrong NIC. Kamailio must never bind the management address.
  - Tests: the rendered configuration binds only service addresses; a scan of each NIC from outside finds only its role's ports (integration test with a multi-NIC container network); an interface layout that breaks a rule is refused with a clear error.
  - Fits into: the config model and renderer (M1), nftables and keepalived rendering (M4), and the ISO's first-boot wizard (M5), which asks which NIC is management, which carry service traffic and which is the HA link.

## Work queue from the AudioCodes gap analysis

Source and reasoning: [AUDIOCODES-GAP-ANALYSIS.md](AUDIOCODES-GAP-ANALYSIS.md). Each item is its own PR with tests first and a security review. Priority is for a 911 deployment: MUST, SHOULD, COULD. Suggested order of the first seven: 1 emergency class, 2 config v2 skeleton and `interfaces[]`, 3 multi-address trunks with keep-alive, 4 TLS contexts and mutual TLS, 5 CAC with reserved capacity and preemption, 6 roles/API/audit core, 7 an early HA state-replication spike (the biggest technical risk).

**Call handling**
- [ ] MUST Emergency class (**paid, flag `nena`; not in the free tier**): identification (`urn:service:sos`, Resource-Priority `esnet.*`, `Priority: emergency`, configured numbers), exempt from per-source, global and license/CAC caps (logged and counted), never banned, own log budget, honoured only from trusted trunks. Test: 300 emergency INVITEs/s from a trusted trunk all admitted while regular INVITEs above the limit get 503.
- [ ] MUST Config v2 skeleton and an internal model that compiles today's `trunks`, `routes` and `allowed_sources` into it. Test: every current fixture renders byte-identical; unknown field refused; migration golden files.
- [ ] MUST Multi-address trunks: priority and weight, OPTIONS keep-alive (every 5 to 10 s, 2 misses down), failover on 503/408/timeout, parking or homing, SRV/NAPTR (Kamailio `dispatcher`). Test: kill the primary stub, new calls reach the secondary within 2 s of detection, established calls unaffected.
- [ ] MUST Classification pipeline (address, rule table, unclassified reject) with TLS-subject match; a validator rejecting shadowed rules.
- [ ] MUST Ordered routing with source group, number patterns, ordered destinations, failover reasons, serial or parallel (`mtree` to lift the 1000-route cap). Test: 503 goes to the alternate, 486 does not, no reroute after a 200.
- [ ] MUST CAC: max calls, rate and burst, reserved capacity, alternative route on reject, kept separate from the flood limits. Test: group A flooded to its limit, group B's reserved calls still succeed.
- [ ] MUST **LoST routing (paid feature `lost`, ESRP-lite):** route an emergency call by asking an ECRF with a LoST query (RFC 5222) using the location from the PIDF-LO or the Geolocation header, with Kamailio `lost` and `http_client`; cache answers for their stated lifetime; the call must still route when the ECRF is unreachable or slow (a configured default route or PSAP list, with an alarm); never fetch location by reference without policy; the license gate is `FeatureLoST`, and an unlicensed install ignores LoST data and routes by the configured routes. Test: callgen as ECRF stub: correct PSAP chosen; ECRF down falls back to the default route; unlicensed host never queries; a hostile LoST response (huge, wrong URN, loop) is refused.
- [ ] MUST Preemption: 488/CANCEL early, BYE with `Reason: preemption` when established, never an established emergency call, 503 "Emergency Call Failed" when nothing can be preempted.
- [ ] MUST Number manipulation with the pattern engine, tested against a Go reference evaluator on random input.
- [ ] MUST NENA preservation guarantee (Call-Info, Geolocation, PIDF-LO, multipart byte-exact; includes the nested-multipart item) and a topology-hiding decision (see the gap analysis section 5).
- [ ] MUST Media realms per service NIC; allowed-coder lists and SRTP/RTP interworking through RTPEngine flags (verify names first); per-trunk `media_security` off/optional/required, SDES only over TLS.
- [ ] MUST SIPREC client with fail-open for emergency, RFC 7865 metadata with UTC timestamps, ordered recording servers; triggers from the admin API only.
- [ ] MUST MSRP back-to-back relay (spike Kamailio `msrp` first); RTT/T.140 pass-through and a G.711-only no-transcode policy for 911 profiles.
- [ ] MUST REFER/3xx policy (block, pass, handle) with a signed token and routable targets only.
- [ ] MUST Media-loss policy that tolerates silent open-line callers (lower RTPEngine timeouts, alarm, keep emergency calls).
- [ ] SHOULD Declarative SIP message manipulation; message policy and malicious-UA signatures (`secfilter`) that exempt trusted peers and allow the i3 body types; i3 event packages with a SUBSCRIBE/NOTIFY allow-list; early media and 182 with several early dialogs; session timers on behalf of peers (non-emergency); group sets across PSAP sites; emergency DSCP.
- [ ] COULD Registrar, NAT and digest for remote call-takers; WebRTC gateway; transcoding; registration accounts; ELIN callback table for enterprise MLTS customers.
- [ ] SKIP Direct media, ENUM/LDAP/routing server, Teams, SIP-I, MoH, fax gateway, remote reboot or call kill by SIP message, SIPREC control by SIP INFO.

**Network and HA**
- [ ] MUST `interfaces[]` (NIC, bond or VLAN; addresses; gateway; MTU; role) with validation, per-NIC source routing and sysctls, nftables per role, node real addresses beside the VIP, stable NIC names by MAC.
- [ ] MUST keepalived render: one instance per management and service NIC in one sync group, per-link `critical` flag, no preempt, gratuitous ARP/NDP burst, a unit-tested HA-link arbiter, encrypted HA link. Test: kill one data link, the HA link only, both (no split brain).
- [ ] MUST State replication so calls survive failover (dialogs, call slots, registrations over DMQ on the HA NIC; RTPEngine sessions) and configuration replication with hash acknowledgement. Test: callgen call with two-way RTP, power off the active, media gap 2 to 3 s or less. Do a spike first.
- [ ] MUST Maintenance: lock and drain with a pre-drain OPTIONS 503, no forced hang-up by default, cancel; rolling HA upgrade from each node's mounted ISO without switch-back and with a configuration freeze; commit-confirm with automatic revert and a last-known-good boot fallback.
- [ ] SHOULD Upstream reachability monitors with anti-flap; DNS per purpose with static overrides; QoS (DSCP, VLAN priority) and per-link MTU with `udp_mtu_try_proto`; pre-upgrade snapshots with a boot-failure counter; explicit media latching policy.

**Security, management, monitoring**
- [ ] MUST Roles and permissions enforced in the API; tamper-evident persistent audit log forwarded over TLS; local users (forced first-login change, policy, lockout); HTTPS-only management plane with default-deny access list.
- [ ] MUST `tls_contexts[]`, mutual TLS bound to the trunk's certificate identity, CRL/OCSP caching with alarms, certificate lifecycle with reload that keeps established calls.
- [ ] MUST Persistent alarm engine with the must-alert catalogue and delivery (webhook, SNMPv3, syslog, OTLP); CDR/SDR engine with persistent sequence; RFC 5424 TLS syslog with spool and credential masking; chrony time with alarms; scheduled synthetic test calls to `urn:service:test.sos`.
- [ ] MUST Transactional configuration (candidate, diff, commit-confirm, rollback) shared by API, CLI and GUI; REST resource set with OpenAPI conformance tests.
- [ ] MUST License v2: capacity limits map, two-host file for HA, apply without restart (diff first, previous key kept), and the 90-day grace period after expiry with the notices listed in [LICENSING.md](LICENSING.md) (`license.Evaluate`, the evaluation edition rule and the flag set are done; the alarms, banners and status fields, a daily re-evaluation, the clock-rollback defence, and re-issuing older licenses with `nena` are not). Test: an expired license keeps every feature for 90 days with a critical alarm and banner in the GUI, CLI, API and every alarm destination, and falls back to the free tier on day 90.
- [ ] SHOULD GUI pages, CLI tree, IDS reason counters and tiered alarms, firewall rules with commit-confirm, license-server leases, built-in SIP ladder and timed capture, per-call quality stats in the CDR, OIDC/LDAPS login with MFA, read-time PII masking with dual-control purge, NG911 LogEvents emitter.
- [ ] COULD FIPS hardening profile, RADIUS login, signed-JSON configuration pull, static ARP/NDP.

## Documentation (after the build is 100% feature complete)

- [ ] **ACTION ITEM: the OSBC User's Manual** (TFTSR-branded), in the style of the AudioCodes Mediant Software SBC User's Manual v7.6 (the reference the user pointed to). Written only once the build is feature complete (standing rule: no branded documentation before that); until then every feature PR keeps the README and `docs/` accurate so nothing has to be reconstructed.
  - Structure (modeled on the reference): Introduction and product overview; Getting started (installation from the ISO, first-boot wizard, default addresses, licensing); Management tools (web GUI, CLI, REST API, configuration export/import); General system settings; Network (NIC roles, VLANs and bonds, VRRP); Security (source ACL, flood protection, TLS, users and RBAC); Media; Core entities (trunks/proxy sets, routing, manipulations, CAC); the SBC application and NENA i3 services (LoST, HELD, PIDF-LO, SIPREC, MSRP text-to-911); High availability; Maintenance (upgrade from a mounted ISO, backup/restore, factory reset); Status, monitoring and reporting (alarms, CDRs, logs); Diagnostics (SIP trace, test calls, support bundle); Appendices (number and URI patterns, parameter reference, error and alarm reference, troubleshooting).
  - Generated, not hand-copied, wherever possible: the REST reference from the OpenAPI document, the CLI reference from the command tree, the parameter reference and defaults from the config schema, and the alarm list from the code, so the manual cannot drift from the product; a test fails when a documented parameter no longer exists or an existing one is undocumented.
  - Output: HTML and PDF built in CI for each release, versioned with the product, with the TFTSR theme and logo (shared with the GUI); an offline copy ships inside the ISO and the GUI's help links to it.
  - Also: a quick-start guide, a PSAP deployment guide (two-NIC and four-NIC examples, HA pair), and a release-notes template. The AudioCodes manual feeds the parity checklist only; nothing is copied from it.

## Open decisions

- HA database: PostgreSQL streaming replication vs SQLite + Litestream.
- Owner decisions from the gap analysis (section 8). Decided 2026-11-28: LoST routing is in scope as a paid (Enterprise) feature; SIPREC and HA are paid; every 911 feature is paid and none is in the free tier, which is for small businesses that do not run 911; an expired license has a 90-day grace period with loud notices, then falls back to the free tier (see [LICENSING.md](LICENSING.md)). Still open: whether `allowed_sources` may mark emergency calls, the drain default, and the topology-hiding model.
- NIC roles: settled by the user on 2026-11-28: a service NIC may carry signaling and media together or separately; management and service links may each be an interface, a VLAN or a bond; the HA NIC carries heartbeats and the configuration, registration and dialog sync (configure one SBC and it replicates); the management NIC and every service NIC each have their own VRRP address, the HA NIC has none; 1 to 4 service NICs is typical, more are possible (limited by the hardware).
- VRRP across several links: settled by the user on 2026-11-28 (recommendation accepted). (1) keepalived runs one `vrrp_instance` per link (management and every service NIC) with its own VIP and VRID, all in one `vrrp_sync_group`, so the node fails over as a whole; a failed data link therefore fails the whole node over, unless the operator marks that link as non-critical. (2) Each link's advertisements travel on that link, so a broken link is noticed on that link; the HA link's heartbeat is the split-brain tie-breaker: a node that cannot reach its peer on the HA link or see it on any data link stays standby unless it has other evidence (for example it can reach the default gateway). (3) After a failover the new active node announces every VIP with gratuitous ARP/NDP, and the dialog and registration state is already synced so new calls work at once. (4) A single-node deployment has no VIPs and uses its real addresses on each NIC.
