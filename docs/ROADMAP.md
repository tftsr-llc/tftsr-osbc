# Roadmap

Status key: [ ] not started, [~] in progress or partly built, [x] done. Update this file (and the README's "What works today") in every PR.

## Where things stand (2026-12-29)

`main` is at #314. **No release has been made.** The SBC core, the management plane, the web GUI, licensing, alarms and monitoring, call history, the HA pair with
call and media replication, maintenance and upgrade from a mounted ISO, SIPREC, the MSRP text relay and parts of NENA i3 (LoST routing, i3 logging) are built.
What stands between that and a first release is in the first two sections. No conformance testing against any NENA standard has been done, so nothing here is a claim
of NENA compliance.

A branch named below is not merged; what it holds has not been reviewed for this list. Ticket summaries of each merged piece of work are in [tickets/](tickets/).

- [Before the first release](#before-the-first-release): firm blockers, highest risk first.
- [Needs the owner's decision](#needs-the-owners-decision): counted as blockers until decided, then questions that block nothing.
- [Later](#later): open, after the first release.
- [Done](#done).

## Before the first release

- [ ] **1. An emergency call can be lost at a planned switchover.** The old active node answers `100 Trying` and then gives up the address; the INVITE is not sent again. Seen once on the lab (2026-12-24), not reproduced since, no fix. An untested idea: stop taking new INVITEs silently for a few hundred ms before the address is released.
- [~] **2. Calls that are up survive a restart of Kamailio** (a commit or a rollback). Built and merged ([KEEP-CALLS.md](KEEP-CALLS.md)); the full integration suite passed on an x86-64 test VM. A commit or rollback is refused while a 911 call rings, unless an administrator confirms that it is cut. **Still needed:** a lab run (a commit on the pair with calls up, SELinux enforcing, times on real hardware). Open: a 911 call that arrives between the last look and the stop it is made for is waited for by the drain and cut if it still rings after 60 s; one that arrives while the service goes down is lost, as at every stop. Open: on a pair, the copy the standby holds of a call that was cut while it rang stays counted against the license and the trunk limits until a person ends it.
- [ ] **An automatic revert that restarts the media relay must wait until no call with audio is up**, with an alarm while it waits, and an administrator able to force it (owner decision).
- [ ] **3. The license chain.** `main` verifies licenses with the **development** key (`internal/license/vendor.pub`, [LICENSING.md](LICENSING.md)), so a license of the production license server is refused and no paid feature (911 and HA included) can be used under one. On `feat/release-keys` and `feat/release-keys-console`: the root-to-issuer key chain, revocation, installing a license file, clock rules. Still open with License v2 ([LICENSE-V2.md](LICENSE-V2.md)): apply without restart (diff first, previous key kept), sub-issuers with a quota, the attestation record, the license check of the upgrade tool, the grace banners in GUI and CLI. Needs an integration run. 
- [~] **4. Audio limited to trusted endpoints.** Owner decision (2026-12-27): closed by default to everything but trusted endpoints. Built: the statement each trunk must carry at a commit (`media_networks` or `media_from_sip_addresses`), the closed media rules with their host-name sets, a count and alarms of refused packets ([NETWORK.md](NETWORK.md#where-media-may-come-from)), the live-audio question when a commit or rollback closes or narrows them, named proxy sets ([CONFIG.md](CONFIG.md#proxy_sets-named-lists-of-trusted-addresses)) and elements as destinations ([CONFIG.md](CONFIG.md#calls-to-elements-of-a-proxy-set)). The integration suite covers a closed-media call, a TLS host-name element and an emergency call past a silent trunk. To prove on an appliance: SELinux, the nft include and its host-name sets, and reading the `osbc-dns` files. A stored configuration without the statement still runs open, with a warning. Open: the `any`/`follow` second-sender alarm does not fire with the shipped relay (it lists no RTP sources); a confirm-time revert to narrower `media_networks` asks nobody.
- [ ] **5. Release trust.** The RPMs, the relay's included, are not signed (`feat/rpm-signing`; the Kamailio repository is already pinned with `gpgcheck` and `repo_gpgcheck`). The release public key and the support public key are not in `main`: `internal/support/support.pub` is the **test** key and a release build refuses it (the real key lives in Vault). Then `gpgcheck=1` with a key already on the host, never one from the medium, and the repository metadata checked to point only inside the tree ([UPGRADE.md](UPGRADE.md#not-built-yet)). The product's own IANA enterprise number (68265) is in.
- [ ] **6. Transcoding can be named in a license and is not built.** It stays an add-on (owner, 2026-12-27) and must be usable before any payment link exists. The relay is built with it (#307, its own audio-only FFmpeg), but: no trunk setting asks for it, the license field is not enforced (`feat/transcoding-license`), and the spoken "no audio path" message is not wired ([design](design/transcoding.md)). Owner decisions: build it; 911 rescue only when opted in; if the message cannot be played, end the call anyway and alarm (refused media on an answered call). Follow-ups from its reviews: a leftover library with a newer soname can block a later upgrade, and the spec requires `VERSION-RELEASE` without the epoch.
- [ ] **7. The GPL obligations before any image is published** ([THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)): a mirror of the corresponding source (our Kamailio patch and specs included), a `WRITTEN-OFFER` file in the image, a check of the license texts. Release downloads are public by the owner's decision, so this comes first.
- [ ] **8. WebRTC gateway** (owner, 2026-12-27: build it; it stays an add-on and must be usable before any payment link exists). Design first. The SBC is the border only: users, registration and sign-in belong to the phone system behind it. Browser calls count against the session limits (a PSAP license covers them; a Business license counts them per session).
- [ ] **9. The release itself** (owner decisions, 2026-12-24):
  - One release build gives the signed ISO **and** the qcow2, same version (`feat/release-images`).
  - A run of the installer on a physical server.
  - Both lab nodes reinstalled from the User's Manual, followed word for word, then released.
  - The **User's Manual** (`docs/users-manual`, not merged and behind `main`; it is not merged until that install has been done). See [The User's Manual](#the-users-manual).
  - `make release-check` passes, and the image build takes `OSBC_VERSION`, `OSBC_RELEASE_DATE` (from the release tag) and `OSBC_RELEASE=1`.

## Go-live gate (the last step)

OSBC goes live only after everything above is done **and** then:

- [ ] A full code audit and feature review of the whole product, done with Claude Fable (owner, 2026-12-27). Every finding is fixed or decided by the owner before go-live.
- [ ] A requirement-by-requirement check against the NENA standards that apply to a session border controller (owner, 2026-12-27: OSBC is an SBC only, not a PBX or call handling system: no registrar, users or endpoint sign-in of its own, and meets the required NENA requirements for 911 calls). Gaps are closed before go-live; no page or document says compliant until then.
- [ ] Payment links are created only after that (no payment links until the product is 100%).


## Needs the owner's decision

### Counted as blockers until decided

- [ ] **The link between the two nodes is not encrypted, and the call state on it is not authenticated.** What protects it today (details in [HA-REPLICATION.md](HA-REPLICATION.md)):
  - Heartbeats and configuration sync: authenticated with the pair key (HMAC). The users, tokens, sessions and call records are also encrypted (AES-256-GCM). The configuration itself and the heartbeats cross in clear.
  - **Call state (Kamailio DMQ, UDP 5090): no authentication and no encryption of its own.** The listener is bound to the node's HA address, the firewall admits only the peer's address there (and drops that address on other links), and the script takes a replication message only from that address. A source address can be forged on the cable itself: a host on the HA link can add dialogs with any variables (the addresses a call is routed by), delete call slots, fill the slot table, add names to the DNS cache and add nodes that then receive every dialog. Numbers and addresses of calls cross in clear.
  - Media sessions (Valkey, TCP 6379): peer address only, and a password derived from the pair key, but no TLS: the password and the sessions cross in clear, so anyone who can sniff the link can write sessions.
  - So **the protection is physical: a dedicated cable with no other host on it.** Open: an encrypted and authenticated link (WireGuard, IPsec or MACsec) and an output rule that lets port 5090 leave only for the peer. Decide whether the dedicated cable is enough for a first release.
- [ ] **Branches that are built and not merged:**
  - `fix/installer-screen`: the installer shown on the screen (not serial only), a restart at any step leaves no half-installed system, keyboard handling.
  - `feat/dead-calls`: a call whose end was lost is never released (it holds ports and counts against the license). The branch asks both ends by OPTIONS and ends the call only after both answer 481. It ends calls, so it needs the owner's word and a two-node test. Open limit: with topology hiding on, a refused re-INVITE moves the target.
  - `feat/ha-ask-active`: the active node asks the controller of a silent peer, and an edit on the standby no longer keeps the pair apart.
- [ ] **Built, not yet proven on a real system.** Which of these must pass before the release?
  - The quiesce on a requested shutdown or reboot: nothing was run on a real systemd ([ticket](tickets/TICKET_SUMMARY_2026-12-25-shutdown-quiesce.md)).
  - The forced upgrade: no integration test ([ticket](tickets/TICKET_SUMMARY_2026-12-27-forced-upgrade.md)).
  - Releasing a relay session by hand: no integration test with a real relay, no lab check of the wider sandbox of `osbc-maint.service` ([ticket](tickets/TICKET_SUMMARY_2026-12-26-release-relay-session.md)).
  - `REFER`: no live test with a real phone, PBX or carrier, none with several listeners or across a takeover.
  - The upgrade on Rocky 9 `dnf`: an enforcing SELinux host with a power cut during the transaction, whether a restart of `osbc-firewall.service` reloads the rules atomically ([UPGRADE.md](UPGRADE.md#not-built-yet)).
- [ ] **Failover runs still open** (M4.7, [TESTING.md](TESTING.md)): TLS and SRTP calls through a failover (the lab's call generator has neither), an acknowledged alarm kept across a failover, the fence against real hardware (IPMI BMC or Redfish; a virtual BMC passed), the takeover by hand on the lab pair (M4.4a). Also not yet shown on the lab: the cases under [CDR.md](CDR.md#what-the-lab-must-prove).
- [ ] **911 behaviour with no proof or no alarm:**
  - No alarm when an emergency call has no media for N seconds (a broken path is not a silent caller); needs per-call media statistics from the relay.
  - MSRP text-to-911 was never tested on a lab pair or with a real client. Also open ([MSRP.md](MSRP.md)): relay sessions left by a restart of the signalling service stay until the relay restarts, and a certificate renewal restarts the relay and ends text sessions. RTT/T.140 is only kept in the SDP (not proven live); do not advertise it.
  - LoST was never run against a TLS or mTLS ECRF, or a real one (the lab simulator had no TLS).
  - Synthetic 911 test calls to `urn:service:test.sos` are listed in [LICENSING.md](LICENSING.md) as a paid feature and have no code.
- [ ] **i3 logging is partial** ([I3-LOGGING.md](I3-LOGGING.md)): `MediaStart`, `MediaEnd`, `LocationQuery`, `LocationResponse` and `Versions` events are not emitted. A location by reference can be fetched, and the fetch is not logged: the rule that such a `lost` section needs `i3_logging` is still switched off (`lostDereferences` in `internal/config/i3log.go`). No metrics. Appendix E of the standard (the OpenAPI document) was not read, and no third-party Logging Service was tried. Decide what must be in before i3 logging is offered.
- [ ] **`make integration` on a schedule.** CI does not run it on a schedule (the job is manual), and the suite once failed on `main` for a long time without anybody seeing it. Run it every night on an x86-64 runner and alarm when it fails.
- [ ] **A detached signature over the ISO, checked before the mount** ([UPGRADE.md](UPGRADE.md)): today an admin token can make root mount an image it chose (read-only, nothing installed unless the signature checks out). Needs the release pipeline.
- [ ] **Customer terms.** No written customer-facing terms yet (with counsel): no 24x7 support; a one-time purchase includes a year of support and a support contract continues it; support covers patches and minor upgrades of the major bought, not a new major. The prices are the owner's and are **not in this repository** (a hygiene test keeps them out).
- [ ] **Capacity, 6000 or more concurrent calls** (owner, 2026-12-07): a blocker if any capacity figure is published or sold, otherwise later. Built: the RTP range 16384-65535, kernel buffers, connection tracking, file limits. Open: no load test against a booted SBC ([LOADTEST.md](LOADTEST.md)); media is forwarded in userspace (6000 G.711 calls are about 1.1 Gbit/s each way); shared memory is rendered at 256 MB and is to be sized for 6000 dialogs and 2048 TLS connections; the default limits admit 50 INVITEs a second per trusted source (`trusted_invite_per_sec`, `global_invite_per_sec`).

### Questions that block nothing

- [ ] **TLS trunks and 911:** for the first seconds after a start no probe has passed and calls to TLS trunks are refused; a trunk that never answers `OPTIONS` is never called (no way to waive the probe). Either can affect a 911 TLS trunk.
- [ ] **TCP callers:** the stored return address holds the caller's ephemeral port, so once the connection closes a request from the trunk (a BYE) fails with 477/408, 911 over TCP included. Needs connection reuse or a Contact-based return path.
- [ ] **A refused offer is not rolled back by the relay:** after a refused re-INVITE that changes an address (491 on glare), RTPEngine keeps the endpoints of the refused offer.
- [ ] **Defaults for a 911 deployment** still to review: `tcp_connection_lifetime`, the 16 worker processes (a hung relay blocks a worker up to 2 s per command), the offer timeout.
- [ ] **SIPREC stream count:** `siprec_streams` is in the license file and is not enforced.
- [ ] **Parallel forking and the pair:** the state of a call in parallel is not replicated. Matters only if parallel rules are used in a pair (911 stays serial).
- [ ] **TLS PEM files are not replicated:** a standby without them refuses the configuration.
- [ ] **Inactivity release for non-emergency calls** (off by default): asked for on 2026-12-04; the rule of 2026-12-24 (only a BYE or a person ends a call) appears to rule it out. If so, also drop it from [EMERGENCY.md](EMERGENCY.md).
- [ ] **Lab double power cut:** 116 to 122 of 330 to 420 calls were silent afterwards. Confirm that this is expected (the sessions are lost with both nodes).
- [ ] **Orphaned relay sessions on a pair** (branch `docs/orphan-release`, design only): five questions to answer when it is built.
- [ ] **Older open decisions, possibly moot:** HA database, PostgreSQL streaming replication or SQLite with Litestream (the product uses neither today); whether `allowed_sources` may mark emergency calls, and the drain default.
- [ ] **Legal** (no outside counsel by the owner's decision of 2026-11-28; a lawyer's read of the paid customer terms is recommended): governing-law blanks of the CLAs, the trademark policy, the third-party list (Kamailio's `GPL-2.0` versus "or later", Duktape's notice, `libwebsockets`), the aggregation analysis of the image, the corporate CLA's coverage of work by Designated Persons outside their job, and the public-push checklist (secrets audit of the whole history, `go-licenses` when a module is added, an SBOM per release, ownership of past contributions).

## Later

### Signalling and media

- [ ] `secfilter` and malicious user-agent signatures (exempting trusted peers, allowing the i3 body types); a per-address TCP limit that exempts trunks (the core has none). The flood limits alone also do not cover the port-less call objects an unparseable offer leaves in the relay.
- [ ] `handle` for redirects and for `REFER` (the SBC follows it itself to a routable target; REFER policy with a signed token) ([design](design/refer.md)). `MESSAGE`, `SUBSCRIBE` and `PUBLISH` in a dialog stay refused (405), as do `REFER` and `NOTIFY` unless the trunk passes transfers.
- [ ] Declarative SIP message manipulation and message policy.
- [ ] The Request-URI must be the SBC's address (`uri == myself`): FQDN and alias support needs a configuration field.
- [ ] In-dialog Request-URIs are not rewritten without `topology_hiding` (a trusted trunk ignores them).
- [ ] A chain of requests can keep a deleted dialog matchable for a short time after BYE (requests still only reach the stored peers).
- [ ] UDP source addresses can be forged by an on-path attacker (TLS and the source ACL address it). Replies are accepted from any source once they match a transaction (on-path only).
- [ ] A provisional reply whose media cannot be anchored, or whose To-tag equals the caller's From-tag, is dropped; a final one is relayed with media-less SDP and the call has no media until it ends (for a first INVITE the caller's ACK ends it with BYEs; a refused provisional or re-INVITE answer is unchanged). That replacement SDP has no `m=` lines (RFC 3264 section 6).
- [ ] An answered call whose ACK never arrives keeps its dialog and slot; the trunk is expected to BYE.
- [ ] Relay sessions no dialog holds: `osbc-reaper` releases only those of calls proven ended, so what a restart or shared-memory exhaustion leaves stays (alarm `media.sessions.unproven`; a person can release one by hand) ([CONFIG.md](CONFIG.md#the-relay-session-reaper-osbc-reaper)).
- [ ] A single SBC: when the relay restarts, calls are refused up to about 3 s and existing sessions are gone.
- [ ] Request validation is thorough but not complete; a `From` the parser rejects is dropped with no reply and its raw bytes are logged.
- [ ] Log lines a packet can cause before the limits (parser errors, a banned source's in-dialog request without a From tag, parsed URIs in the trace's match by number); the emergency marker in the record of a dialled 911 with parameters.
- [ ] Hostname trunks are checked for address family only at call time. IPv6 (`udp6:`) for the relay's control socket is refused until verified.
- [ ] The call-slot check tells whether a Call-ID and From-tag pair is live (482 versus 404).
- [ ] Nested multipart SDP, left over ([CONFIG.md](CONFIG.md), [ticket](tickets/TICKET_SUMMARY_2026-12-04-nested-ack-prack.md)): an ACK with SDP in an early dialog is relayed and applied; a refused late-offer ACK leaves the call half up until the no-ACK timeout; the next hop of an ACK that matches a transaction is the sender's R-URI; `Content-Transfer-Encoding`, `multipart/digest` and more than three levels are refused.
- [ ] SRTP, left over from the review: `media_security: off` does not stop a trunk's re-INVITE from offering SRTP; the caller leg's SDES keys sit in shared memory (visible to `kamcmd dlg.list`); no probe that plain RTP from a trunk to a refused `required` stream reaches nobody; weak suites on the caller leg.
- [ ] The kernel forwarding module (a build per kernel); media is forwarded in userspace.
- [ ] Early media and 182 with several early dialogs; session timers on behalf of peers (non-emergency); group sets across PSAP sites; emergency SIP DSCP (media DSCP EF is set); VLAN priority and per-link MTU with `udp_mtu_try_proto`.
- [ ] Clustering (listed as planned in [LICENSING.md](LICENSING.md)); an ELIN callback table for enterprise MLTS customers.

### TLS

- [ ] Bind the certificate-name gate to the connection (store the probe's connection id, check it before sending, clear on `tcp:closed`) so the per-peer CA file rule can go. Blocked: the `tcpops` module is not in the Kamailio RPMs.
- [ ] Also open from that review: more than 64 DNS SANs; an unreadable first SAN falls back to the CN; probe pacing under failure; the BYE that ends a refused call uses the trunk's TLS profile on both legs; a forking trunk's refused 2xx followed by an accepted one leaves the end flag set; the probe shares the one rtimer process; a status field for "certificate does not name the trunk" (the alarm `trunk.tls` exists).
- [ ] A reload of changed certificates that keeps established calls (a commit restarts Kamailio, see blocker 2); OCSP for the listener's client certificates; a reload of the web certificate without a restart, also from the web interface.
- [ ] Certificate and CA files are not checked at install as private keys are, nor a key replaced after the check; the pairs of the relays (MSRP, recording, logging) are only checked when those start.
- [ ] Emergency eligibility by certificate, and binding a trunk to its certificate identity.

### Routing, trunks and admission

- [ ] Multi-address trunks: host names and SRV/NAPTR, parking and homing, a counter for "refused by all" (503), a failed retry whose branch cannot be sent is tested only by reading, the probe shares the rtimer process, a down mark does not survive a restart.
- [ ] CAC: caps per source group, tenant or user; an alternative route on reject; a cap that is exact under parallel INVITEs.
- [ ] Classification: groups that routing can select on; matches on message contents.
- [ ] Number rules: the calling number and the To, From and P-Asserted-Identity headers; replacement by a captured part; edits that follow the destination; adding or removing `+`.
- [ ] Configuration model: `schema_version` with the first explicit entity.

### NENA i3 and recording

- [ ] HELD; location dereference by SIP and PRES `SUBSCRIBE`; the i3 event packages with a SUBSCRIBE/NOTIFY allow-list; location rebid; element and service state; discrepancy reporting; policy routing ([LOST.md](LOST.md), [EMERGENCY.md](EMERGENCY.md)).
- [ ] SIPREC ([SIPREC.md](SIPREC.md)): start in early media, rules by the caller's number, SRTP to recording servers, sessions kept across a restart or switchover. No metadata updates or re-INVITE for the recording session is a decision (a recording is never paused).
- [ ] Capture feed: HEP over TLS for RTCP (the relay cannot), replies the script sends itself are not copied, one receiver for RTCP ([CAPTURE.md](CAPTURE.md)).

### HA

- [ ] Pairing tooling for the key and a check that both nodes have the same NIC set, roles and layer 2; a periodic fence preflight on the standby and a `fence probe` command; a refusal when the pinned BMC GUID is this node's own; an audit record of every fence.
- [ ] `rp_filter` and `SO_BINDTODEVICE` on the heartbeat links; `ip_nonlocal_bind` (global) and the IPv6 virtual address source on the standby; which address `Via`, `Contact` and the relay advertise on a node with both; an optional stateless drop of port 7912 and a SYN check; an IPv6 virtual address on the lab.
- [ ] The first HA commit after an upgrade needs a confirmed network commit; a replayed alarm-state message can drop held acknowledgements for up to 5 minutes (accepted); an apply can take 900 s, longer than the 30 s shutdown wait (`Store.Close` covers it).
- [ ] The DMQ queue is unbounded (a peer that sends faster than the workers read fills shared memory); the session database has no strict command allow-list.
- [ ] A walk of the SNMP agent on the lab pair ([MONITORING.md](MONITORING.md#snmpv3-polling)).

### Upgrade, images and hardening

- [ ] Self-test calls (OPTIONS and INVITE through the SBC) after an upgrade; the mount flags taken from `fstatvfs` of the opened medium; `osbc-apply install-files` in a scope with the sandbox of its unit; an audit line when the HA peer is lost during a run ([UPGRADE.md](UPGRADE.md#not-built-yet)).
- [ ] The root helper `osbc-apply` is uid 0 and can ask systemd for anything: its sandbox is **not a boundary against a hostile helper**. A narrower interface (a unit per action) is not designed. The license helpers also run as root.
- [ ] Boot fallback to the last known good state; pre-upgrade snapshots with a boot-failure counter.
- [ ] RHEL opt-in workflow; SELinux and CIS hardening; a FIPS profile.
- [ ] `osbc-render` as a role or package of a plain VM that runs it at boot and on change (probably overtaken by `osbc-apply`; not checked).
- [ ] A check that a subscription host takes its time from the required sources only: today the publisher only reports another source, and the daemon's run-time sources are not looked at ([LICENSING.md](LICENSING.md#subscription-licenses-internet-access-and-time-sources)).

### Management, monitoring and configuration

- [ ] MFA of its own, SAML, custom roles, client certificates for the management plane, per-route rate limits, a no-echo password prompt for `osbc-api user ...`, automatic audit retention by age or size, an automatically kept anchor, RADIUS login. SSO is not tried against a Microsoft domain controller or another OIDC provider.
- [ ] `/etc/sysconfig` is writable for the root helper though only `kamailio` is written there; `kamailio -c` on a staged copy before anything is installed.
- [ ] Configuration export and import ([API.md](API.md)): a passphrase-encrypted bundle for secrets (TLS keys, tokens, license files, HA and Vault credentials), marking of more host-bound items, a document signature or checksum.
- [ ] CDR: per-leg records, media statistics, SFTP and syslog sinks, a persistent sequence, purge with dual control, read-time PII masking ([CDR.md](CDR.md)).
- [ ] A TLS syslog spool with credential masking for the other logs; a worker-load alarm (Kamailio has no busy count); upstream reachability monitors with anti-flap; DNS per purpose with static overrides.
- [ ] GUI: RTP statistics of a call that is up; a test in a real browser against a live service; SIP ladder and timed capture; IDS reason counters and tiered alarms.
- [ ] Static ARP/NDP; signed-JSON configuration pull; license-server leases.

### Licensing, mirror and fleet

- [ ] The license server is its own private repository, never part of this one. Remote configuration of SBCs ([FLEET-MANAGEMENT.md](FLEET-MANAGEMENT.md)): the managed-mode client is on `feat/fleet-client` and `feat/fleet-client-next`; bundles need k-of-n signatures of the tenant's approvers, with commit-confirm, deny-by-default scope limits and a kill switch.
- [ ] Public mirror ([PUBLIC-MIRROR.md](PUBLIC-MIRROR.md)): an end-to-end run of the import tool on a real GitHub pull request; an isolated self-hosted runner only if ever wanted.
- [ ] Make `cla` a required check on `main` in the Gitea and GitHub settings (not verified whether done); a bot that adds signatories after the first merge.
- [ ] Extract the TFTSR theme and logo into a shared package (the GUI embeds its own copies).

### Review follow-ups (not re-checked whether fixed)

- [ ] Minor review follow-ups in the renderer, the relay patches and the maintenance commands.
- [ ] Restarts outside a commit: the console's `network set-address` restarts the media relay without asking for the audio phrase; `service restart signalling` does not look for a ringing 911 call; the web interface has no way to restart the services for the running version (its "Roll back" is not offered for it).
- [ ] The relay: a call that ends while "active" is writing that same session can be written to the peer again after its delete, and stay there (upstream behaviour, one call in a very short window).
- [ ] `go test ./...` on a Linux host with `dnf`, as a normal user: tests in `cmd/osbc-files`, `cmd/osbc-upgrade` and `internal/hygiene` fail, and an installer test runs `rm -rf /var/cache/dnf` on the host.
- [ ] A shutdown that refuses while waiting for the lock can leave `status.json` stale, so cancel says nothing is waiting.
- [ ] A `DELETE` during the wait of a manual recording start answers 404.
- [ ] Known limits accepted by the owner: rare missed CANCELs in parallel forking (a first 1xx more than 5 s after the answer, a 1xx the script refused, a caller's CANCEL crossing a 200).

### The User's Manual

- [ ] TFTSR-branded, in the style of the AudioCodes Mediant Software SBC User's Manual (v7.6); nothing is copied from it. Release blocker 9; until it is merged every feature PR keeps the README and `docs/` accurate.
  - Contents: introduction; getting started (ISO install, first boot, default addresses, licensing); management tools (GUI, CLI, API, export and import); system settings; network (NIC roles, VLANs, bonds, virtual addresses); security (source ACL, flood protection, TLS, users and roles); media; trunks, routing, manipulation, CAC; NENA i3 services (LoST, PIDF-LO, SIPREC, MSRP text-to-911); HA; maintenance (upgrade, backup and restore, factory reset); status and reporting (alarms, CDR, logs); diagnostics (SIP trace, test calls, support bundle); appendices (number and URI patterns, parameters, errors and alarms, troubleshooting).
  - Generated where possible (REST reference from the OpenAPI document, CLI from the command tree, parameters and defaults from the schema, alarms from the code), with a test that fails on a documented parameter that no longer exists or an undocumented one.
  - HTML and PDF built in CI for each release, an offline copy on the ISO, linked from the GUI's help.
  - Also: a quick-start guide, a PSAP deployment guide (two-NIC and four-NIC, HA pair), a release-notes template.

### Not planned

Direct media, ENUM, LDAP or a routing server, Teams, SIP-I, music on hold, a fax gateway, remote reboot or call kill by SIP message, SIPREC control by SIP INFO. Preemption was removed (owner decision, 2026-12-24): no call is ended for another.

## Done

One line each; the detail is in the linked document and in [tickets/](tickets/). Open remainders are listed above.

### M1 Foundation

- [x] Repository, CI (Gitea Actions and GitHub), docs skeleton, config model with allow-list validation, Kamailio renderer checked by `kamailio -c`, `osbc-render`.
- [x] Kamailio 6.1.5 on Rocky 9 and RTPEngine mr26.3.1.5 from a pinned, verified tag ([RTPENGINE-BUILD.md](RTPENGINE-BUILD.md)); baseline image and real-stack suite (`make integration`).
- [x] Call generator client, smoke tests and two-way RTP through the SBC in the lab ([TESTING.md](TESTING.md)).
- [x] Baseline hardening: unprivileged, sandboxed service that cannot rewrite its configuration; deny-by-default source ACL, flood limits and bans, a log budget for every line a peer can cause ([CONFIG.md](CONFIG.md#security-source-acl-and-flood-limits)).
- [x] TLS listener and trunks, `tls_contexts[]`, mutual TLS, protocol floor, server-name check, key-file and certificate-pair checks, revocation lists (trunks and listener), OCSP of pinned trunk certificates, certificate alarms ([ALARMS.md](ALARMS.md)).
- [x] Topology hiding, internal addresses only ([TOPOLOGY.md](TOPOLOGY.md)).
- [x] SDP inside a nested multipart is anchored and every other byte kept ([CONFIG.md](CONFIG.md), [EMERGENCY.md](EMERGENCY.md)).
- [x] SRTP toward a trunk (`off`, `optional`, `required`) with its checks, and the caller leg (keys only over TLS) ([CONFIG.md](CONFIG.md)).
- [x] Prefix table up to 7000 routes; trunk `sources` for carriers that send from other addresses; `rtpengine.conf` from `media_addresses`; ring time as configuration (an unanswered 911 call rings until a side ends it); names resolved by `osbc-dns`.
- [x] No call duration cap: only a BYE or a person ends a call; `calls.long` reports an old one.
- [x] License package: free tier, signed offline licenses, host ID, bounded file reads, clock-rollback defence, the number of calls enforced ([LICENSING.md](LICENSING.md#clock-rollback)).

### M2 NENA i3 and call handling

- [x] Emergency class (`nena`): identification, limit exemption, over a full trunk and over a paid license's number with an alarm, warnings at commit, where a 911 call goes when no rule takes it; a dialled emergency number from a trusted source is routed in every tier (exceptions: [EMERGENCY.md](EMERGENCY.md#a-call-to-911-is-always-routed)).
- [x] NENA preservation guarantee, live-tested with topology hiding on; `max_replay_body` per trunk ([EMERGENCY.md](EMERGENCY.md#what-crosses-the-sbc-unchanged-the-nena-preservation-guarantee)).
- [x] LoST routing by location and by HTTPS reference, with fallback, alarms and metrics (`lost`; [LOST.md](LOST.md)). Limits: above.
- [x] i3 logging, first events (`CallStart`, `CallEnd`, `CallSignalingMessage`, `Route`, `LostQuery`, `LostResponse`), disk spool, identifiers ([I3-LOGGING.md](I3-LOGGING.md)). The rest: above.
- [x] SIPREC client (UDP, TCP, TLS), API and rule triggers, fail open for emergency (`siprec`; [SIPREC.md](SIPREC.md)).
- [x] MSRP back-to-back relay with MSRPS, files under a policy, text on an audio call ([MSRP.md](MSRP.md)). Proof: above.
- [x] Classification rules, ordered routing with failover and parallel forking, number rules for the called number, multi-address trunks with keep-alive and distribution, per-trunk CAC with a reserve and rate limits, allowed codecs ([CONFIG.md](CONFIG.md)).
- [x] `REFER` passed per trunk, attended transfer and PSAP transfer of 911 calls (owner decision 2026-12-25; [design](design/refer.md)).
- [x] Capture feed (HEP) ([CAPTURE.md](CAPTURE.md)); SIP trace on demand ([TRACE.md](TRACE.md)).

### M3 Management, GUI and monitoring

- [x] REST API with OpenAPI, CLI with its generated command tree, the closed console, roles, users, tokens, tamper-evident audit log with forwarding, OIDC and LDAP/AD sign-on ([API.md](API.md), [CLI.md](CLI.md), [CONSOLE.md](CONSOLE.md), [SSO.md](SSO.md)).
- [x] Transactional configuration (candidate, diff, commit-confirm, rollback) and export and import, in API, CLI and GUI.
- [x] Web GUI: dashboard, alarms, metrics, configuration, maintenance, recordings, call history, SIP trace, upgrade, channels, users, sign-on, audit ([GUI.md](GUI.md)); the source offer of AGPL section 13 in GUI, CLI and API.
- [x] Alarm engine with syslog, webhook, InfluxDB, OTLP and SNMPv3, heartbeat, Prometheus and Grafana, SNMPv3 polling with MIBs ([ALARMS.md](ALARMS.md), [MONITORING.md](MONITORING.md)).
- [x] Call history (CDR) with replication to the standby ([CDR.md](CDR.md)). Encrypted support bundle ([SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md); the real key: blocker 5).
- [x] REFER and the call limits (#308): a 911 transfer goes over a limit only when it is both a `REFER` and a FIPS code; county FIPS codes are recognised without being listed; the number of `REFER`s in one call is capped (`security.limits.max_refers_per_call`, default 10).
- [x] Upgrade events go to the journal; `upgrade status` shows the last ones to administrators (#309).
- [x] Security audit of 2026-12-01 closed (checked 2026-12-06).

### M4 HA, maintenance and licensing

Decisions (owner, 2026-12-04): an active/standby pair on one site, joined by a dedicated link, reached on floating addresses; calls with media, dialog state and alarm state survive a failover; the standby powers off the old active (BMC fencing) before it promotes; two heartbeat paths and a gateway tie-break; a returning node is standby and never takes the address back by itself; when both nodes lose each other and the gateway the active one stays active; the active node accepts changes and replicates them.

- [x] M4.1 the pair in the configuration; M4.2 the arbiter (a pair with no fence or no policy waits and alarms); M4.3 our own service holds the virtual addresses (no keepalived, no VRRP); M4.4 fencing by IPMI, Redfish or Proxmox, takeover by hand, the node controller and `osbc-ha` ([HA-REPLICATION.md](HA-REPLICATION.md), [CONFIG.md](CONFIG.md#ha-a-pair-of-sbcs-a-paid-feature)).
- [x] M4.5 configuration, users and alarm state replicated; M4.6 dialogs, call slots (DMQ) and media sessions (Valkey), with their alarms. There is no registrar, so no registrations. A call younger than the replication delay at a failover may be lost (owner decision).
- [x] M4.7, in part: live runs on the lab pair (power-off and planned stop with media, lost HA link, isolation, lost gateway, ten calls, very young calls, repeated kills) ([TESTING.md](TESTING.md)). Open runs: above.
- [x] M4.8 quiesce, drain, manual switchover, rolling upgrade with a configuration freeze ([MAINTENANCE.md](MAINTENANCE.md), [UPGRADE.md](UPGRADE.md)). The owner's review of the isolation risk is decided and built.
- [x] Network interface roles: model, host network through NetworkManager, per-role firewall, several service links, the HA link ([NETWORK.md](NETWORK.md)).
- [x] License v2 entitlements, grace, editions ([LICENSE-V2.md](LICENSE-V2.md)).

### M5 Images and upgrade

- [x] qcow2 appliance ([packaging/appliance](../packaging/appliance/README.md)) and our own guided ISO installer for BIOS and UEFI ([INSTALL.md](INSTALL.md)). An upgrade and a forced way back from the qcow2 disk were run (#306); not tried: power loss, calls up, a pair, a web or USB upload, the release key, Proxmox. Release blockers 5, 7 and 9 remain.
- [x] Upgrade from a mounted ISO, with no internet upgrade: signature and manifest checks, no downgrade, quiesce and drain, rollback, recovery after a power loss, the hardening put back, from console, API and GUI, forced path for a relay that does not answer ([UPGRADE.md](UPGRADE.md)).

### Openness and licensing

- [x] AGPL-3.0-only with a CLA, SPDX headers and a bill of materials ([CODE-LICENSING.md](CODE-LICENSING.md)); public mirror on GitHub; the contributor check in CI.
- [x] Owner decisions: LoST, SIPREC, HA and every 911 feature of the paid set are paid; the free tier makes no 911 promise; 90-day grace ([LICENSING.md](LICENSING.md)). NIC roles settled 2026-11-28 ([NETWORK.md](NETWORK.md)).
