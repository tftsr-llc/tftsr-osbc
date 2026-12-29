# OSBC: Opensource Session Border Controller

[![Watch the OSBC video (72 seconds, with sound)](docs/media/osbc-ad-poster.jpg)](docs/media/osbc-ad.mp4)

*A 72 second introduction. The footage is AI-generated; the dashboard in it is the web interface with example addresses.*

OSBC (this repository, `tftsr-osbc`) is a TFTSR open-source virtual SBC: an AudioCodes Mediant VE-class session
border controller built on Kamailio and RTPEngine, built toward a NENA i3 Border Control Function (BCF), with standard
enterprise SBC features. It is meant for mission-critical sites such as 911 call centres.
Parts of NENA i3 are built; no conformance testing against any NENA standard has been done. No release has been made yet.

Deliverables: a qcow2 VM image and an installer ISO for machines and VMs ([INSTALL.md](docs/INSTALL.md)), a web GUI, an AudioCodes-style CLI, a documented REST API, offline-signed
licensing with a separate license-server image, and active/standby HA.

Status (2026-12-27): **the SBC core, the management plane, the web GUI, licensing, alarms and monitoring, call history, active/standby HA with call and media
replication, maintenance and rolling upgrade from a mounted ISO, SIPREC recording, the MSRP text relay and parts of NENA i3 (LoST routing, i3 logging) are built.**
What is still open is listed under [Not built yet](#not-built-yet), and the roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)) says, item by item, what is done and what is open.

## The web interface

![A slideshow of the OSBC web interface, three seconds a slide: dashboard, alarms, three metrics dashboards, configuration, maintenance, recordings, call history, upgrade, alerts and metrics channels, single sign-on](docs/images/slideshow.gif)

*Slides, in order: dashboard, alarms, metrics (overview, calls and capacity, HA pair), configuration, maintenance, recordings, call history, upgrade, alerts and metrics channels, single sign-on. The slideshow shows the top of each page; the full pages are below. The metrics slides show labelled example data, which an operator can turn on with `monitoring.demo_history` (it is off by default).*

<details>
<summary>Full-page screenshots (click to open)</summary>

**Dashboard.** Version, time, license and its notice, alarm counts, and the HA state of the pair.

![Dashboard](docs/images/01-dashboard.png)

**Alarms.** Active alarms by severity, cleared alarms, acknowledgement by a named user.

![Alarms](docs/images/02-alarms.png)

**Metrics: overview and health.** Built-in charts and status tiles, drawn by the page itself. The history before the dashed line is labelled example data (`monitoring.demo_history`); the lab turns it on so the charts are not empty.

![Metrics, overview and health](docs/images/03-metrics-overview.png)

**Metrics: calls and capacity.** Calls against the license, refused calls by reason, memory and media ports. Example data before the dashed line.

![Metrics, calls and capacity](docs/images/04-metrics-calls.png)

**Metrics: the HA pair.** Role, term, heartbeat paths and replication of the pair. Example data before the dashed line.

![Metrics, the HA pair](docs/images/05-metrics-ha.png)

**Configuration.** A form built from the configuration schema, with drop-downs of the configured trunks and rules, review, commit with confirm, history and export.

![Configuration](docs/images/06-configuration.png)

**Maintenance.** Quiesce and resume either node of a pair, and switch the pair over.

![Maintenance](docs/images/07-maintenance.png)

**Recordings.** The calls being recorded by SIPREC, with start and end of a recording.

![Recordings](docs/images/08-recordings.png)

**Call history.** One record per call, with filters, a detail panel and CSV export.

![Call history](docs/images/09-call-history.png)

**Upgrade.** The release running, what stands in the way, and staging, checking and installing a release ISO.

![Upgrade](docs/images/10-upgrade.png)

**Alerts and metrics channels.** Where alarms and metrics are sent (syslog, webhook, InfluxDB, OTLP, SNMPv3).

![Alerts and metrics channels](docs/images/11-alerts-channels.png)

**Single sign-on.** OpenID Connect and LDAP/Active Directory settings, with test buttons.

![Single sign-on](docs/images/12-sso.png)

</details>

## Metrics, built in

Nothing extra to install: the SBC measures itself and draws its own charts. **Metrics, then Dashboards** in the web interface shows five dashboards, **overview and health**, **calls and capacity**, **signalling and media relay**, **alarms** and **the HA pair**, as live charts with status tiles. Each chart has a legend, the lowest, highest and last value as text, a hover and keyboard cursor, a last-hour and a last-24-hour view, and light and dark themes.

- **Embedded:** the service samples its own metrics every 15 seconds into a small bounded memory (about 1 MB), so the page works on a bare install with no Prometheus and no Grafana. The history starts when the service starts. In a pair, each node keeps its own.
- **Pull:** `GET /v1/metrics` is a Prometheus endpoint, and the same five dashboards ship as Grafana JSON ([docs/grafana](docs/grafana)). If you run Grafana, set `monitoring.grafana_url` and the same tab can show it instead.
- **Push:** the same metrics go to OpenTelemetry (OTLP over HTTPS), InfluxDB 2, and alarms go to TLS syslog, a signed webhook and SNMPv3 traps or informs, each channel with its own queue and heartbeat.
- **What is measured:** calls up, refused calls by reason, signalling memory, media relay ports, trunk state and failover, TLS refusals, alarms by severity, license use, HA role, term and heartbeat paths, and the audit forwarding lag ([MONITORING.md](docs/MONITORING.md)).

## Sign in with OpenID Connect or LDAP

Two directory sign-ins are built in, side by side, and you can turn on either or both ([SSO.md](docs/SSO.md)):

- **OpenID Connect** (Keycloak and other providers): authorization code flow with PKCE, `state` and `nonce`, ID tokens checked (RS256 or ES256 only).
- **LDAP and Active Directory:** a service-account search, then a bind as the user, with LDAPS or StartTLS required so a password never crosses in clear.
- **Roles from the directory's groups:** a group maps to admin, operator, viewer or auditor, and nobody gets a role by default.
- **Safe by construction:** TLS is always verified (there is no switch to turn it off), secrets are named by file and never typed into the page or stored in the settings, the session token never appears in an address, failed sign-ins are audited without the typed name, and the local administrator always works, so a broken directory never locks you out.
- **Test buttons** on the Single sign-on page check the provider before you save. Not built: SAML, and group sync into the local user store.

## Highlights

- Prefix routing and ordered routing rules to UDP, TCP and TLS trunks, with failover, distribution, call admission control, parallel forking and number rules.
- Every call's media is anchored in RTPEngine, and the SBC refuses any body that would show an address other than its own. Topology hiding of internal addresses, SRTP and mutual TLS.
- An emergency class for 911 (licensed): exempt from flood limits, its own caps, a full trunk that lets a 911 call in over its limit without ending another call, and a guarantee that the NENA headers and bodies cross unchanged.
- LoST routing by location, NENA i3 logging, SIPREC recording to a recording server and an MSRP text relay for text-to-911 (all licensed).
- An active/standby pair on a floating address, with fencing (IPMI, Redfish or Proxmox), and replication of configuration, alarms, users, dialogs, call slots, media sessions and call history.
- A web GUI served by `osbc-api`, an AudioCodes-style CLI and a REST API with an OpenAPI document, over one transactional configuration with commit-confirm and rollback.
- **Single sign-on with both OpenID Connect and LDAP/Active Directory** ([details](#sign-in-with-openid-connect-or-ldap)), roles from groups, API tokens and a tamper-evident audit log.
- **Metrics built in** ([details](#metrics-built-in)): five live dashboards drawn by the SBC's own web interface with nothing else installed, a Prometheus endpoint, Grafana dashboards, and OTLP and InfluxDB push, plus an alarm engine with five kinds of delivery channel.
- Maintenance without surprises: quiesce, drain, switchover and a rolling upgrade from a mounted, signed ISO, with no internet-based upgrade.

## What works today

**Calls and media**
- **Call routing:** prefix routes (a table lookup, up to 7000 routes) to UDP, TCP or TLS trunks, topology-independent dialog handling, configurable ring
  and call timers ([CONFIG.md](docs/CONFIG.md)). Ordered `routing[]` rules by source (trunk or classification rule), number prefix or pattern, with up to 4 destinations tried in
  order, failover reasons, a no-progress timer and **parallel forking** (first 200 wins, the others are cancelled, first early media; emergency calls stay in order).
- **Classification and number rules:** `classification[]` rules admit or refuse a source by address, transport, listen address or verified certificate name; `number_rules[]` edit the called number
  before routing or per destination trunk (emergency calls are never edited).
- **Trunks:** alternate addresses with failover of the same call and a per-trunk distribution (`failover`, `round_robin`, `weighted`, `random`), OPTIONS keep-alive;
  per-trunk call admission control (`max_calls`, a reserve for emergency calls, a rate and burst limit); allowed codec lists; a redirect policy (a 3xx from a trunk is a 502 unless
  the trunk passes it). call transfer by `REFER` is refused unless a trunk
  is set to pass it ([REFER](docs/design/refer.md)); the other in-dialog methods stay refused on purpose.
- **Media anchoring:** RTPEngine relays every call's media; the SBC refuses any SDP (or other body) that would expose a media address other than its own,
  including ICE candidates, and fails closed ([the egress checker](docs/CONFIG.md#the-egress-checker-osbc-egressjs)). SDP inside a nested multipart (up to three levels) is anchored and every other byte is kept.
  A call that goes quiet is never released by the network ([EMERGENCY.md](docs/EMERGENCY.md)). Media realms per service link, and `osbc-reaper` releases relay sessions that no dialog holds any more.
- **Media security:** SRTP toward a trunk (`media_security` `off`, `optional` or `required`) and for the caller leg (keys only over TLS) ([CONFIG.md](docs/CONFIG.md)).
- **Topology hiding:** the optional `topology_hiding` section gives each side only the SBC's own address and keeps the real values on the SBC; internal addresses only, by decision ([TOPOLOGY.md](docs/TOPOLOGY.md)).
- **TLS:** a TLS listener, TLS trunks with the server certificate's name checked, mutual TLS, a protocol floor, and a refusal to install a configuration while a
  private key is unsafe ([CONFIG.md](docs/CONFIG.md)).
- **Source ACL and flood protection:** deny-by-default allow list, per-source and global INVITE limits with bans for unknown sources, 503 with Retry-After
  for trusted ones, and a budget on every log line a peer can cause ([CONFIG.md](docs/CONFIG.md#security-source-acl-and-flood-limits)).
- **Emergency class (licensed, `nena`):** an emergency INVITE from a configured trunk is exempt from the INVITE limits and has its own caps; it goes over a trunk's cap without ending another call
  (a call that rings first, newest first); and Call-Info, Geolocation, PIDF-LO, P-Asserted-Identity, History-Info, Resource-Priority and every body part cross unchanged ([EMERGENCY.md](docs/EMERGENCY.md)).
- **LoST routing (licensed, `lost` with `nena`):** an emergency INVITE carrying a location is routed to a trunk chosen by a LoST query (RFC 5222) to the
  agency's ECRF, through the `osbc-lost` sidecar, in a worker group of its own so a slow ECRF never delays media anchoring. A call that cannot be routed by location still connects by way of the default trunk,
  and the cause is counted and alarmed. A location by reference is fetched over HTTPS from allow-listed hosts. Proved against a LoST simulator and under load in the lab ([LOST.md](docs/LOST.md)).
- **NENA i3 logging (licensed):** LogEvents (CallStart, CallEnd, CallSignalingMessage, Route, LostQuery, LostResponse) go to two or more Logging Services over mutual TLS, signed with Ed448 or unsigned, through
  a durable on-disk spool that never blocks a call, with alarms. The emergency call and incident identifiers are made when a call lacks them ([I3-LOGGING.md](docs/I3-LOGGING.md)).
- **Network interface roles:** `interfaces[]` names the host's links (NIC, VLAN, bond) and their roles (management, service, HA); the SBC renders a firewall per role keyed on the interface a packet comes in on,
  configures the host's own network through NetworkManager with a way back when a change cuts the SBC off, and carries signaling on several service links, each with its own listener, sending address, media realm and routing table ([NETWORK.md](docs/NETWORK.md)).
- **Capture feed:** SIP (headers only unless asked) and RTCP statistics are copied to a HEP receiver over udp, tcp or tls, with a rate cap and alarms, without ever delaying a call ([CAPTURE.md](docs/CAPTURE.md)).

**High availability (licensed `ha`: an active/standby pair)** ([HA-REPLICATION.md](docs/HA-REPLICATION.md), [CONFIG.md](docs/CONFIG.md#ha-a-pair-of-sbcs-a-paid-feature))
- Our own service (`osbc-ha`) holds the floating virtual addresses (no keepalived). The failover decision uses two heartbeat paths and a gateway tie-break; a returning node is the standby and never takes the address back by itself.
- **Fencing** before a promotion, with three methods: IPMI through the BMC, Redfish, and Proxmox (power off the peer's VM). The peer's identity is checked first and the power state is confirmed; credentials never appear on a command line or in an export.
- **Replication** to the standby: the shared configuration (hash-acknowledged, audited, alarmed), the alarm state, the user accounts and tokens, Kamailio dialogs and call slots, RTPEngine media sessions, and call history records. The standby's configuration is read-only except its own node settings.
- A planned stop of the active node hands over gracefully without a fence. Live runs on a two-node lab: a call with media survives a power-off of the active node (a media stall of about 3 seconds) and a planned stop (under a second), a lost HA link, isolation of both nodes and a lost gateway ([TESTING.md](docs/TESTING.md)).
- **Maintenance:** quiesce either node (new calls refused, calls in progress go on, drained when the last one ends), take calls again, end the remaining calls with a typed confirmation, and a manual switchover of the pair. A quiesced standby stays quiesced ([MAINTENANCE.md](docs/MAINTENANCE.md)).
- **Rolling upgrade:** the standby first, then a hand-over, then the former active node, each from its own mounted ISO ([UPGRADE.md](docs/UPGRADE.md)).

**Management GUI and API** ([GUI.md](docs/GUI.md), [API.md](docs/API.md), [CLI.md](docs/CLI.md))
- **Web GUI**, served by `osbc-api` with the same access list as the API; no build step, no framework, nothing fetched from another site, a strict content policy checked by tests. Light, dark and automatic themes, a layout for narrow screens, a search box in the header,
  and the HA state of the node (active, standby, or single) on every page. A pair is reached through one management address, which always leads to the active node. Pages: Dashboard, Alarms, Metrics (a table and the five dashboards as built-in charts, with Grafana as an option),
  Configuration, Maintenance, Recordings, Call history, Upgrade, Alerts and metrics channels, Users and tokens, Single sign-on, Audit log and Account.
- **Configuration page:** a form generated from the configuration schema, drop-downs and check boxes that offer the configured trunks and classification rules, upload buttons for certificates, keys and credential files (written by a hardened root helper), review of the diff, commit with an automatic revert unless confirmed, history with rollback, and export and import.
  Fence settings show only the fields of the chosen method, with buttons that read the system GUID or UUID the pair needs.
- **REST API and CLI:** `osbc-api` is an HTTPS REST API (users, tokens, roles, status, audit, configuration, alarms, recordings, maintenance, call history, metrics) with an OpenAPI document, and `osbc-cli` is its command line client, with line editing, tab completion and a command tree generated from the OpenAPI document.
  The service runs unprivileged and a root helper applies changes ([OPERATIONS.md](docs/OPERATIONS.md)).
- **Configuration:** a validated JSON document rendered into Kamailio files and checked with the real `kamailio -c`; candidate, diff, commit, commit-confirm and rollback; export and import of a versioned document.

**Security**
- **Roles and users:** local users with a forced first-login password change and lockout, roles (admin, operator, viewer, auditor), API tokens, rate limits on the management plane, and a default-deny access list.
- **Single sign-on:** OpenID Connect and LDAP/Active Directory, with roles taken from the provider's groups; the local administrator always works. Secrets are named by file and never typed or stored in the settings ([SSO.md](docs/SSO.md)).
- **Audit log:** tamper-evident, chained, rotated, verifiable from the GUI, and forwarded to a collector as RFC 5424 over TLS.
- **Certificate revocation:** a TLS context with `crl_urls` has its lists fetched every 6 hours by `osbc-crl` (an unprivileged user, the only part with network access), checked again by root with no network and enforced by the signalling service, at the listener too.
  **OCSP** answers for pinned trunk certificates are fetched and enforced the same way. Alarms say when a list is missing, running out, ended or cannot be fetched ([ALARMS.md](docs/ALARMS.md#revocation-lists)).
- **Hardening:** every service runs unprivileged with a systemd sandbox, key files are checked before an install, and the clock-rollback defence guards the license.

**Alarms and monitoring** ([ALARMS.md](docs/ALARMS.md), [MONITORING.md](docs/MONITORING.md))
- A persistent alarm engine (a closed catalogue, acknowledgement by a named user, a 24-hour repeat of critical alarms) with alarms for the license, the clock, the signalling
  service, the media relay, TLS trunks, refused calls, certificates and revocation lists, disk space, logins and users, LoST, i3 logging, SIPREC, MSRP, call history and the HA pair.
- Delivery channels with a queue of their own and a severity floor each: TLS syslog, signed webhook, InfluxDB, OTLP (logs and metrics) and SNMPv3 (traps, or informs the receiver
  confirms; a MIB), plus a heartbeat to every channel so a silent SBC or a broken channel is noticed. They are set on the Alerts and metrics page.
- Prometheus metrics (`GET /v1/metrics`) and five prebuilt dashboards (overview and health, calls and capacity, signalling and media relay, alarms, the HA pair) that the Metrics page draws itself, or shows from your Grafana.
- The systemd journal can be shipped to an OpenTelemetry collector as OTLP logs over HTTPS (Elasticsearch/Kibana, Loki), an optional service ([MONITORING.md](docs/MONITORING.md#shipping-the-journal-opentelemetry-elasticsearchkibana-loki)).

**Recording and call history**
- **Call history (CDR):** one record for every call that reaches the SBC, answered or not (numbers, times, trunks, addresses, SIP status, end cause, emergency marker, recording flag). Records are kept with retention, searched and paged in the GUI and the API, exported as CSV
  and replicated to the other node of a pair; alarms say when the store is in trouble ([CDR.md](docs/CDR.md)). The records of calls carried over by a takeover are tested with two running Kamailios; some cases are still to be shown on the lab (see the open list).
- **SIPREC (licensed, `siprec`):** the SBC is a SIPREC client that sends a copy of a call's media, one stream per direction, with RFC 7865 metadata, to ordered recording servers (active-standby or parallel, over UDP or TLS). A recording starts from the API or the GUI, or by a rule (`record` on a trunk or a routing rule). Emergency calls fail open with an alarm ([SIPREC.md](docs/SIPREC.md)).
- **MSRP text relay (licensed):** text-to-911 and RCS over MSRP are relayed back to back by our own relay in Go, with MSRPS, revocation lists, file transfer under a policy, text on an audio call, alarms and metrics. Audio never depends on the text session ([MSRP.md](docs/MSRP.md)).

**Licensing**
- A free tier (5 concurrent calls, no time limit) for small businesses that do not run 911; signed offline licenses with entitlements (unlimited PSAP capacity, editions, perpetual licenses, HA pairs), a 90-day grace period, a clock-rollback defence
  and a call limit ([LICENSING.md](docs/LICENSING.md)). Every 911 feature, SIPREC and HA are paid features; a dialled emergency number from a trusted source is routed in every tier ([EMERGENCY.md](docs/EMERGENCY.md#a-call-to-911-is-always-routed)).

**Builds and tests**
- Unit tests for every package and a real-stack integration suite (`make integration`) that runs Kamailio and RTPEngine in containers, with mutation checks for the security-relevant scenarios; a lab run on two VMs with the real image under systemd ([TESTING.md](docs/TESTING.md)); a load generator ([LOADTEST.md](docs/LOADTEST.md)).
- A qcow2 appliance image is built ([packaging/appliance](packaging/appliance/README.md)). Every input of an image build (Go modules, the lint and vulnerability tools, base images) comes from the maintainer's own registry and is pinned by digest, and
  every pull request is checked with `govulncheck` for vulnerabilities its code can reach ([BUILD-INPUTS.md](docs/BUILD-INPUTS.md)). The public build keeps the public sources and says so.

## Not built yet

This is the open list in short; the [roadmap](docs/ROADMAP.md) has the detail, the blockers of a first release first.

- **Before a first release:** an emergency call can be lost at a planned switchover (seen once on the lab); keeping calls up over a restart (commit, rollback) is not yet tried on a lab pair ([KEEP-CALLS.md](docs/KEEP-CALLS.md));
  `main` still verifies licenses with the development key, so paid features cannot be licensed for production; the qcow2 disk cannot yet be upgraded; the RPMs are unsigned and the release and support keys are not in;
  the GPL source offer for a published image is not there; the installer has not been run on a physical server.
- **Transcoding** (G.711, G.722, Opus, G.729) is not built: it is not usable, whatever a license names.
- **HA:** the link between the nodes is not encrypted. Heartbeats and configuration sync are authenticated (users, sessions and call records also encrypted); the replication of dialogs and call slots has **no authentication of its own**
  and relies on the firewall and on a dedicated cable with no other host on it; media sessions are protected by a password that crosses in clear ([HA-REPLICATION.md](docs/HA-REPLICATION.md)).
  Still to run: a fence test against real hardware, TLS and SRTP calls through a failover, an acknowledged alarm kept across a failover.
- **Call history:** some cases still to be shown on the lab ([CDR.md](docs/CDR.md#what-the-lab-must-prove)); per-leg records, media statistics and SFTP or syslog sinks are later.
- **NENA i3:** location by reference through SIP and PRES SUBSCRIBE, HELD, the i3 event packages, and the LocationQuery, LocationResponse, MediaStart, MediaEnd and Versions log events. No conformance testing.
- **Not proven live:** MSRP text with a real client, LoST over TLS, `REFER` with a real phone, PBX or carrier.
- **SSO and fencing:** single sign-on is tested against Keycloak and Samba Active Directory, not a Microsoft domain controller; Redfish fencing has not been run against real hardware.
- **GUI:** a test in a real browser against a live service, and RTP statistics of a call that is up.
- **Media and calls:** the kernel forwarding module, digest authentication and a registrar, `handle` for redirects and transfers, a certificate reload that keeps established calls, WebRTC, clustering, synthetic 911 test calls, and the 6000-call capacity target (no load test against a booted SBC yet).
- **Documentation:** the User's Manual. The license server is a private product, not in this repository.

## Docs

- [Roadmap and milestone status](docs/ROADMAP.md)
- [Architecture](docs/ARCHITECTURE.md), [Topology hiding](docs/TOPOLOGY.md) and [System requirements](docs/SYSTEM-REQUIREMENTS.md)
- [AudioCodes parity matrix](docs/PARITY-MATRIX.md), the [gap analysis](docs/AUDIOCODES-GAP-ANALYSIS.md) and the [vendor gap analysis](docs/VENDOR-GAP-ANALYSIS.md)
- [public mirror plan](docs/PUBLIC-MIRROR.md), [source-code licensing options](docs/CODE-LICENSING.md), [license v2](docs/LICENSE-V2.md) and [fleet management](docs/FLEET-MANAGEMENT.md) designs
- [Licensing and free tier](docs/LICENSING.md)
- [Network interfaces and their roles](docs/NETWORK.md)
- [Configuration](docs/CONFIG.md), [Emergency calls](docs/EMERGENCY.md), [LoST routing](docs/LOST.md), [NENA i3 logging](docs/I3-LOGGING.md), [SIPREC recording](docs/SIPREC.md), [MSRP relay](docs/MSRP.md), [Capture feed](docs/CAPTURE.md)
- [Web interface](docs/GUI.md), [API](docs/API.md), [CLI](docs/CLI.md), [Single sign-on](docs/SSO.md), [Operations](docs/OPERATIONS.md), [Console of the SBC](docs/CONSOLE.md)
- [Installing an SBC from the ISO](docs/INSTALL.md)
- [High availability replication](docs/HA-REPLICATION.md), [Maintenance](docs/MAINTENANCE.md) and [Upgrading from a mounted ISO](docs/UPGRADE.md)
- [Call history (CDR)](docs/CDR.md)
- [How large a session description may be](docs/SDP-LIMITS.md)
- [Alarms](docs/ALARMS.md) (with the [SNMP MIB](docs/OSBC-ALARM-MIB.txt)) and [Monitoring](docs/MONITORING.md) (with the [Grafana dashboards](docs/grafana))
- [Testing](docs/TESTING.md), [Load testing](docs/LOADTEST.md), [Build inputs](docs/BUILD-INPUTS.md) and the [ticket summaries](docs/tickets/) of the work done, one per piece of work

## Contributing

Pull requests are welcome, and **the preferred place for them is the project's Gitea server: https://gogs.tftsr.com/sarman/tftsr-osbc**. The GitHub repository
(https://github.com/tftsr-llc/tftsr-osbc) is a mirror that also accepts pull requests, which the maintainer imports into the primary repository. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the CLA, the sign-off and how we work, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## Development

- `make test`: go test -race ./...
- `make lint`: go vet, gofmt, golangci-lint
- `make integration`: the real-stack suite (about 50 minutes; builds the images and needs Docker). The image build needs the build inputs: log in to the maintainer's registry, or use
  `make BUILD_INPUTS=public` for the public sources ([BUILD-INPUTS.md](docs/BUILD-INPUTS.md)).

Go 1.27.5, with Go modules taken from a vendor tree pinned by digest. Base OS for images: Rocky Linux 9 (RHEL build is an opt-in workflow).
Finished work is summarised in [docs/tickets/](docs/tickets/), one ticket summary per piece of work.

## License

OSBC is free software under the **GNU Affero General Public License, version 3 only** ([LICENSE](LICENSE), [NOTICE](NOTICE)),
including the 911 features. Contributions are accepted under a [Contributor License Agreement](CLA.md) (see
[CONTRIBUTING.md](CONTRIBUTING.md)), which also lets the project offer a commercial license. The names and logos are covered
by the [trademark policy](TRADEMARKS.md). OSBC runs Kamailio and RTPEngine as separate programs and ships them in its images:
see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for every component and its license. Paid features, support and
signed builds are described in [docs/LICENSING.md](docs/LICENSING.md); that is a service and entitlement matter, separate from
the source license.
