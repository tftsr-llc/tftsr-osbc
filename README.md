# OSBC: Opensource Session Border Controller

OSBC (this repository, `tftsr-osbc`) is a TFTSR open-source virtual SBC: an AudioCodes Mediant VE-class session
border controller built on Kamailio and RTPEngine, with a full NENA i3 Border Control Function (BCF) and standard
enterprise SBC features. It is meant for mission-critical sites such as 911 call centres.

Deliverables: bare-metal ISO, qcow2 VM image, web GUI, AudioCodes-style CLI, documented REST API, offline-signed
licensing with a separate license-server image, and active/standby HA.

Status (2026-12-11): **M1 Foundation is largely built; the management plane, licensing, alarms, the network interface roles, log shipping and retention, the NENA preservation
guarantee, preemption of regular calls at a trunk cap (first slice) and active/standby HA (floating addresses, fencing, replication of configuration, alarm state, dialogs, call slots and media sessions, first live runs on a two-node lab) are built, and so are LoST routing by location (licensed) and the first parts of NENA i3 logging; the GUI and the rest of the NENA i3 services are still ahead.** The roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)) says, item by item, what is done and what is open.

## What works today

**Calls and media**
- **Call routing:** prefix routes (a table lookup, up to 7000 routes) to UDP, TCP or TLS trunks, topology-independent dialog handling, configurable ring
  and call timers ([CONFIG.md](docs/CONFIG.md)).
- **Trunks:** alternate addresses with failover of the same call and a per-trunk distribution (`failover`, `round_robin`, `weighted`, `random`);
  per-trunk call admission control (`max_calls`, a reserve for emergency calls, a rate and burst limit); a redirect policy (a 3xx from a trunk is a 502 unless
  the trunk passes it).
- **Media anchoring:** RTPEngine relays every call's media; the SBC refuses any SDP (or other body) that would expose a media address other than its own,
  including ICE candidates, and fails closed ([the egress checker](docs/CONFIG.md#the-egress-checker-osbc-egressjs)). SRTP toward a trunk
  (`media_security`). SDP inside a nested multipart (up to three levels) is anchored and every other byte is kept; MSRP is refused until it is supported. A call that goes quiet is never released by the network
  ([EMERGENCY.md](docs/EMERGENCY.md)).
- **TLS:** a TLS listener, TLS trunks with the server certificate's name checked, mutual TLS, a protocol floor, and a refusal to install a configuration while a
  private key is unsafe ([CONFIG.md](docs/CONFIG.md)).
- **Source ACL and flood protection:** deny-by-default allow list, per-source and global INVITE limits with bans for unknown sources, 503 with Retry-After
  for trusted ones, and a budget on every log line a peer can cause ([CONFIG.md](docs/CONFIG.md#security-source-acl-and-flood-limits)).
- **Network interface roles:** `interfaces[]` names the host's links (NIC, VLAN, bond) and their roles (management, service, HA); the listener and the media addresses must be on
  the links that may carry them, and the SBC renders a firewall per role keyed on the interface a packet comes in on, so a scan of each link finds only that role's ports; and the host's own network (bonds, VLANs, addresses, gateways, MTU) is configured from the model through
  NetworkManager, with a way back when a change cuts the SBC off; several service links carry signaling (a listener on each address, a sending address and a media realm per trunk, a routing table per link) ([NETWORK.md](docs/NETWORK.md)).
- **High availability (active/standby pair, licensed):** the `ha` section, the failover decision with two heartbeat paths and a gateway tie-break, BMC fencing, the floating virtual addresses held by our own service (`osbc-ha`), graceful hand-over on a planned stop, replication of the shared configuration to the read-only standby (hash-acknowledged, audited, alarmed) and of the alarm state (acknowledgements and alarm numbers). Calls, media sessions and the live two-node tests are still open ([HA-REPLICATION.md](docs/HA-REPLICATION.md), [CONFIG.md](docs/CONFIG.md#ha-a-pair-of-sbcs-a-paid-feature)).
- **Media relay hygiene:** `osbc-reaper` releases relay sessions that no dialog holds any more (what a restart of the signalling service leaves), and alarms say when 70% and 90% of the relay's ports are in use ([CONFIG.md](docs/CONFIG.md#the-relay-session-reaper-osbc-reaper)).
- **LoST routing (licensed, `lost` with `nena`):** an emergency INVITE carrying a location is routed to a trunk chosen by a LoST query (RFC 5222) to the
  agency's ECRF, through the `osbc-lost` sidecar that only the signalling service may ask. It runs in its own worker group so a slow ECRF never delays media anchoring.
  A call that cannot be routed by location (no answer, an unknown or unmapped answer, the workers busy) still connects, by way of the default trunk, and the cause is
  counted and alarmed (`lost.unreachable`, `lost.default_routing`, `lost.unmapped_uri`); the call and incident IDs go to the ECRF. Proved against a LoST simulator
  and under load on a lab machine; the hardware capacity, HTTPS with mutual TLS and LoST redirects are not yet verified ([LOST.md](docs/LOST.md)).
- **NENA i3 logging (licensed, in progress):** the `i3_logging` configuration (two or more Logging Services, mutual TLS, a signing key), its validation and license gate, the
  LogEvent builders with Ed448 or unsigned JWS signing, a Logging Service client, and a durable on-disk spool and sender that never block a call and shed SIP-message
  events before location, LoST and route events are built and tested. Kamailio makes the emergency call and incident identifiers a call lacks and the LoST query carries them. **No event is logged yet**: the section renders but sends nothing until the SIP capture and the call, LoST, location, route and
  media events are wired in ([I3-LOGGING.md](docs/I3-LOGGING.md)).
- **Emergency class (licensed, `nena`):** an emergency INVITE from a configured trunk is exempt from the INVITE limits and has its own caps ([EMERGENCY.md](docs/EMERGENCY.md)).

**Management**
- **`osbc-api` and `osbc-cli`:** an HTTPS REST API (users, tokens, roles, status, audit, configuration) and its command line client, with line editing and tab completion
  ([API.md](docs/API.md), [CLI.md](docs/CLI.md)). The service runs unprivileged and a root helper applies changes ([OPERATIONS.md](docs/OPERATIONS.md)).
- **Configuration:** a validated JSON document rendered into Kamailio files and checked with the real `kamailio -c`; candidate, diff, commit, commit-confirm and rollback;
  export and import of a versioned document (`osbc-render` installs the files atomically).
- **Audit log:** tamper-evident, chained, rotated, and forwarded to a collector as RFC 5424 over TLS.
- **System logs:** the systemd journal can be shipped to an OpenTelemetry collector as OTLP logs over HTTPS (Elasticsearch/Kibana, Loki), an optional service that does nothing until it is configured ([MONITORING.md](docs/MONITORING.md#shipping-the-journal-opentelemetry-elasticsearchkibana-loki)).
- **Licensing:** a free tier (5 concurrent calls), signed offline licenses with entitlements (unlimited PSAP capacity, editions, perpetual licenses, HA pairs), a grace
  period, a clock-rollback defence ([LICENSING.md](docs/LICENSING.md)).

**Certificate revocation:** a TLS context with `crl_urls` has its lists fetched every 6 hours by `osbc-crl` (an unprivileged user, the only part with network access), checked again by root with no network against the context's authorities, and enforced by the signalling service; alarms say when a list is missing, running out, ended or cannot be fetched, and the running configuration is applied again when a list is installed or ends ([ALARMS.md](docs/ALARMS.md#revocation-lists)).

**Alarms and monitoring** ([ALARMS.md](docs/ALARMS.md), [MONITORING.md](docs/MONITORING.md))
- A persistent alarm engine (a closed catalogue, acknowledgement by a named user, a 24-hour repeat of critical alarms) with alarms for the license, the clock, the signalling
  service, the media relay, TLS trunks, refused calls, certificates and revocation lists, disk space, logins and users, and the HA pair.
- Delivery channels with a queue of their own and a severity floor each: TLS syslog, signed webhook, InfluxDB, OTLP (logs and metrics) and SNMPv3 (traps, or informs the receiver
  confirms; a MIB), plus a heartbeat to every channel so a silent SBC or a broken channel is noticed.
- Prometheus metrics (`GET /v1/metrics`) and an importable Grafana dashboard.

**Tests:** unit tests for every package and a real-stack integration suite (`make integration`) that runs Kamailio and RTPEngine in containers, with mutation checks for the
security-relevant scenarios.

A capture feed copies SIP (headers only unless asked) and RTCP statistics to a HEP receiver over udp, tcp or tls, without ever delaying a call (see [docs/CAPTURE.md](docs/CAPTURE.md)).

**Builds:** every input of an image build (Go modules, the lint and vulnerability tools, base images) comes from the maintainer's own registry and is pinned by digest, and
every pull request is checked with `govulncheck` for vulnerabilities its code can reach ([BUILD-INPUTS.md](docs/BUILD-INPUTS.md)). The public build keeps the public sources and says so.

Not built yet (see the roadmap): the rest of the NENA i3 services (the i3 logging events, location by reference through HELD and SIP SUBSCRIBE, SIPREC), the web GUI, the rest of active/standby HA (the encrypted HA link, the live fence test against a real BMC, TLS and SRTP calls through a failover; see the roadmap),
the in-place upgrade from a mounted ISO, the ISO image (the qcow2 appliance is built), topology hiding (not implemented: internal addresses show in Via, Record-Route and Contact; planned to hide internal addresses only, see the roadmap), OCSP, and the MSRP relay.

## Docs

- [Roadmap and milestone status](docs/ROADMAP.md)
- [Architecture](docs/ARCHITECTURE.md)
- [AudioCodes parity matrix](docs/PARITY-MATRIX.md) and the [gap analysis](docs/AUDIOCODES-GAP-ANALYSIS.md)
- [public mirror plan](docs/PUBLIC-MIRROR.md), [source-code licensing options](docs/CODE-LICENSING.md), [license v2](docs/LICENSE-V2.md) and [fleet management](docs/FLEET-MANAGEMENT.md) designs
- [Licensing and free tier](docs/LICENSING.md)
- [Network interfaces and their roles](docs/NETWORK.md) (the model, the firewall, the host network, the service links and the HA link's heartbeat and replication ports are built; the encrypted HA link is open)
- [Configuration](docs/CONFIG.md), [Emergency calls](docs/EMERGENCY.md), [LoST routing](docs/LOST.md), [NENA i3 logging](docs/I3-LOGGING.md), [API](docs/API.md), [CLI](docs/CLI.md), [Operations](docs/OPERATIONS.md)
- [Alarms](docs/ALARMS.md) (with the [SNMP MIB](docs/OSBC-ALARM-MIB.txt)) and [Monitoring](docs/MONITORING.md)
- [Testing](docs/TESTING.md), [Build inputs](docs/BUILD-INPUTS.md) and the [ticket summaries](docs/tickets/) of the work done, one per piece of work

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
