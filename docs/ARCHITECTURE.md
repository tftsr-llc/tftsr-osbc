# Architecture

```
 GUI (React/TS) --+
 CLI (osbc-cli) --+--> API (Go, REST, OpenAPI) --> Config engine --> renders --> Kamailio, RTPEngine,
 3rd-party -------+          |                          |                        nftables, keepalived
                             +-- license package ------+  (session cap, feature gates)
```

- **Signaling**: Kamailio 6.1 (in use today: tm, rr, dialog, htable, textops, rtpengine; planned: lost, http_client, pike, secfilter, tls, usrloc). Kamailio has **no SIPREC module**, so the recording-client (SRC) role is built by us in M2: see [PARITY-MATRIX.md](PARITY-MATRIX.md).
- **Media**: RTPEngine (kernel forwarding, SRTP, transcoding, recording).
- **Config engine**: single source of truth; validates, renders configs, performs validated reloads with rollback.
- **API**: the only entry point for GUI, CLI and automation, so all three always agree. RBAC and audit log.
- **Licensing**: shared Go package, see [LICENSING.md](LICENSING.md). The free tier is the built-in default.
- **Security**: nftables, Fail2Ban, SELinux enforcing, TLS everywhere, no secrets in the repo.
- **Images**: Rocky Linux 9 (RHEL optional). Separate license-server image.
- **Observability**: Prometheus metrics, InfluxDB, OTLP (alarm events and metrics), syslog, the forwarded audit log, and the journal shipped as OTLP logs by `osbc-logfwd` (an unprivileged service in the group `systemd-journal`, inert without `/etc/osbc-logfwd/logship.json`); see [MONITORING.md](MONITORING.md).
- **Testing**: callgen (`tftsr-callgen`, deployed in k3s) drives SIP/RTP, NG911 data services and SIPREC.

## Network interfaces and upgrades

- **NIC roles**: one management NIC (internal network only; GUI, API, CLI, SSH), one or more service NICs (typically 1 to 4: SIP, media and the other SBC tasks, together or apart), and, when HA is enabled, one HA NIC on an isolated network for heartbeats and configuration/registration/dialog sync. Each link may be an interface, a VLAN or a bond. The management NIC and every service NIC have their own VRRP address; the HA NIC has none. No service listens on the wrong role's NIC; nftables enforces it per NIC. Design and the model: [NETWORK.md](NETWORK.md); the rest is planned, see the NIC roles item in [ROADMAP.md](ROADMAP.md).
- **Upgrades**: only from a mounted OSBC ISO (no internet access, no software repository on the network). The ISO is signed, the tool verifies it against a key already on the host, and a failed upgrade rolls back. Planned: see the in-place upgrade item in [ROADMAP.md](ROADMAP.md).
