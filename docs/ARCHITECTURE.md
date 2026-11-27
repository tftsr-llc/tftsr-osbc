# Architecture

```
 GUI (React/TS) --+
 CLI (osbc-cli) --+--> API (Go, REST, OpenAPI) --> Config engine --> renders --> Kamailio, RTPEngine,
 3rd-party -------+          |                          |                        nftables, keepalived
                             +-- license package ------+  (session cap, feature gates)
```

- **Signaling**: Kamailio (lost, http_client, textops, sdpops, pike, secfilter, siprec, tls, dialog, htable, usrloc).
- **Media**: RTPEngine (kernel forwarding, SRTP, transcoding, recording).
- **Config engine**: single source of truth; validates, renders configs, performs validated reloads with rollback.
- **API**: the only entry point for GUI, CLI and automation, so all three always agree. RBAC and audit log.
- **Licensing**: shared Go package, see [LICENSING.md](LICENSING.md). The free tier is the built-in default.
- **Security**: nftables, Fail2Ban, SELinux enforcing, TLS everywhere, no secrets in the repo.
- **Images**: Rocky Linux 9 (RHEL optional). Separate license-server image.
- **Testing**: callgen (`tftsr-callgen`, deployed in k3s) drives SIP/RTP, NG911 data services and SIPREC.
