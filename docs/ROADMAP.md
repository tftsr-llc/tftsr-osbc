# Roadmap

Status key: [ ] not started, [~] in progress, [x] done. Update this file in every PR.

## M1 Foundation [~]

- [x] Repo `tftsr-osbc` created on gogs.tftsr.com
- [x] License package: free tier (5 concurrent calls, no time limit), signed offline licenses (TDD)
- [~] Docs skeleton (this directory)
- [~] CI (lint + test) in Gitea Actions on the self-hosted runner
- [ ] Extract TFTSR theme/logo from `tftsr-infra/TFTSR-Branding` into a shared package
- [x] Callgen client (`internal/callgen`) and smoke tests (`test/smoke`), see [TESTING.md](TESTING.md)
- [ ] Prove two-way RTP smoke test end to end once the SBC baseline exists (needs two callgen instances in k3s)
- [ ] Kamailio + RTPEngine baseline (Rocky 9 packages/containers)
- [ ] Config engine and API v1 (trunks, routes, manipulation); OpenAPI spec
- [ ] CLI core (`osbc-cli`)
- [ ] Callgen smoke test: register, call, media

### License hardening follow-ups (from security review)

- [ ] Clock-rollback defence: persist highest-seen time (HMAC'd state) and reject backwards jumps; re-check expiry periodically (needs the config engine's state store)
- [ ] Compile the license public key into the binary (never load from config); dedicated license signing key
- [ ] Host ID derivation from several hashed sources; callers must pass `NormalizeHostID` output
- [ ] Bound license-file reads with `io.LimitReader`; log verify errors locally only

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
