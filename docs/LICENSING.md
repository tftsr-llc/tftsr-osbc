# Licensing

Modeled on AudioCodes (capacity and feature keys), with a free tier.

**Who each tier is for.** Community is the free tier, marketed to small businesses and other customers that do not run 911 service: basic call delivery. Enterprise is for 911 and for enterprise customers that need more than basic call delivery. **Every 911 feature is paid: there are no emergency or 911 features in the free tier** (owner decision, 2026-11-28).

| Tier | Sessions | Time limit | Features |
|------|----------|------------|----------|
| Community (no license) | 5 concurrent | none | basic call delivery: trunks, prefix routing, the source ACL and flood limits, TLS/SRTP, GUI, CLI, API, configuration export/import, upgrades. **No 911 features.** |
| Evaluation | per file | 30 days, once per host | all |
| Business / PSAP (licensed; `enterprise` in v1 files) | per file | perpetual or subscription | **HA (active/standby pair), SIPREC recording, LoST routing** and every 911 feature (the `nena` set below), transcoding, clustering, WebRTC, more sessions |

**What counts as a 911 feature (paid, flag `nena` unless it has its own flag):** the emergency class (marker detection, exemption from the caps, never banned), preemption, call admission control with reserved capacity for emergency traffic, LoST routing (`lost`), SIPREC (`siprec`), HA (`ha`), mutual TLS with the i3 PKI, the NENA i3 event packages and LogEvents, the MSRP text relay, the synthetic 911 test calls, and multi-address trunks with keep-alive and failover as sold for PSAP use. Each paid feature is its own flag in the license file, so they can be bought separately. Plain proxy behaviour is not a feature and is not gated: the SBC does not rewrite headers and bodies it does not own, so Call-Info, Geolocation and PIDF-LO pass through in every tier, but the free tier makes no 911 promise and has no 911 support commitment.

**Expired licenses: a 90-day grace period, with loud notice.** An expired Enterprise license keeps working in full for 90 days (`license.GracePeriod`), so a lapsed renewal cannot end 911 service by itself. During the whole grace period the SBC must say, in every place an operator or monitoring system looks, that the license is expired and the system is not operating under a valid license:

- a critical alarm that stays active until the license is renewed, with the date the grace period ends, repeated to every alarm destination (webhook, SNMP trap, syslog, OTLP) when it is raised and every 24 hours;
- a banner on the GUI (every page), the CLI (at login and in the prompt) and the REST status (`license.state = "grace"`, `expired_at`, `grace_ends_at`), and a `show license` line;
- earlier warnings before expiry at 60, 30, 14, 7 and 1 days;
- an audit log entry for each notice and a line in the daily status report.

When the grace period ends the host falls back to the free tier: 911 features and Enterprise capacity switch off, an alarm says so, and the same notices continue. **The edition is a closed set, matched exactly: `enterprise` or `evaluation` in v1 files (the code today); v2 files use `business`, `psap`, `evaluation` and `lab` and a v1 `enterprise` file is read as `business`.** Prices and terms: [PRICING.md](PRICING.md). Anything else is refused when the license is issued, so a typo can never become an Enterprise-class license. **Evaluation licenses get no grace period**: 30 days at most, never perpetual, bound to one host (the signer refuses a host-unbound trial); "once per host" (no back-to-back trials) can only be enforced by the license server, which must keep a record of the hosts that had one. A server should compute `expires = issued_at + 30 days` from one timestamp. The code decides state from the clock it is given, so the caller must re-evaluate at least daily and at the expiry and grace-end times, and the clock-rollback defence (a roadmap item: persist the highest time seen, alarm on a backward step) is a requirement for the caller; until it exists, rolling the clock back extends a license. The text of the notices is part of the User's Manual.

**Consequence of "no 911 in the free tier" (owner decision):** a host that is on the free tier, or past its grace period, enforces the 5-session cap with no emergency exemption, so a 911 call can be refused for capacity there. The notices above are how an operator learns about it in time. **Migration:** older Enterprise licenses that do not list `nena` lose the 911 flag; the license server must re-issue them with `nena` before any build that gates 911 features ships.

License file format: `base64url(JSON)`, a dot, then `base64url(Ed25519 signature)`. It is verified offline against an
embedded public key and optionally bound to a host ID. A separate license-server image issues and renews files.
Implementation: `internal/license`. Air-gapped (ESInet) deployments never need to reach a server.

## Source code license

The source code of OSBC is **AGPL-3.0-only**, with a CLA, and stays fully open source, including the 911 features (owner decision, 2026-11-28; no outside counsel, by the owner's decision). The license check in this document is a compliance feature, not copy protection: a build without it is allowed by the AGPL (and must then publish its changes if run as a service, and cannot use the name). What a subscription buys is support, signed official builds and updates, certification evidence and a valid license key. The license server is a separate private repository and is not part of this one. See [CODE-LICENSING.md](CODE-LICENSING.md) for the options considered, [../THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md) for the bill of materials and [../TRADEMARKS.md](../TRADEMARKS.md).
