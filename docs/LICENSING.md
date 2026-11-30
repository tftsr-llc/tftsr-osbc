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

## Installing and reading a license on the SBC

The license file is `/etc/osbc-license/license.lic` (signed, not secret; write it as root, mode 0644). The vendor public key is compiled into
the binaries (`internal/license/vendor.pub`, 64 hexadecimal digits; **the file in the repository is a development key, replace it with the
production license server's public key before a release**: no code changes). `osbc-license host-id` (as root: the DMI uuid is readable by root only, and the id must be the one the services use) prints the host ID to give
the license server: a hash of `/etc/machine-id` and, where the machine has a DMI product uuid, that uuid, so neither is exposed. An uuid that
exists and cannot be read is an error, never left out. The image carries an empty `/etc/machine-id` (systemd makes one at the first boot), or every SBC
built from it would be the same host; a copy of an installed disk to another virtual machine has another DMI uuid. `osbc-license show` verifies the file and prints the state, edition, sessions, features
and dates (and the expiry notice in grace); an ordinary user sees the published state. The file and its directory must belong to root and not be
writable by others, or the file is refused. `osbc-license publish` (root; `osbc-license-publish.service`, run at boot, when the file changes and
hourly) writes the state to `/run/osbc-license/status.json` for the management service, which cannot work out the host id itself; a state not
refreshed for two hours is shown as `unknown`. `make release-check VERSION=X.Y.Z RELEASE_DATE=YYYY-MM-DD` fails while `vendor.pub` is the development key, and unless a binary built with that version and release date says so: run it in the release pipeline. The image build takes the same values as `OSBC_VERSION`, `OSBC_RELEASE_DATE` and `OSBC_RELEASE=1`, which a release build must set exactly to `1`; a release date in the future fails the build (`osbc-api version`), and the date of a release is the day it was released: a past date that is a typo cannot be told from a rebuild of an old release, so the pipeline must take it from the release tag. Every commit reads the file afresh (the root helper renders with what the license allows: a
configuration that uses a paid feature the license does not carry is refused with 402 `not_licensed`), so a new license takes effect at the
next commit; a refused file (another issuer, another host, a bad signature) is the free tier, with the reason in the journal
(`journalctl -u osbc-apply`). `GET /v1/status` shows `license` (`state` free, active, grace, expired, support_ended, build_grace, build_not_covered or unknown, `edition`, `max_sessions` (0 with `unlimited`), `updates_until`, dates and,
while expired, a `notice`). Not done yet: the alarms, banners and the clock-rollback defence listed above; the license server; enforcing
the session cap at run time in the signalling path.

Development licenses are signed with `osbc-license-sign` (not in the image; the seed file stays on the developer's machine, mode 0600).

## Source code license

The source code of OSBC is **AGPL-3.0-only**, with a CLA, and stays fully open source, including the 911 features (owner decision, 2026-11-28; no outside counsel, by the owner's decision). The license check in this document is a compliance feature, not copy protection: a build without it is allowed by the AGPL (and must then publish its changes if run as a service, and cannot use the name). What a subscription buys is support, signed official builds and updates, certification evidence and a valid license key. The license server is a separate private repository and is not part of this one. See [CODE-LICENSING.md](CODE-LICENSING.md) for the options considered, [../THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md) for the bill of materials and [../TRADEMARKS.md](../TRADEMARKS.md).

**v2 states** ([LICENSE-V2.md](LICENSE-V2.md)): `build_not_covered` (the end of `build_grace`: the license is valid but this build is outside its period, the free tier applies, and the notice says to install a covered build, not to renew), `support_ended` (a perpetual license whose included updates have ended: every feature keeps working; the notice says so) and `build_grace` (a perpetual license on a build outside its period: every feature for 90 days after the build's release date, then the free tier; a loud notice names the problem). The notices are in the journal of the helper, in `osbc-license show` and in the status (`license.notice`).
