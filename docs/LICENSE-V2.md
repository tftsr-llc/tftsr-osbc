# License v2 (design, entitlements implemented)

**Implemented (2026-11-30, slice 1, `internal/license/v2.go`):** the v2 entitlements and their rules, `SignV2`, the states `support_ended`, `build_grace` and `build_not_covered`, `unlimited`, `host_ids` pairs, the editions `business`, `psap`, `evaluation` and `lab`, the build's major and release date, `osbc-license-sign sign2`, and the notices in the helper's journal, `osbc-license show` and the status. **The build's major and release date reach the binary only when the release pipeline sets them**: `docker build --build-arg OSBC_VERSION=1.2.3 --build-arg OSBC_RELEASE_DATE=2026-12-01 --build-arg OSBC_RELEASE=1` (a release build, `OSBC_RELEASE=1`, fails without both; the build then asks the built `osbc-api version` and fails unless it says them, because the linker ignores a `-X` it cannot place), and `make release-check VERSION=1.2.3 RELEASE_DATE=2026-12-01` (the hygiene check, the production-key check, and the same proof for a binary built with those values). A build from the source tree has neither: it is **not judged** against a perpetual license, and says so (`osbc-license show`, `osbc-api version`). **Not yet:** the key chain (issuer certificates, revocation list, `kid`, `issuer_chain`), the attestation record, the install-time check of the upgrade tool, the clock-rollback defence and the daily re-evaluation, enforcement of "sessions counted once for the active node" for an HA pair (no session limiter is wired into the runtime yet; a pair license gives each node the whole cap), the license server. Until the chain exists a v2 license is signed by the vendor key itself, so the rule "a perpetual license only from the root-controlled issuer" is met by there being only one issuer.

Status: design, written after the owner's pricing and licensing decisions of 2026-11-28 ([LICENSING.md](LICENSING.md); the prices
are the owner's and are not published in this repository). The v1 format and `internal/license` stay valid; v2 adds what the products
need. The verifier is public (AGPL-3.0-only) and holds public keys only; the license server that signs is a separate
private repository (`osbc-license-server`).

## What v1 cannot say

- "Unlimited positions and channels" for a PSAP (v1 needs a number of sessions of at least 5).
- A one-time purchase: perpetual use, **one year of updates and support**, patches and minor upgrades of the major
  version bought, not the next major.
- An edition for PSAPs, and the rural PSAP and non-profit offers with their evidence.
- A license issued by someone other than the root key holder (providers that resell, the delegated issuer).
- A paid feature on its own: HA, SIPREC, LoST routing and the 911 set are separate flags (they are in v1) but sold as
  add-ons to a base.

## Entitlements v2 (canonical JSON, signed as today)

| Field | Meaning |
|---|---|
| `v` | 2 (the verifier accepts 1 and 2; an older build refuses 2, the safe direction) |
| `id`, `kid` | license id; id of the issuing key that signed it |
| `edition` | closed set: `business` (capacity packs), `psap`, `evaluation` (30 days), `lab` (2 sessions, all features, for development and conformance testing only, at most one year, renewable on request, not for live 911 traffic); the free tier needs no file |
| `features` | `ha`, `siprec`, `lost`, `nena` (911 set), `transcoding`, `webrtc`, ... as today; a license lists its own (never merged in) |
| `limits.sessions` | a number, or `"unlimited"`; `limits.siprec_streams` likewise. Positions are not counted: a PSAP price is unlimited positions |
| `host_id` | normalised host id or `*` (not for evaluation); a pair license lists two (`host_ids`), sessions counted once for the active node |
| `issued_at`, `expires` | subscriptions: `expires` set, then the 90-day grace period; perpetual licenses: no `expires` |
| `perpetual` | true for one-time purchases |
| `major` | for **perpetual licenses only**: the major version (the X in X.Y.Z) the license covers; subscriptions are not tied to a major. A build of a higher major does not use this license (it is a new product to buy); minors and patches of that major are covered |
| `updates_until` | for perpetual licenses: the end of included support and updates (purchase plus 1 year, extended by a support contract). Builds released after this date (the build carries its release date) do not honour the license's paid features; earlier builds keep working |
| `attestation` | optional evidence record for a discount: `{kind: rural_psap or nonprofit, county_fips, population, source, verified_on}` (the license server keeps the evidence; the file carries only what an auditor needs) |
| `issuer_chain` | the issuing key's certificate (see below) |

Rules: a license with `host_id` `*` can be neither perpetual nor `unlimited`; a perpetual license can only be issued by the root-controlled issuer; a `lab` license is bound to one host, never perpetual, never `*`, at most a year, and gets no grace period; a license issued by a sub-issuer carries an `expires` no later than its certificate's `not_after`.

Rules carried over from v1 and the review rounds: canonical encoding, unknown fields refused, closed sets for editions and
features, evaluation at most 30 days and never perpetual and bound to one host, a grace period only for expired
subscriptions (not evaluation, not perpetual); the one grace a perpetual license has is `build_grace`, for a build outside its period (below).

**States** (`license.Evaluate` extended): `active`; `grace` (expired subscription, 90 days, fully working, loud notices); `expired` (free tier); `build_grace` (a perpetual license on a build outside its period: fully working until 90 days after that build's release date, loud notices) and `build_not_covered` (the end of that grace: the license is valid, the free tier applies, the notice says to install a covered build);
`support_ended` (a perpetual license whose `updates_until` has passed: **a running install never loses a feature because of it**. The check is made when a newer build is *installed* (the ISO upgrade tool refuses a build released after `updates_until` unless a support contract is on file, and says why); builds already installed keep working).

## Key chain (delegated issuing)

- The **root key** is offline (HSM or air-gapped). The binary embeds the current and next root public keys (a key ring with ids).
- The root signs **issuer certificates**: `{kid, issuer public key, tenant name, not_before, not_after, max_licenses (quota), allowed editions
  and features, may_sub_issue: false}`. The hosted license service holds the main issuer key; a provider running its own licence server
  gets an issuer certificate of its own with a quota and an expiry (the "sub-issuer" of the license-server product; 5 are included in each tier).
- A license carries its issuer certificate; the verifier checks root -> issuer -> license and the certificate's allowed set (the quota is enforced by the root service when it renews the issuer, not by the verifier), so an issuer cannot mint what it was not granted.
- **Revocation:** a signed revocation list (key ids and license ids) ships in updates and on update media; short certificate lifetimes limit the
  window. Rotating the root: ship the next key in a release before it is needed.
- Test keys only in the repository; CI fails if a production key id or private key appears.

## What the code needs (separate, test-first PRs)

1. v2 entitlements and `Evaluate` states (`unlimited`, `perpetual`, `major`, `updates_until`), with the build date and major compiled in.
2. The key ring and issuer certificates in the verifier; revocation list; fuzz targets for the chain.
3. Editions `psap` and `business`; the `rural` and `nonprofit` attestation record.
4. The notices (alarm, banners, status field) from LICENSING.md; a daily re-evaluation (the publisher runs every five minutes); the clock-rollback defence is done (2026-12-01, see [LICENSING.md](LICENSING.md#clock-rollback)).
5. The license server (private repo): issuing, the hosted service, the fleet-management side ([FLEET-MANAGEMENT.md](FLEET-MANAGEMENT.md)).

## How slice 1 reads a v2 license

- The signature domain is `TFTSR-OSBC-LICENSE-v2` (v1 keeps `...-v1`), so a v1 verifier never reads a v2 file and a v1 payload never passes as v2; `Evaluate` tries both and reads the one that verifies. `Verify` stays the v1 call.
- `limits.sessions` and `limits.siprec_streams` are a whole number of at most a million, or exactly `"unlimited"` (psap only, and never for `host_id` `*`). An unlimited license has `MaxSessions` of `license.UnlimitedSessions` (2^30), so a limiter never refuses a call, and `Unlimited` set for display.
- A perpetual license names `major` (at least 1) and `updates_until`; a subscription has neither. A **build outside the period** (a major higher than the license covers, or released after `updates_until`) keeps every feature for 90 days after the **build's release date** (`build_grace`; reinstalling never restarts it), then the free tier with the state `build_not_covered` (the license is still valid and the notice says so and names `updates_until`: the cure is a covered build, not a renewal); a build with no release date has no such period. Inside the period, after `updates_until`, the state is `support_ended` and nothing stops. A development build (no version, no date) is not judged; a build whose version or release date is malformed makes `Evaluate` fail for a **perpetual** v2 license (the host falls to the free tier and the journal says why), never pass; licenses that do not depend on the build (v1, v2 subscriptions) are not touched by it. An absent `limits.siprec_streams` means the license carries no stream allowance; nothing enforces the number yet.
- Evaluation: at most 30 days, one host, never perpetual, no grace, and never more than 5 calls at once, whatever `limits.sessions` says (owner decision, 2026-12-24; the SBC holds it to 5, and the license server should not issue more). Lab: two sessions, every feature, one host, at most a year, never perpetual, no grace. The v1 edition `enterprise` stays valid for v1 files only.

## Open questions

- Does `updates_until` also stop **patch** builds for security fixes? (Proposed: a build is judged by its release date; security patch builds follow
  the same rule, so a lapsed support contract means no new signed builds, while the source patch stays public under the AGPL.)
- How the host id is derived (roadmap: several hashed sources) and what an HA pair does at takeover.

## Security rules for the chain (from the review of 2026-11-28)

- **Perpetual licenses only from the root-controlled issuer.** A sub-issuer's licenses expire, no later than the issuer certificate's `not_after`; otherwise
  an expired or compromised sub-issuer could backdate (`issued_at` is the issuer's own claim) and mint perpetual licenses forever.
- **`kid` is the SHA-256 of the issuer's public key**, so an id cannot be reused for another key.
- **Revocation list:** signed by the root key, with a monotonic `sequence`; the verifier remembers the highest sequence it has seen and rejects a lower
  one (no rollback). Air-gapped and lapsed sites receive it with the next installed media; licenses of a revoked issuer stay valid until their `expires`
  at the latest, so a subscription is limited in time by design.
- **Quotas** are not checked by the verifier (line above notwithstanding): the issuer reports them to the root service (its certificate lists `max_licenses`) and the root stops renewing
  an issuer that exceeded it. The design does not pretend a verifier can count licenses.
- **A distinct domain-separation prefix for every signed object:** license, issuer certificate, revocation list, configuration bundle (so a signature made
  for one can never verify as another).
- **Out-of-period builds never silently drop 911 features.** If a build outside the license's period (released after `updates_until`, or a higher major) is *installed fresh* (for example a disaster-recovery rebuild
  after support lapsed) and the existing license file is loaded, the build does not go quietly to the free tier: it keeps honouring the license for a **90-day grace period** that ends **90 days after that build's release date** (not after the install, so reinstalling never restarts it; an upgrade from an eligible build to an
  ineligible one is refused by the upgrade tool instead of entering this grace), with a critical alarm and banner that name the problem and the last eligible build, and the license server's portal offers that eligible ISO for download. After the 90 days the free tier applies, like an expired subscription.
- **No runtime downgrade of 911 features.** An older build that cannot read a v2 file is never offered one: the license server issues a v1 file for a host
  that reports an older build, and keeps issuing v1 beside v2 during the migration. Whether a lapsed perpetual 911 customer still receives signed
  *security* patches (the source patch is public under the AGPL; the question is the signed build) is an **open owner decision**: the paid terms say patches
  are covered for the first year only, and a life-safety product may need an exception.
- **Editions:** v1 `enterprise` is read as `business`; the closed set in v2 is `business`, `psap`, `evaluation`, `lab`.
