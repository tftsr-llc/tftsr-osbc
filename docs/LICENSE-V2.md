# License v2 (design)

Status: design, written after the owner's pricing and licensing decisions of 2026-11-28 ([LICENSING.md](LICENSING.md),
[PRICING.md](PRICING.md)). The v1 format and `internal/license` stay valid; v2 adds what the products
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
subscriptions (not evaluation, not perpetual).

**States** (`license.Evaluate` extended): `active`; `grace` (expired subscription, 90 days, fully working, loud notices); `expired` (free tier);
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
4. The notices (alarm, banners, status field) from LICENSING.md; a daily re-evaluation; the clock-rollback defence.
5. The license server (private repo): issuing, the hosted service, the fleet-management side ([FLEET-MANAGEMENT.md](FLEET-MANAGEMENT.md)).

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
