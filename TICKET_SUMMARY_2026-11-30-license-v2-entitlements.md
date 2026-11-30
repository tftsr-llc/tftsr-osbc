# OSBC: license v2, the entitlements

## Description
License v1 could not say "unlimited sessions" for a PSAP, a one-time purchase with a year of updates, an HA pair on one file, or the editions the products need. This is the entitlements part of the design in docs/LICENSE-V2.md; the key chain, revocation and the license server come separately.

## Acceptance Criteria
- A v2 license (canonical JSON, its own signature domain) states edition (business, psap, evaluation, lab), features, limits (a number or "unlimited"), one host or an HA pair, a subscription period or a perpetual license with the major it covers and `updates_until`; every rule of the design is enforced at issuance and at verification, and v1 files behave as before.
- A perpetual license is judged against the build (major and release date): inside its period it is active (support_ended after `updates_until`, nothing stops); a build outside the period keeps every feature for 90 days after the build's release date, then the free tier; a development build is not judged; a malformed build version or date fails closed.
- Unlimited sessions never refuse a call and are shown as unlimited; the new states have one shared notice in the helper's journal, `osbc-license show` and the status.
- The version and the release date reach the shipped binary and are proven: the image build takes `OSBC_VERSION`, `OSBC_RELEASE_DATE` and `OSBC_RELEASE=1` (a release build fails without both, and the build fails unless the built `osbc-api version` says them); `make release-check VERSION=.. RELEASE_DATE=..` runs the hygiene check, the production-key check and the same proof (the Makefile had two `release-check` targets and the first was replaced). A source-tree build is not judged and says so.
- A malformed build version or date fails only perpetual v2 licenses, closed; v1 and subscriptions do not depend on the build. A build outside the period ends in `build_not_covered` (not "expired"), with its own notice.
- The development signing tool issues v2 licenses (`sign2`).

## Work Implemented
`internal/license/v2.go` (EntitlementsV2, Limit, SignV2, evaluateV2, Build, BuildFrom, V2Notice) and the dispatch in `Evaluate`/`EvaluateBuild`; `buildinfo.ReleaseDate`; the published state (`Unlimited`, `UpdatesUntil`, the new states, a consistency check on read); the status (`unlimited`, `updates_until`, notice); `osbc-apply` journal, `osbc-license show`, `osbc-license-sign sign2`; the release test and the Makefile; docs (LICENSE-V2.md, LICENSING.md, API.md, ROADMAP.md).

## Testing Needed
`make test lint`, the live suite. Not done: enforcement of "counted once" for an HA pair, the key chain, revocation, attestation, the upgrade tool's check, the clock-rollback defence, the daily re-evaluation, the license server.
