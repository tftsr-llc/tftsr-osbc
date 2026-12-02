# M1 Foundation (part 1): repo, docs skeleton, license package

## Description

Start of `tftsr-osbc`, an open-source virtual SBC with AudioCodes-class features and a NENA i3 BCF. This part
creates the repo, the documentation skeleton and the licensing core (free tier plus signed offline licenses).

## Acceptance Criteria

- Repo exists on the project's private Gitea with README, roadmap, architecture, parity matrix, licensing and branding docs.
- Without a license: 5 concurrent sessions, no time limit; HA, transcoding, SIPREC, clustering, WebRTC are gated.
- Licenses are Ed25519-signed, verified offline, with host binding, expiry and a canonical encoding.
- Session cap is enforced atomically.
- `make test lint` passes.

## Work Implemented

- Repo, branch `feat/m1-foundation`, PR #1, Gitea CI workflow, Makefile.
- `internal/license`: free tier, Sign/Verify (domain-separated, strict, canonical), `Limiter`, fuzz test.
- Security review done; HIGH/MEDIUM findings fixed except clock-rollback defence and key embedding (tracked in
  `docs/ROADMAP.md`).
- Brand tokens recorded from `tftsr-infra/TFTSR-Branding`.

## Testing Needed

- CI run on the self-hosted runner (workflow is untested there).
- Review of PR #1.
- Longer fuzz run (`go test ./internal/license -fuzz FuzzVerify -fuzztime 10m`).
