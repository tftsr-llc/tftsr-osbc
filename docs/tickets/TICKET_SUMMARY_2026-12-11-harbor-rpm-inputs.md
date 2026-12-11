# Ticket summary: RPM and source inputs from the owner's Harbor, pinned by digest

## Description

PR #182 put the Go image, the Go modules and the CI tools under Harbor's control. What was left: the Rocky 9 repositories (BaseOS, AppStream, CRB), EPEL and the
Kamailio RPM repository (all `dnf install`s of the Kamailio, RTPEngine-builder, SBC and appliance Containerfiles), and the RTPEngine source (`git clone` of GitHub).
This change closes them. Owner decisions (2026-12-11): snapshot images in Harbor (no repository mirror service), refreshed on demand by a script (no schedule),
x86_64 only.

## Acceptance Criteria

- One snapshot image holds every RPM the images install, with the full dependency closure, and a committed lock (`packaging/rpms.lock`, name-version-release.arch
  and sha256, sorted, no dates) shows in a pull request exactly what changed.
- Every RPM is checked against vendor keys committed in `packaging/rpm-keys` and pinned by fingerprint (Rocky 9, EPEL 9, Kamailio); an unsigned RPM, an unknown key
  or a changed key file fails closed, at refresh time and again at install (`gpgcheck=1`).
- `packaging/rpms.list` is the one list of packages; the Containerfiles install only through `packaging/rpms/install.sh SET`, from the snapshot, with no repository
  and no network (`make` builds with `--network=none`); the package lists the images record match the lock.
- The RTPEngine source is its own pinned image (tag, commit and tree hash in `packaging/rtpengine-src.lock`); no `git clone` in a strict build.
- Same reproducible OCI packing, `--verify DIGEST`, and `digest=PENDING` handling as the tools and modules images; CI fetches both images by digest.
- `BUILD_INPUTS=public` keeps the public sources and is documented as not strict.
- Hygiene tests refuse: a repository file reaching the network outside the snapshot builder, a repository added or copied, `git clone`, a package installed any other
  way than the installer, a list entry missing from the lock, an out-of-step pin, a PENDING digest when digests are required.
- `make test`, `make lint`, `go vet -tags integration ./...` pass.

## Work Implemented

- `packaging/rpms.list` (sets: kamailio, rtpengine-build, sbc, appliance, appliance-kernel, appliance-kmod), `packaging/rpms.lock` (479 RPMs),
  `packaging/rpm-keys/` (three keys and `FINGERPRINTS`), `packaging/rpms.digest`, `packaging/rtpengine-src.lock`, `packaging/rtpengine-src.digest` (both `digest=PENDING`).
- `packaging/rpms/`: `resolve.sh` and `Containerfile` (the snapshot builder, the only reader of the upstream repositories, `upstream/*.repo`), `install.sh` (the only
  way an image installs a package), `verify.sh` (`--verify`), `public-rtpengine-src.Containerfile` (public builds only).
- `scripts/build-input-images.sh`: kinds `rpms` and `rtpengine-src`, each with `--verify DIGEST`; `scripts/ci-fetch-inputs.sh`: the same kinds, checking the lock, every RPM's
  sha256 and the source tree; Gitea job `inputs`.
- The four Containerfiles install from the snapshot mounted with `RUN --mount=type=bind,from=rpms`; the build context of kamailio, rtpengine and the appliance is now `packaging/`.
  The RTPEngine builder takes the source from the pinned image. The Kamailio repository file and key moved out of the image.
- `Makefile`: `RPMS_IMAGE`, `RTPENGINE_SRC_IMAGE`, `rpms-check`, `--network=none` (strict), `--platform linux/amd64`, public-mode snapshot targets.
- Tests: `internal/hygiene/rpminputs_test.go` (new); text checks in other packages that read the Containerfiles now read `packaging/rpms.list`.
- `docs/BUILD-INPUTS.md` section 7 (what is closed, refresh procedure, how to review a lock diff, what is left), `docs/KAMAILIO-BUILD.md`, `docs/RTPENGINE-BUILD.md`, `THIRD_PARTY_LICENSES.md`.
- Behaviour change to decide: the images are installed with `install_weak_deps=False` (the appliance already was). Against `docs/bom`, the SBC image no longer holds
  `dnf-plugins-core`, `epel-release`, `valkey-rdma` and `librdmacm` and some python helpers.

## Testing Needed

- Done here: `make test`, `make lint`, `go vet -tags integration ./...`; the snapshot was resolved twice from scratch with identical bytes and the same OCI digest; the three images and the appliance image
  were built from it with `--network=none` under other tags (`osbc-*:rpmtest`); an unsigned and a tampered RPM were shown to fail the signature check; a clone made on Linux gave the tree hash of the lock.
- The owner: push both images (commands in `docs/BUILD-INPUTS.md` section 3), run `--verify`, write the digests (files, Containerfiles, Makefile), then run `make integration` (not run here) and the Gitea job `inputs`.
