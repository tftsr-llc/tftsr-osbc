# Build inputs

Owner decision (2026-12-11): everything that goes into a build is controlled by the owner's Harbor (`harbor.tftsr.com`). This page lists every
input of a build and of CI, where it comes from, how it is pinned, and what the owner has to push to Harbor. A hygiene test
(`internal/hygiene/buildinputs_test.go`) fails the build when a file brings in an input from outside.

## 1. The inputs

| Input | Where it comes from | Pinned by | Used in |
|---|---|---|---|
| Go image (`golang:1.27.5`, `golang:1.27.5-bookworm`) | `harbor.tftsr.com/osbc-build/golang` (project `osbc-build`: copies of the Docker Hub images made with `skopeo copy --all --preserve-digests`, so the digests are the upstream ones) | digest in the `Containerfile` and the workflows | image build, Gitea jobs |
| Rocky Linux 9 image | `harbor.tftsr.com/osbc-build/rockylinux:9` (copy, same digest) | digest (`ARG ROCKY_IMAGE`) | `packaging/kamailio`, `packaging/rtpengine` |
| Go modules (circl, x/crypto, x/sys) | `harbor.tftsr.com/osbc-build/osbc-gomod`: a FROM-scratch image of `/vendor`, `/go.mod`, `/go.sum` | digest in `packaging/modules.digest`; the build compares its `/go.sum` and `/go.mod` with the repository's | image build, Gitea jobs |
| golangci-lint 2.15.0, govulncheck 1.11.0 | `harbor.tftsr.com/osbc-build/osbc-gotools`: `/bin/golangci-lint`, `/bin/govulncheck`, `/TOOLS_SUM`, built from `tools/go.mod` and `tools/go.sum` | digest in `packaging/tools.digest` | Gitea jobs |
| RPM snapshot: every Rocky 9 (BaseOS, AppStream, CRB), EPEL and Kamailio RPM an image installs, with its dependency closure | `harbor.tftsr.com/osbc-build/osbc-rpms`: `/repo` (the RPMs and their repository metadata) and `/rpms.lock` | digest in `packaging/rpms.digest`; `packaging/rpms.lock` names every RPM with its sha256; keys pinned in `packaging/rpm-keys/FINGERPRINTS` | `packaging/kamailio`, `packaging/rtpengine` (builder), `packaging/sbc`, `packaging/appliance` |
| RTPEngine source (tag `mr26.3.1.5`) | `harbor.tftsr.com/osbc-build/osbc-rtpengine-src`: `/src` (the tree), `/COMMIT`, `/TAG` | digest in `packaging/rtpengine-src.digest`; commit and tree hash in `packaging/rtpengine-src.lock` | `packaging/rtpengine` |
| FFmpeg source (7.1.6 release tarball and its signature) | `harbor.tftsr.com/osbc-build/osbc-ffmpeg-src`: the tarball, its `.asc`, `/VERSION` | digest in `packaging/ffmpeg-src.digest`; version, sha256 and signer in `packaging/ffmpeg-src.lock`; key in `packaging/ffmpeg-key` | `packaging/rtpengine` |
| Kamailio source (tag `6.1.5`, the `tm` module is rebuilt from it) | `harbor.tftsr.com/osbc-build/osbc-kamailio-src`: `/src` (the tree), `/COMMIT`, `/TAG` | digest in `packaging/kamailio-src.digest`; commit and tree hash in `packaging/kamailio-src.lock` | `packaging/kamailio` |
| Vulnerability database | `https://vuln.go.dev` | not pinned (see section 5) | govulncheck, every run |
| Not through Harbor yet | see section 7 (what is left) | | |

The strict builds are the `Containerfile`s, `make sbc-image` and the Gitea workflows. They run with `GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off
GOTOOLCHAIN=local`: a build cannot reach the Go proxy, and a module that is not in the Harbor image fails the build.

The module image is a build input, not a copy of the source: the vendor tree of a given `go.sum` is the same for everyone. Its tag is
`go-<first 12 hex of sha256(go.sum)>`, and `packaging/modules.digest` records that value. When `go.sum` changes and the file does not, the
hygiene test `TestTheModuleImageIsPinnedAndMatchesGoSum` fails, and so does the build (`cmp /modules/go.sum go.sum`). No `vendor/` is ever committed
(`/vendor/` is in `.gitignore`).

## 2. The public GitHub workflow

GitHub-hosted runners cannot pull from the private Harbor, and a GitHub workflow may not hold secrets (a hygiene test checks it). So `.github/workflows/ci.yml`:

- builds and tests with the Go proxy, but `GOFLAGS=-mod=readonly`: every module must match its hash in `go.sum`, nothing is added;
- runs golangci-lint and govulncheck as `go tool -modfile=tools/go.mod ...`: the versions are the ones in `tools/go.mod`, checked by `tools/go.sum`, never `go install pkg@version`;
- builds the images with `make ... BUILD_INPUTS=public`: the same images by the same digests from their upstream registry, and the modules from the proxy (`MODULES_SOURCE=proxy`, the one line of the `Containerfile` marked `# public-build-only`, again checked against `go.sum`).

The Gitea workflows stay strict. A committed `vendor/` is not wanted.

## 3. What the owner pushes (and when)

CI and the build only pull. The scripts below never push. Prerequisites: Go 1.27.5 (the version the CI image has), `skopeo`, and a Harbor login with push on the project `osbc-build`.

```sh
# Use Go 1.27.5 (the CI image's). On a machine with an older Go, GOTOOLCHAIN=go1.27.5 makes the script fetch that toolchain first (the one proxy step).

# the module image of the current go.sum: build, publish, pin the printed digest in packaging/modules.digest AND in the Containerfile (ARG MODULES_IMAGE)
GOTOOLCHAIN=go1.27.5 sh scripts/build-input-images.sh modules
skopeo login harbor.tftsr.com
skopeo copy --preserve-digests oci:<layout printed>:go-<tag printed> docker://harbor.tftsr.com/osbc-build/osbc-gomod:go-<tag printed>
# check what was pushed (needs the read-only robot in the environment); it must pass before the digest is pinned
HARBOR_PULL_USER=... HARBOR_PULL_PASSWORD=... GOTOOLCHAIN=go1.27.5 sh scripts/build-input-images.sh modules --verify sha256:<digest>

# the tools image (first time, and whenever tools/go.mod or tools/go.sum change)
GOTOOLCHAIN=go1.27.5 sh scripts/build-input-images.sh tools
skopeo copy --preserve-digests oci:<layout printed>:<tag printed> docker://harbor.tftsr.com/osbc-build/osbc-gotools:<tag printed>
# write the printed digest over digest=PENDING in packaging/tools.digest and commit it
GOTOOLCHAIN=go1.27.5 sh scripts/build-input-images.sh tools --verify sha256:<digest>
```

`digest=PENDING` in `packaging/modules.digest` or `packaging/tools.digest` is a draft state: the hygiene tests FAIL until both hold a real digest, so a change cannot be merged with a placeholder.

The layer is one uncompressed tar with fixed times, owners and modes and sorted names, so the same inputs give the same digest (`internal/ocitool`), and DIGEST EQUALITY is the check: `modules --verify` passes only when the image's `/go.sum` and `/go.mod` equal the repository's, `go mod verify` passes, its `/vendor` equals a fresh `go mod vendor` (which `go.sum` and the Go checksum database check), and the digest is the one the script makes of those files. A hand-built image fails the last check. The tools image holds binaries for `linux/amd64` (`OSBC_ARCH` for another architecture); its rebuild matches only with the same Go version.

### The RPM snapshot and the RTPEngine source (section 7)

Prerequisites on top of the above: Docker (the snapshot is resolved in the pinned Rocky image, `linux/amd64`, with network), `git`, and `docker login harbor.tftsr.com` for the base image.

```sh
# RPM snapshot. It REWRITES packaging/rpms.lock: review that diff first (section 7), then push and pin.
sh scripts/build-input-images.sh rpms
skopeo login harbor.tftsr.com
skopeo copy --preserve-digests oci:<layout printed>:rpms-<tag printed> docker://harbor.tftsr.com/osbc-build/osbc-rpms:rpms-<tag printed>
# check what was pushed (read-only robot): needs no upstream access; it must pass before the digest is pinned
HARBOR_PULL_USER=... HARBOR_PULL_PASSWORD=... sh scripts/build-input-images.sh rpms --verify sha256:<digest>
# then: digest=sha256:<digest> in packaging/rpms.digest, and the same digest in the ARG RPMS_IMAGE line of packaging/{kamailio,rtpengine,sbc,appliance}/Containerfile and in the Makefile (RPMS_IMAGE :=)

# RTPEngine source (tag and commit from packaging/rtpengine/Containerfile). It writes packaging/rtpengine-src.lock.
sh scripts/build-input-images.sh rtpengine-src
skopeo copy --preserve-digests oci:<layout printed>:<tag printed> docker://harbor.tftsr.com/osbc-build/osbc-rtpengine-src:<tag printed>
HARBOR_PULL_USER=... HARBOR_PULL_PASSWORD=... sh scripts/build-input-images.sh rtpengine-src --verify sha256:<digest>
# then: digest=sha256:<digest> in packaging/rtpengine-src.digest, in ARG RTPENGINE_SRC_IMAGE of packaging/rtpengine/Containerfile and in the Makefile (RTPENGINE_SRC_IMAGE :=)

# FFmpeg source (version and sha256 from packaging/rtpengine/Containerfile; needs curl, gpg, gpgv). It checks the upstream signature and
# writes packaging/ffmpeg-src.lock.
sh scripts/build-input-images.sh ffmpeg-src
skopeo copy --preserve-digests oci:<layout printed>:<tag printed> docker://harbor.tftsr.com/osbc-build/osbc-ffmpeg-src:<tag printed>
HARBOR_PULL_USER=... HARBOR_PULL_PASSWORD=... sh scripts/build-input-images.sh ffmpeg-src --verify sha256:<digest>
# then: digest=sha256:<digest> in packaging/ffmpeg-src.digest, in ARG FFMPEG_SRC_IMAGE of packaging/rtpengine/Containerfile and in the Makefile (FFMPEG_SRC_IMAGE :=)
# Kamailio source (tag and commit from packaging/kamailio/Containerfile). It writes packaging/kamailio-src.lock.
sh scripts/build-input-images.sh kamailio-src
skopeo copy --preserve-digests oci:<layout printed>:<tag printed> docker://harbor.tftsr.com/osbc-build/osbc-kamailio-src:<tag printed>
HARBOR_PULL_USER=... HARBOR_PULL_PASSWORD=... sh scripts/build-input-images.sh kamailio-src --verify sha256:<digest>
# then: digest=sha256:<digest> in packaging/kamailio-src.digest, in ARG KAMAILIO_SRC_IMAGE of packaging/kamailio/Containerfile and in the Makefile (KAMAILIO_SRC_IMAGE :=)
```

While `digest=PENDING` is in `packaging/rpms.digest`, `packaging/rtpengine-src.digest`, `packaging/ffmpeg-src.digest` or `packaging/kamailio-src.digest`, the Containerfiles and the `Makefile` carry the digest of zeros (a well-formed digest no registry has), `make sbc-image` stops at `rpms-check` with a message, and the Gitea job `inputs` stops at "Fetch the RPM snapshot from Harbor" with the same pointer. The hygiene tests accept PENDING when run by hand (so `make test` and `make lint` stay green while a change is drafted) and refuse it when `OSBC_REQUIRE_DIGESTS=1` (the `inputs` job sets it) or in `make release-check`: a change cannot be merged or released with a placeholder.

Also needed, once:

- The read-only robot behind the secrets `HARBOR_PULL_USER` and `HARBOR_PULL_PASSWORD` is scoped to pull on the project `osbc-build` only, which holds all the build inputs (the Go and Rocky images, the module image, the tools image) and no cluster images.
- To run `make sbc-image` by hand: `docker login harbor.tftsr.com` first.
- Bumping Go: `docker buildx imagetools inspect golang:<tag>-bookworm`, put the new digest in the workflows, the `Containerfile` and the `Makefile` (a test keeps the three equal), and copy the new image with `skopeo copy --all --preserve-digests docker://docker.io/library/golang:<tag> docker://harbor.tftsr.com/osbc-build/golang:<tag>`.

While `packaging/tools.digest` is PENDING (and the hygiene test fails), the Gitea jobs `go` and `vulncheck` stop at the step "Fetch the tools from Harbor" with
"the tools image digest ... is PENDING ... The exact commands are in docs/BUILD-INPUTS.md". That is the intended failure.

## 4. The tools image

golangci-lint and govulncheck exist only as source. `tools/go.mod` (its own module, so the product's `go.mod` and `go.sum` do not change) lists them as `tool`s; `tools/go.sum` pins every
module they need. `scripts/build-input-images.sh tools` compiles them (static, `-trimpath`, `-buildvcs=false`) and makes the image; its tag is
`tools-<first 12 hex of sha256(tools/go.mod + tools/go.sum)>-<go version>`, `packaging/tools.digest` records the 12 hex, and a test fails when the tools
module changes and the file does not. `scripts/ci-fetch-inputs.sh tools` unpacks it and checks `/TOOLS_SUM`. Update a tool with
`cd tools && go get -tool <pkg>@<version>`, then rebuild and push the image.

## 5. govulncheck in CI and its database

Every pull request runs `govulncheck -mode=source ./...` (Gitea job `vulncheck`, GitHub job `vulncheck`; `make vulncheck` locally). It exits non-zero on any
vulnerability the code can reach, in a module or in the standard library of the Go image. When the gate first ran it found four reachable standard library
issues in Go 1.27.4 (GO-2026-7038, 7049, 7051, 7052, all fixed in 1.27.5), which is why the Go image is now 1.27.5.

govulncheck reads its database from `https://vuln.go.dev` at every run: it is the one runtime fetch. Harbor cannot proxy it: it is a static website, not a container registry. Options:

1. **Allow only that host** (what CI does now): the runner needs HTTPS to `vuln.go.dev` and nothing else. The database is static JSON served over HTTPS and cannot run code; the risks are the host being down (the gate fails) and a tampered answer (the gate could pass). Harbor cannot help with either.
2. **Mirror the database into the tools image**, refreshed daily: a scheduled job mirrors `vuln.go.dev` (plain static files, so `wget --mirror`; format at go.dev/security/vuln/database), puts it in the image at `/vulndb`, pushes a new digest, and CI runs `govulncheck -db file:///.../vulndb`. This removes the runtime fetch but makes the digest change daily and a stale mirror silently weakens the gate, so it needs an age check. Not built; say if wanted.

## 6. The hygiene tests

`internal/hygiene/buildinputs_test.go` fails when a Containerfile, workflow, `Makefile` or script:

- installs or runs a package at a version (`go install ...@`, `go run ...@`), uses `go get`, `pip install`, `npm install`, or pipes `curl`/`wget` into a shell or interpreter;
- sets a `GOPROXY` other than `off` in a strict file (the one line marked `# public-build-only` is the only exception), or `GOFLAGS=-mod=mod`;
- uses an image that is not pinned by digest, or in a strict file not from `harbor.tftsr.com`;
- lets `packaging/modules.digest` or `packaging/tools.digest` fall out of step with `go.sum` or `tools/go.*`, or the `Containerfile`, `Makefile` and workflows disagree on the images;
- has a repository file (`.repo`) with an `http(s)`, `ftp` `baseurl`, a `mirrorlist` or a `metalink` anywhere but `packaging/rpms/upstream` (the snapshot builder, which runs on the owner's machine only), copies a repository file into an image, adds a repository (`config-manager`, `epel-release`, `--enablerepo`), runs `git clone`, or installs a package any other way than `packaging/rpms/install.sh SET` (`dnf install`, `yum`, `microdnf`, `rpm -i`);
- lets `packaging/rpms.list`, `packaging/rpms.lock`, the key pins, `packaging/rpms.digest`, `packaging/rtpengine-src.lock` and `packaging/rtpengine-src.digest`, `packaging/ffmpeg-src.lock` and `packaging/ffmpeg-src.digest`, or `packaging/kamailio-src.lock` and `packaging/kamailio-src.digest`, fall out of step: a package of the list not in the lock (or not at the version the list names), a set no Containerfile installs, a lock that is unsorted, kernel-core and kernel-devel of two versions, a key whose fingerprint is not the pinned (vendor-published) one, an image reference that is not the one of the pin file, a digest that is not a sha256 (PENDING only while digests are not required);
- leaves the Gitea workflows without the vendor build settings, the digest-pinned fetch steps, or the govulncheck gate, or the GitHub workflow without its gate.

## 7. The RPM snapshot and the RTPEngine source

Owner decisions (2026-12-11): the RPMs are a snapshot IMAGE in Harbor (no repository mirror service), refreshed ON DEMAND only (a script, no schedule), x86_64 only.

### What is closed

| Input | Now |
|---|---|
| Rocky 9 BaseOS, AppStream, CRB; EPEL; the Kamailio 6.1.5 RPMs | one snapshot image, pinned by digest (`packaging/rpms.digest`); every RPM and its sha256 in `packaging/rpms.lock`; no image build has a repository or a network (`make` passes `--network=none`) |
| RPM signatures | the snapshot builder (`packaging/rpms/resolve.sh`) checks every RPM against ONLY the keys committed in `packaging/rpm-keys` (a private rpm database that holds nothing else), and fails closed on an unsigned RPM, an unknown key, bad digests, a file name that is not the package's own name, another architecture, an unpinned or altered key file. The image build checks them again: `install.sh` verifies the key fingerprints against `packaging/rpm-keys/FINGERPRINTS` and installs with `gpgcheck=1`. A hygiene test computes the fingerprints itself. The fingerprints are the vendors' published ones (Rocky 9 `21CB 256A E16F C54C 6E65 2949 702D 426D 350D 275D`, EPEL 9 `FF8A D134 4597 106E CE81 3B91 8A38 72BF 3228 467C`, Kamailio `13B5 5F7C 63EA 5879 DE92 9C5C BC1D ED8A 17A1 2EE1`) |
| What gets installed | `packaging/rpms.list` is the single source of truth (`set package`); the Containerfiles install a set with `install.sh SET` and nothing else. After every install the script requires that every package that is new or changed in the image is in the lock (`/etc/osbc-*-packages.txt` is made after it) |
| RTPEngine source | the tree of the tag in an image (`packaging/rtpengine-src.digest`); `packaging/rtpengine-src.lock` holds the tag, the commit and a hash of every file; the build fails if the image's commit or tag is not the Containerfile's. No `git clone` in a strict build |
| FFmpeg source | the release tarball in an image (`packaging/ffmpeg-src.digest`); the image script checks the pinned sha256 and the signature of the FFmpeg release key, the image build checks the sha256 again |
| Kamailio source | the same for Kamailio (`packaging/kamailio-src.digest`, `packaging/kamailio-src.lock`); the build checks the tree hash, the commit and the tag, applies the patches of `packaging/kamailio/` and builds the `tm` module |
| Appliance (kernel, GRUB, dracut, ...) | the same snapshot (sets `appliance`, `appliance-kernel`, `appliance-kmod`) |

The image holds `/repo` (the RPMs, and the repository metadata made by `createrepo_c` with a fixed revision, timestamp and file times, one worker, sorted: two refreshes of the same RPMs gave identical bytes) and `/rpms.lock`. The layer is made like the other input images (`internal/ocitool`): the same files give the same digest. It is mounted into the build (`RUN --mount=type=bind,from=rpms,target=/snap`), so it never becomes a layer of an image.

### Refresh procedure (on demand)

1. Edit `packaging/rpms.list` if a package is added or the Kamailio version changes (and the Rocky base image digest, if it moves: section 3).
2. `sh scripts/build-input-images.sh rpms` (needs network and Docker). It resolves the full dependency closure (`dnf download --resolve --alldeps`, and the latest version of every package the base image has, since an install may have to move one) from Rocky, EPEL and Kamailio, verifies the signatures, and REWRITES `packaging/rpms.lock`.
3. Review `git diff packaging/rpms.lock` (below). Then push, `--verify`, and pin the digest (the commands are in section 3). The `--verify` check needs no upstream: it fetches the image by digest and checks that its RPMs are exactly those of the lock (each sha256), each signed by a pinned key, that its repository metadata lists exactly them, that nothing else is in it, and that rebuilding the layer from those files gives the same digest.
4. Rebuild the images (`make sbc-image`), run the integration suite, commit the lock, the digest files and the Containerfile and Makefile references together.

### How to review a lock diff

`packaging/rpms.lock` is one line per RPM (`name-version-release.arch sha256`), sorted, without dates, so a pull request shows exactly what changed. Look at: a name that appears or disappears (a new dependency pulled in, or a package dropped: ask why); a version that goes down (a rollback, or a repository that lost a build); kernel, openssl, glibc, systemd, `kamailio-*`, `valkey` and `ngcp-*` lines (the packages that matter for the product); a changed sha256 with an unchanged name-version-release (the vendor re-signed or replaced a build: do not accept without asking); an arch other than `x86_64` or `noarch` (the tests refuse it). `kernel-core` and `kernel-devel` must change together. A refresh with no change in `packaging/rpms.list` normally moves many `el9_N` security updates: that is the point of a refresh.

### Public builds are NOT strict

`make ... BUILD_INPUTS=public` (the GitHub runners cannot reach Harbor) builds the snapshot and the source images on the runner from the live repositories, git and ffmpeg.org (`packaging/rpms/Containerfile`, `public-rtpengine-src.Containerfile`, `public-ffmpeg-src.Containerfile`, `public-kamailio-src.Containerfile`), with `RPMS_STRICT=0`. The same pinned keys check every RPM's signature, and the commit is still checked, but the versions are whatever the repositories hold that day, the lock is not compared, and the builds have network access. Only the Gitea builds are strict.

### What is still not under Harbor's control

| Input | Now | Option |
|---|---|---|
| The refresh itself | the owner's machine reads Rocky, EPEL, Kamailio and GitHub, checked by the pinned keys (RPMs) and the commit (source); nothing in CI or in an image build does | none needed: this is the one place, on demand |
| Packages `dnf` may add at run time on an installed SBC | the installed system keeps the distribution's own repository files (from the base image) and the pinned keys in its rpm database; the Kamailio repository file is no longer in the image | an update is a new image |
| Conditional dependencies (`(annobin if gcc)`) | the resolver does not follow them: they are in `packaging/rpms.list` by hand; a missing one makes the image build fail (offline) with the dnf message | none: the failure is loud |
| GitHub only: `actions/checkout`, `actions/setup-go` (pinned by commit), the Go toolchain `setup-go` downloads from go.dev | GitHub and go.dev | none needed: the public build is deliberately the non-strict one |
| The runner's job image labels (`ubuntu-latest`) and the Gitea Actions runner itself | the runner host | outside this repository |

## 8. Known limits

- The Gitea job `go` (a required check) runs the hygiene tests with `OSBC_REQUIRE_DIGESTS=1`: it is RED BY DESIGN while `packaging/rpms.digest`, `packaging/rtpengine-src.digest`, `packaging/ffmpeg-src.digest` or `packaging/kamailio-src.digest` says `digest=PENDING`, so such a change cannot be merged. The owner pushes the images and writes the real digests, and the job turns green.
- Any change under `packaging/rpm-keys/` (a key, its fingerprint, its sha256) needs the owner's explicit approval: the hygiene test holds the key files' sha256 values and fingerprints itself, so a pull request has to change the test as well, which is the review point.
- `repo_gpgcheck=1` is set for the Rocky repositories (they publish signed metadata) and Kamailio. EPEL publishes none (no `repomd.xml.asc`), so its metadata is not signature-checked; what protects the snapshot is that every RPM is checked against the pinned keys and that the lock diff is reviewed (section 7).
- The Gitea job `inputs` checks the digest, the lock and the sha256 of every RPM, but not the RPM signatures (the golang job image has no `rpm`). Signatures are checked when the snapshot is made, by `--verify` before a digest is pinned, and by dnf (`gpgcheck=1`, pinned keys) in every image build. A pull request that changes `packaging/rpms.lock` is reviewed as code (section 7).
- The RTPEngine source image is trusted by its pinned digest in the image build (its COMMIT and TAG files are compared with the Containerfile); the tree hash of `packaging/rtpengine-src.lock` is checked by `--verify` and by the job `inputs`.
- The fetch step runs `scripts/ci-fetch-inputs.sh` from the pull request's checkout with the Harbor robot's credentials, so the code of a pull request can read them (so can the steps after it). The robot can only pull from the Harbor project `osbc-build`, which holds build inputs and nothing else (no cluster images), so that reads nothing the build does not read anyway. The script sends the credentials only to `harbor.tftsr.com/osbc-build/`, and fork pull requests get no CI. Running the fetch from the default branch, as `cla.yml` does, would be stronger.
- `-mod=vendor` does not hash `vendor/`. The integrity of the module image rests on `scripts/build-input-images.sh modules --verify <digest>` being run before a digest is written to `packaging/modules.digest`.
