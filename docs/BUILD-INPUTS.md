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
| Vulnerability database | `https://vuln.go.dev` | not pinned (see section 5) | govulncheck, every run |
| Not through Harbor yet | see section 7 | | |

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
- leaves the Gitea workflows without the vendor build settings, the digest-pinned fetch steps, or the govulncheck gate, or the GitHub workflow without its gate.

## 7. Inputs that are still not under Harbor's control

Harbor holds container images and OCI artifacts. It cannot proxy these, and they remain open decisions:

| Input | Now | Option |
|---|---|---|
| Rocky BaseOS, AppStream, CRB and EPEL packages (`dnf install` in all Containerfiles; EPEL versions are not pinned) | Rocky and EPEL mirrors, GPG-checked by dnf | a snapshot of the repositories on an internal host (`reposync` plus a web server, or Pulp/Nexus), the Containerfiles pointed at it by `.repo` files, versions pinned |
| Kamailio 6.1.5 RPMs | `rpm.kamailio.org`, pinned path, GPG-checked with a committed key | copy the three RPMs into the same internal repository |
| RTPEngine source | `git clone` of `github.com/sipwise/rtpengine`, tag, and the commit must equal `RTPENGINE_COMMIT` | mirror the repository into Gitea and clone from there (the commit check stays) |
| Kernel and kernel-devel packages of the appliance image | Rocky repositories | same repository snapshot |
| GitHub only: `actions/checkout`, `actions/setup-go` (pinned by commit), the Go toolchain `setup-go` downloads from go.dev | GitHub and go.dev | none needed: the public build is deliberately the non-strict one |
| The runner's job image labels (`ubuntu-latest`) and the Gitea Actions runner itself | the runner host | outside this repository |

## 8. Known limits

- The fetch step runs `scripts/ci-fetch-inputs.sh` from the pull request's checkout with the Harbor robot's credentials, so the code of a pull request can read them (so can the steps after it). The robot can only pull from the Harbor project `osbc-build`, which holds build inputs and nothing else (no cluster images), so that reads nothing the build does not read anyway. The script sends the credentials only to `harbor.tftsr.com/osbc-build/`, and fork pull requests get no CI. Running the fetch from the default branch, as `cla.yml` does, would be stronger.
- `-mod=vendor` does not hash `vendor/`. The integrity of the module image rests on `scripts/build-input-images.sh modules --verify <digest>` being run before a digest is written to `packaging/modules.digest`.
