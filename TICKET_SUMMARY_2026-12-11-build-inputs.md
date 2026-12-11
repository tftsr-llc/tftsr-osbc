# Ticket summary: build only from inputs the owner's Harbor controls, and a govulncheck gate

## Description
Owner decision: everything that goes into a build must be controlled by the owner's Harbor (`harbor.tftsr.com`); govulncheck runs in CI. Before this change the image build and CI fetched Go modules from the Go proxy, installed golangci-lint with `go install ...@version` at CI time, and pulled base images from Docker Hub directly.

## Acceptance Criteria
- The Go modules of a strict build come from the vendor tree of a Harbor image pinned by digest; the Go proxy is off (`GOPROXY=off`, `-mod=vendor`).
- Job images and base images come from Harbor's proxy cache, pinned by digest; the lint and vulnerability tools come from a Harbor image pinned by digest.
- A script builds the module image reproducibly and has a `--verify` mode; nothing in the repository or CI pushes to Harbor.
- Every pull request runs `govulncheck -mode=source ./...` and fails on a reachable vulnerability.
- Hygiene tests fail on `go install ...@`, `go get`, `curl | sh`, an unpinned image, or a GOPROXY other than off in a strict build.
- The public GitHub workflow keeps working without Harbor or secrets.
- CI fails with a clear message when a pinned digest is missing.

## Work Implemented
- `internal/ocitool`, `cmd/osbc-ocitool`: stdlib-only reproducible one-layer OCI image builder and by-digest fetcher (bearer token only to the registry's own host, every manifest/config/layer digest checked, tar unpacking refuses escapes, links, devices, whiteouts, and size excess).
- `scripts/build-input-images.sh` (`modules`, `tools`, `--verify DIGEST`; prints tag, digest and the push command, never pushes), `scripts/ci-fetch-inputs.sh` (pulls by digest from `packaging/*.digest`, checks `go.sum`, stops with "PENDING" and a pointer to the doc).
- `packaging/modules.digest` (PENDING: the image the script makes, digest 5270f388..., to be pushed to `osbc-build`), `packaging/tools.digest` (PENDING until the owner pushes), `tools/go.mod` + `tools/go.sum` (golangci-lint 2.15.0, govulncheck 1.11.0 as `tool`s; the product's `go.mod`/`go.sum` are unchanged).
- `packaging/sbc/Containerfile`: modules from the Harbor image, `cmp` against go.mod/go.sum, strict env; `MODULES_SOURCE=proxy` is the one marked public-build line. Kamailio and RTPEngine Containerfiles take the Rocky image from Harbor. `Makefile`: `BUILD_INPUTS=harbor|public`, `GOLANGCI_LINT`, `GOVULNCHECK`, `vulncheck`, gofmt skips `vendor`.
- `.gitea/workflows/ci.yml` (job image from Harbor with the pull robot, fetch steps, `vulncheck` job), `cla.yml`, `release-check.yml`; `.github/workflows/ci.yml` (tools from `tools/go.mod` through `go tool`, `vulncheck` job, `BUILD_INPUTS=public`).
- Go image bumped 1.27.4 to 1.27.5: the new gate found four reachable standard library vulnerabilities in 1.27.4 (GO-2026-7038, 7049, 7051, 7052).
- `internal/hygiene/buildinputs_test.go`; `docs/BUILD-INPUTS.md` (inputs, owner commands, vulnerability DB options, inputs still outside Harbor).

## Testing Needed
- Owner: build and push the tools image, put its digest in `packaging/tools.digest` (commands in `docs/BUILD-INPUTS.md` section 3); push the module and tools images the script makes to `osbc-build` and write both digests (`packaging/modules.digest`, `packaging/tools.digest`, and `ARG MODULES_IMAGE`); the hygiene tests fail while a digest is PENDING.
- CI on this pull request: expected to stop at "Fetch the tools from Harbor" until the digest is in place.
- `make test`, `make lint`, `go vet -tags integration ./...`, `make vulncheck` (done locally; vulncheck clean on Go 1.27.5).
- After the first green Gitea run: `make sbc-image` on a host logged in to Harbor (the strict path was checked with a local registry and `--target tools`; the full image was not built).
