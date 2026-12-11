# Build inputs (docs/BUILD-INPUTS.md). The default is STRICT: base images from the owner's Harbor, pinned by digest (log in first:
# docker login harbor.tftsr.com), and the Go modules from the vendor tree of the Harbor image in packaging/modules.digest.
# BUILD_INPUTS=public is for the GitHub runners, which cannot reach Harbor: the same images by the same digests from their upstream
# registry, and the modules from the Go proxy, every one checked against go.sum.
BUILD_INPUTS ?= harbor
# Keep equal to the ARG defaults of the Containerfiles (a hygiene test checks it).
GO_IMAGE := harbor.tftsr.com/dockerhub/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb
ROCKY_IMAGE := harbor.tftsr.com/dockerhub/library/rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4
ifeq ($(BUILD_INPUTS),public)
GO_IMAGE_USED := $(patsubst harbor.tftsr.com/dockerhub/library/%,%,$(GO_IMAGE))
ROCKY_IMAGE_USED := $(patsubst harbor.tftsr.com/dockerhub/library/%,%,$(ROCKY_IMAGE))
MODULES_ARG := --build-arg MODULES_SOURCE=proxy
else ifeq ($(BUILD_INPUTS),harbor)
GO_IMAGE_USED := $(GO_IMAGE)
ROCKY_IMAGE_USED := $(ROCKY_IMAGE)
MODULES_ARG :=
else
$(error BUILD_INPUTS is harbor or public)
endif

# The linter and the vulnerability scanner: the versions of tools/go.mod, checked by tools/go.sum (a Gitea runner has the Harbor tools
# image of packaging/tools.digest on its PATH and sets GOLANGCI_LINT=golangci-lint GOVULNCHECK=govulncheck).
GOLANGCI_LINT ?= go tool -modfile=tools/go.mod golangci-lint
GOVULNCHECK ?= go tool -modfile=tools/go.mod govulncheck

.PHONY: test lint vulncheck
test:
	go test -race -count=1 -timeout 25m $(TEST_FLAGS) ./...
lint:
	go vet ./...
	test -z "$$(find . -name vendor -prune -o -name "*.go" -print | xargs gofmt -l)"
	$(GOLANGCI_LINT) run ./...
	$(GOLANGCI_LINT) run --build-tags integration ./...

# Fails on any vulnerability the code can reach. The scan reads vuln.go.dev, the one runtime fetch (docs/BUILD-INPUTS.md section 5).
vulncheck:
	$(GOVULNCHECK) -mode=source ./...

.PHONY: kamailio-image rtpengine-rpm sbc-image appliance-image integration bom release-check

kamailio-image:
	docker build -q -t osbc-kamailio:dev --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) -f packaging/kamailio/Containerfile packaging/kamailio

# Keep in step with RTPENGINE_TAG in packaging/rtpengine/Containerfile and the
# RTPENGINE_VERSION build arg in packaging/sbc/Containerfile.
RTPENGINE_VERSION := 26.3.1.5

# Builds the RPM when the pinned version is not in packaging/rtpengine/out, and when the files that go into it (the packaged configuration, the hardening
# drop-in, the spec) are not the ones it was built from: a stale RPM would put an old rtpengine.conf into every image.
rtpengine-rpm:
	@sh packaging/rtpengine/rpm-current.sh $(RTPENGINE_VERSION) || { sh packaging/rtpengine/build.sh --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) && sh packaging/rtpengine/rpm-current.sh record; }

sbc-image: kamailio-image rtpengine-rpm
	docker build -q -t osbc-sbc:dev --build-arg RTPENGINE_VERSION=$(RTPENGINE_VERSION) --build-arg GO_IMAGE=$(GO_IMAGE_USED) $(MODULES_ARG) -f packaging/sbc/Containerfile .

# The boot layer of the appliance (packaging/appliance) on the product image: builds the kernel module for the kernel the image carries and
# checks it. The disk itself is written by packaging/appliance/build.sh (root, loop devices). x86_64, the architecture the module is for.
appliance-image: sbc-image
	docker build -q --platform linux/amd64 --build-arg PRODUCT_IMAGE=osbc-sbc:dev -t osbc-appliance:dev -f packaging/appliance/Containerfile packaging/appliance

# Needs Docker. Builds the images, then runs tests that use them.
integration: sbc-image
	go test -race -count=1 -timeout 90m -tags integration ./internal/render/... ./internal/alarm/... ./internal/hostnet/... ./internal/ha/... ./internal/relay/...

# Regenerates the image bill of materials (docs/bom) from the image: run after `make sbc-image`, review the diff.
bom:
	sh packaging/bom/generate.sh osbc-sbc:dev

# Everything that must be true before a release (one target: a second `release-check:` line replaces the first one's commands):
# no draft, placeholder or internal address left in the legal documents; internal/license/vendor.pub is not the development key (run it in the
# release pipeline, after the production key is in place); and the binary built with this version and release date says so (the linker
# ignores a -X it cannot place, so the built binary is asked). Usage: make release-check VERSION=1.2.3 RELEASE_DATE=2026-12-01
BUILDINFO := github.com/tftsr-llc/tftsr-osbc/internal/buildinfo
release-check:
	@test -n "$(VERSION)" -a -n "$(RELEASE_DATE)" || { echo "usage: make release-check VERSION=X.Y.Z RELEASE_DATE=YYYY-MM-DD" >&2; exit 2; }
	OSBC_RELEASE=1 go test -count=1 ./internal/hygiene
	go test -count=1 -tags release -run TestReleaseBuildsDoNotTrustTheDevelopmentKey ./internal/license
	built=$$(go run -ldflags "-X $(BUILDINFO).Version=$(VERSION) -X $(BUILDINFO).ReleaseDate=$(RELEASE_DATE)" ./cmd/osbc-api version) \
		&& echo "$$built" | grep -qxF "osbc-api $(VERSION)" && echo "$$built" | grep -qxF "released: $(RELEASE_DATE)" \
		|| { echo "the built osbc-api does not carry version $(VERSION) released $(RELEASE_DATE)" >&2; exit 1; }
