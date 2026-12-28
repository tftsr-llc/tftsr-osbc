# Build inputs (docs/BUILD-INPUTS.md). The default is STRICT: base images from the owner's Harbor, pinned by digest (log in first:
# docker login harbor.tftsr.com), and the Go modules from the vendor tree of the Harbor image in packaging/modules.digest.
# BUILD_INPUTS=public is for the GitHub runners, which cannot reach Harbor: the same images by the same digests from their upstream
# registry, and the modules from the Go proxy, every one checked against go.sum.
BUILD_INPUTS ?= harbor
# Keep equal to the ARG defaults of the Containerfiles (a hygiene test checks it).
GO_IMAGE := harbor.tftsr.com/osbc-build/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb
ROCKY_IMAGE := harbor.tftsr.com/osbc-build/rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4
# The RPM snapshot every image installs from (packaging/rpms.digest) and the source images of RTPEngine, FFmpeg and Kamailio's tm module (packaging/*-src.digest),
# docs/BUILD-INPUTS.md section 7. A digest of zeros is a snapshot the owner has not pushed yet (digest=PENDING in the .digest file): `make rpms-check` says so before anything is built.
RPMS_IMAGE := harbor.tftsr.com/osbc-build/osbc-rpms@sha256:9736f00ae3007fb750cc8a58f78ec0151964e14100cfd9476daaaafa23fe7066
RTPENGINE_SRC_IMAGE := harbor.tftsr.com/osbc-build/osbc-rtpengine-src@sha256:788126e53d7731cc50f9212c43d7d46edd93ea1a9cf0bf990c1e390c88d1560f
FFMPEG_SRC_IMAGE := harbor.tftsr.com/osbc-build/osbc-ffmpeg-src@sha256:12697f8e347e64f4029f8b07ddc55a37b641d7fdb57a00a02309d36ea367a004
KAMAILIO_SRC_IMAGE := harbor.tftsr.com/osbc-build/osbc-kamailio-src@sha256:d7b48a851795ded779b77be186ed066ec7a17b0a57c735298adaffd21d2b08aa
# x86_64 only (owner decision 2026-12-11): the snapshot holds x86_64 and noarch RPMs.
PLATFORM_ARG := --platform linux/amd64
ifeq ($(BUILD_INPUTS),public)
GO_IMAGE_USED := $(patsubst harbor.tftsr.com/osbc-build/%,%,$(GO_IMAGE))
ROCKY_IMAGE_USED := $(patsubst harbor.tftsr.com/osbc-build/%,%,$(ROCKY_IMAGE))
MODULES_ARG := --build-arg MODULES_SOURCE=proxy
# NOT strict: the snapshot and the two sources are made on the runner from the live repositories and from git (the same keys pin every RPM's signature,
# but the versions are whatever the repositories hold today, and the lock is not compared). Builds use the network.
RPMS_IMAGE_USED := osbc-rpms-public:dev
RTPENGINE_SRC_IMAGE_USED := osbc-rtpengine-src-public:dev
FFMPEG_SRC_IMAGE_USED := osbc-ffmpeg-src-public:dev
KAMAILIO_SRC_IMAGE_USED := osbc-kamailio-src-public:dev
RPMS_ARGS := --build-arg RPMS_STRICT=0
NETWORK_ARG :=
else ifeq ($(BUILD_INPUTS),harbor)
GO_IMAGE_USED := $(GO_IMAGE)
ROCKY_IMAGE_USED := $(ROCKY_IMAGE)
MODULES_ARG :=
RPMS_IMAGE_USED := $(RPMS_IMAGE)
RTPENGINE_SRC_IMAGE_USED := $(RTPENGINE_SRC_IMAGE)
FFMPEG_SRC_IMAGE_USED := $(FFMPEG_SRC_IMAGE)
KAMAILIO_SRC_IMAGE_USED := $(KAMAILIO_SRC_IMAGE)
RPMS_ARGS :=
# the installs read the mounted snapshot only: nothing in an image build needs a network (the Go modules are the Harbor image's vendor tree)
NETWORK_ARG := --network=none
else
$(error BUILD_INPUTS is harbor or public)
endif

# The linter and the vulnerability scanner: the versions of tools/go.mod, checked by tools/go.sum (a Gitea runner has the Harbor tools
# image of packaging/tools.digest on its PATH and sets GOLANGCI_LINT=golangci-lint GOVULNCHECK=govulncheck).
GOLANGCI_LINT ?= go tool -modfile=tools/go.mod golangci-lint
GOVULNCHECK ?= go tool -modfile=tools/go.mod govulncheck

# 1 makes a test image and a test ISO, in which root can log in (packaging/appliance/README.md). Never for a release.
OSBC_TEST_ACCESS ?= 0

.PHONY: osbc-rpm test lint vulncheck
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

.PHONY: iso kamailio-image rtpengine-rpm sbc-image appliance-image integration integration-external bom release-check rpms-check rpms-public-image rtpengine-src-public-image ffmpeg-src-public-image kamailio-src-public-image

# Stops a strict build, with the commands to run, while the owner has not pushed the snapshot or a source image (digest=PENDING).
rpms-check:
	@if [ "$(BUILD_INPUTS)" = harbor ] && grep -q '^digest=PENDING' packaging/rpms.digest packaging/rtpengine-src.digest packaging/ffmpeg-src.digest; then \
		echo "packaging/rpms.digest, packaging/rtpengine-src.digest or packaging/ffmpeg-src.digest says digest=PENDING: the owner has to build and push the images and write their digests there (docs/BUILD-INPUTS.md section 3)" >&2; exit 1; fi
	@if [ "$(BUILD_INPUTS)" = harbor ] && [ "$(KAMAILIO_SRC_IMAGE_USED)" = "$(KAMAILIO_SRC_IMAGE)" ] && grep -q '^digest=PENDING' packaging/kamailio-src.digest; then \
		echo "packaging/kamailio-src.digest says digest=PENDING: the owner has to build and push the image and write its digest there (docs/BUILD-INPUTS.md section 3)" >&2; exit 1; fi

# BUILD_INPUTS=public only (the GitHub runners cannot reach Harbor): the same builder the owner refreshes the snapshot with, on the live repositories.
rpms-public-image:
	docker build -q $(PLATFORM_ARG) -t osbc-rpms-public:dev --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) -f packaging/rpms/Containerfile packaging

rtpengine-src-public-image:
	docker build -q $(PLATFORM_ARG) -t osbc-rtpengine-src-public:dev --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) -f packaging/rpms/public-rtpengine-src.Containerfile packaging

ffmpeg-src-public-image:
	docker build -q $(PLATFORM_ARG) -t osbc-ffmpeg-src-public:dev --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) -f packaging/rpms/public-ffmpeg-src.Containerfile packaging

kamailio-src-public-image:
	docker build -q $(PLATFORM_ARG) -t osbc-kamailio-src-public:dev --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) -f packaging/rpms/public-kamailio-src.Containerfile packaging

ifeq ($(BUILD_INPUTS),public)
PREREQ_IMAGES := rpms-public-image rtpengine-src-public-image ffmpeg-src-public-image kamailio-src-public-image
else
PREREQ_IMAGES := rpms-check
endif

kamailio-image: $(PREREQ_IMAGES)
	docker build -q $(PLATFORM_ARG) $(NETWORK_ARG) -t osbc-kamailio:dev --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) --build-arg RPMS_IMAGE=$(RPMS_IMAGE_USED) --build-arg KAMAILIO_SRC_IMAGE=$(KAMAILIO_SRC_IMAGE_USED) $(RPMS_ARGS) -f packaging/kamailio/Containerfile packaging

# Keep in step with RTPENGINE_TAG in packaging/rtpengine/Containerfile and the
# RTPENGINE_VERSION build arg in packaging/sbc/Containerfile.
RTPENGINE_VERSION := 26.3.1.5

# Builds the RPM when the pinned version is not in packaging/rtpengine/out, and when the files that go into it (the packaged configuration, the hardening
# drop-in, the spec) are not the ones it was built from: a stale RPM would put an old rtpengine.conf into every image.
rtpengine-rpm: $(PREREQ_IMAGES)
	@sh packaging/rtpengine/rpm-current.sh $(RTPENGINE_VERSION) || { sh packaging/rtpengine/build.sh $(PLATFORM_ARG) $(NETWORK_ARG) --build-arg ROCKY_IMAGE=$(ROCKY_IMAGE_USED) --build-arg RPMS_IMAGE=$(RPMS_IMAGE_USED) --build-arg RTPENGINE_SRC_IMAGE=$(RTPENGINE_SRC_IMAGE_USED) --build-arg FFMPEG_SRC_IMAGE=$(FFMPEG_SRC_IMAGE_USED) $(RPMS_ARGS) && sh packaging/rtpengine/rpm-current.sh record; }

# A medium that is signed with a key in a file is a test medium. Every other build with a version, or for the release key in Vault, is a release, and is refused here,
# before anything is built, while it would carry a key of development (packaging/release-keys.sh; the Containerfile asks again).
ifneq ($(SIGN_KEY),)
ifeq ($(SIGN_VAULT_KEY),)
OSBC_TEST_RELEASE := 1
endif
endif
# So is one in which root can log in: either switch makes a test build, and with the release key it is refused here.
ifeq ($(OSBC_TEST_ACCESS),1)
OSBC_TEST_RELEASE := 1
endif
ifneq ($(OSBC_VERSION)$(SIGN_VAULT_KEY),)
KEYS_REFUSED := $(shell OSBC_TEST_RELEASE="$(OSBC_TEST_RELEASE)" SIGN_VAULT_KEY="$(if $(SIGN_VAULT_KEY),1)" sh packaging/release-keys.sh 2>&1 || echo refused)
ifneq ($(KEYS_REFUSED),)
$(error $(KEYS_REFUSED))
endif
endif

RELEASE_ARGS = $(if $(filter 1,$(OSBC_TEST_RELEASE)),--build-arg OSBC_TEST_RELEASE=1) $(if $(OSBC_VERSION),--build-arg OSBC_RELEASE=1 --build-arg OSBC_VERSION=$(OSBC_VERSION) --build-arg OSBC_RELEASE_DATE=$(OSBC_RELEASE_DATE))

sbc-image: kamailio-image rtpengine-rpm
	docker build -q $(PLATFORM_ARG) $(NETWORK_ARG) $(RELEASE_ARGS) -t osbc-sbc:dev --build-arg RTPENGINE_VERSION=$(RTPENGINE_VERSION) --build-arg GO_IMAGE=$(GO_IMAGE_USED) --build-arg RPMS_IMAGE=$(RPMS_IMAGE_USED) $(RPMS_ARGS) $(MODULES_ARG) -f packaging/sbc/Containerfile .

# The package osbc alone, into packaging/osbc/out. The image has the same one installed. A release, of either: OSBC_VERSION=X.Y.Z OSBC_RELEASE_DATE=YYYY-MM-DD
osbc-rpm: kamailio-image rtpengine-rpm
	rm -f packaging/osbc/out/*.rpm
	docker build -q $(PLATFORM_ARG) $(NETWORK_ARG) --target osbc-rpm-export --output type=local,dest=packaging/osbc/out $(RELEASE_ARGS) --build-arg RTPENGINE_VERSION=$(RTPENGINE_VERSION) --build-arg GO_IMAGE=$(GO_IMAGE_USED) --build-arg RPMS_IMAGE=$(RPMS_IMAGE_USED) $(RPMS_ARGS) $(MODULES_ARG) -f packaging/sbc/Containerfile .

# The installer ISO (packaging/iso, docs/INSTALL.md), always strict. OSBC_VERSION, OSBC_RELEASE_DATE, OSBC_MIN_FROM, RELEASE_PUB, and SIGN_KEY or SIGN_VAULT_KEY
# (with VAULT_ADDR and VAULT_TOKEN in the environment).
iso: appliance-image osbc-rpm
	OSBC_TEST_ACCESS="$(OSBC_TEST_ACCESS)" OSBC_VERSION="$(OSBC_VERSION)" OSBC_RELEASE_DATE="$(OSBC_RELEASE_DATE)" OSBC_MIN_FROM="$(OSBC_MIN_FROM)" RELEASE_PUB="$(RELEASE_PUB)" SIGN_KEY="$(SIGN_KEY)" SIGN_VAULT_KEY="$(SIGN_VAULT_KEY)" OSBC_TEST_RELEASE="$(OSBC_TEST_RELEASE)" sh packaging/iso/build.sh

# The boot layer of the appliance (packaging/appliance) on the product image: builds the kernel module for the kernel the image carries and
# checks it. The disk itself is written by packaging/appliance/build.sh (root, loop devices). x86_64, the architecture the module is for.
appliance-image: sbc-image
	docker build -q --platform linux/amd64 $(NETWORK_ARG) --build-arg PRODUCT_IMAGE=osbc-sbc:dev --build-arg OSBC_TEST_ACCESS=$(OSBC_TEST_ACCESS) --build-arg RPMS_IMAGE=$(RPMS_IMAGE_USED) $(RPMS_ARGS) -t osbc-appliance:dev -f packaging/appliance/Containerfile packaging

# Needs Docker. Builds the images, then runs tests that use them.
integration: sbc-image
	go test -race -p 1 -count=1 -timeout 180m -tags integration ./cmd/osbc-api/... ./cmd/osbc-render/... ./internal/render/... ./internal/alarm/... ./internal/hostnet/... ./internal/ha/... ./internal/relay/... ./internal/siprec/... ./internal/snmpagent/...

# Needs Docker and the Internet: tests against programs that are not ours (Keycloak, Samba as an Active Directory domain controller), from public
# images and package archives. Not part of `integration`, whose strict run takes nothing from outside (docs/BUILD-INPUTS.md).
integration-external:
	go test -race -count=1 -timeout 40m -tags integration -run '^TestReal' -v ./internal/sso

# Regenerates the image bill of materials (docs/bom) from the image: run after `make sbc-image`, review the diff.
bom:
	sh packaging/bom/generate.sh osbc-sbc:dev

# Everything that must be true before a release (one target: a second `release-check:` line replaces the first one's commands):
# no draft, placeholder or internal address left in the legal documents; internal/license/vendor.pub is not the development key (run it in the
# release pipeline, after the production key is in place); internal/support/support.pub is not the test key; a loss of power at every place of a restore of the console and of its way back ends whole
# (the normal run of the tests has a sample); and the binary built with this version and release date says so (the linker
# ignores a -X it cannot place, so the built binary is asked). Usage: make release-check VERSION=1.2.3 RELEASE_DATE=2026-12-01
BUILDINFO := github.com/tftsr-llc/tftsr-osbc/internal/buildinfo
release-check:
	@test -n "$(VERSION)" -a -n "$(RELEASE_DATE)" || { echo "usage: make release-check VERSION=X.Y.Z RELEASE_DATE=YYYY-MM-DD" >&2; exit 2; }
	OSBC_RELEASE=1 go test -count=1 ./internal/hygiene
	OSBC_EVERY_CUT=1 go test -count=1 -run '^TestEveryCutEndsWhole$$' ./internal/console/host
	go test -count=1 -tags release -run TestReleaseBuildsDoNotTrustTheDevelopmentKey ./internal/license
	go test -count=1 -tags release -run TestReleaseBuildsDoNotSealForTheTestKey ./internal/support
	built=$$(go run -ldflags "-X $(BUILDINFO).Version=$(VERSION) -X $(BUILDINFO).ReleaseDate=$(RELEASE_DATE)" ./cmd/osbc-api version) \
		&& echo "$$built" | grep -qxF "osbc-api $(VERSION)" && echo "$$built" | grep -qxF "released: $(RELEASE_DATE)" \
		|| { echo "the built osbc-api does not carry version $(VERSION) released $(RELEASE_DATE)" >&2; exit 1; }
