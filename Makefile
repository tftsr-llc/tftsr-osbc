.PHONY: test lint
test:
	go test -race -count=1 ./...
lint:
	go vet ./...
	test -z "$$(gofmt -l .)"
	golangci-lint run ./...
	golangci-lint run --build-tags integration ./...

.PHONY: kamailio-image rtpengine-rpm sbc-image integration bom release-check

kamailio-image:
	docker build -q -t osbc-kamailio:dev -f packaging/kamailio/Containerfile packaging/kamailio

# Keep in step with RTPENGINE_TAG in packaging/rtpengine/Containerfile and the
# RTPENGINE_VERSION build arg in packaging/sbc/Containerfile.
RTPENGINE_VERSION := 26.3.1.5

# Builds the RPM only when one of the pinned version is present; a stale RPM of
# another version in packaging/rtpengine/out is not reused.
rtpengine-rpm:
	@ls packaging/rtpengine/out/ngcp-rtpengine-$(RTPENGINE_VERSION)-*.rpm >/dev/null 2>&1 || sh packaging/rtpengine/build.sh

sbc-image: kamailio-image rtpengine-rpm
	docker build -q -t osbc-sbc:dev --build-arg RTPENGINE_VERSION=$(RTPENGINE_VERSION) -f packaging/sbc/Containerfile .

# Needs Docker. Builds the images, then runs tests that use them.
integration: sbc-image
	go test -race -count=1 -timeout 40m -tags integration ./internal/render/...

# Regenerates the image bill of materials (docs/bom) from the image: run after `make sbc-image`, review the diff.
bom:
	sh packaging/bom/generate.sh osbc-sbc:dev

# Fails while any draft, placeholder or internal address is left in the legal documents: run before publishing.
release-check:
	OSBC_RELEASE=1 go test -count=1 ./internal/hygiene

# Fails while internal/license/vendor.pub is the development key: run it in the release pipeline, after the production key is in place.
release-check:
	go test -count=1 -tags release -run TestReleaseBuildsDoNotTrustTheDevelopmentKey ./internal/license
