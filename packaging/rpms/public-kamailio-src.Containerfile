# NOT strict, and only for `make BUILD_INPUTS=public` (the GitHub runners cannot reach Harbor; docs/BUILD-INPUTS.md): the Kamailio source image that
# the owner keeps in Harbor, made on the runner from git with the same layout (/src the tree without symlinks, /COMMIT, /TAG). The commit must still be
# the one of packaging/kamailio/Containerfile. Build context: packaging/.
ARG ROCKY_IMAGE=harbor.tftsr.com/osbc-build/rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4
FROM ${ROCKY_IMAGE} AS clone
ARG KAMAILIO_TAG=6.1.5
ARG KAMAILIO_COMMIT=aab4e3d6d157bdf09bd7a6512cfec70a4f2b5477
RUN dnf -y install git-core && dnf clean all
RUN set -eux; \
    git clone --quiet --branch "${KAMAILIO_TAG}" https://github.com/kamailio/kamailio.git /clone; \
    [ "$(git -C /clone rev-parse HEAD)" = "${KAMAILIO_COMMIT}" ] || { echo "the tag ${KAMAILIO_TAG} is not the commit ${KAMAILIO_COMMIT}" >&2; exit 1; }; \
    mkdir -p /out/src; \
    git -C /clone archive --format=tar HEAD | tar -x -C /out/src; \
    find /out/src -type l -delete; \
    echo "${KAMAILIO_COMMIT}" > /out/COMMIT; \
    echo "${KAMAILIO_TAG}" > /out/TAG

FROM scratch
COPY --from=clone /out/ /
