# NOT strict, and only for `make BUILD_INPUTS=public` (the GitHub runners cannot reach Harbor; docs/BUILD-INPUTS.md): the RTPEngine source image that
# the owner keeps in Harbor, made on the runner from git with the same layout (/src the tree without symlinks, /COMMIT, /TAG). The commit must still be
# the one of packaging/rtpengine/Containerfile. This is the only file that clones; the strict builds never use it. Build context: packaging/.
ARG ROCKY_IMAGE=harbor.tftsr.com/osbc-build/rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4
FROM ${ROCKY_IMAGE} AS clone
ARG RTPENGINE_TAG=mr26.3.1.5
ARG RTPENGINE_COMMIT=1bbbe15c5d7646a02a38fbbb75cd83c3306956ae
RUN dnf -y install git-core && dnf clean all
RUN set -eux; \
    git clone --quiet --branch "${RTPENGINE_TAG}" https://github.com/sipwise/rtpengine.git /clone; \
    [ "$(git -C /clone rev-parse HEAD)" = "${RTPENGINE_COMMIT}" ] || { echo "the tag ${RTPENGINE_TAG} is not the commit ${RTPENGINE_COMMIT}" >&2; exit 1; }; \
    mkdir -p /out/src; \
    git -C /clone archive --format=tar HEAD | tar -x -C /out/src; \
    find /out/src -type l -delete; \
    echo "${RTPENGINE_COMMIT}" > /out/COMMIT; \
    echo "${RTPENGINE_TAG}" > /out/TAG

FROM scratch
COPY --from=clone /out/ /
