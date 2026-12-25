# NOT strict, and only for `make BUILD_INPUTS=public` (the GitHub runners cannot reach Harbor; docs/BUILD-INPUTS.md): the FFmpeg source image that
# the owner keeps in Harbor, made on the runner from ffmpeg.org. The tarball must have the pinned hash of packaging/rtpengine/Containerfile,
# which was pinned after its signature had been checked. Build context: packaging/.
ARG ROCKY_IMAGE=harbor.tftsr.com/osbc-build/rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4
FROM ${ROCKY_IMAGE} AS fetch
ARG FFMPEG_VERSION=7.1.6
ARG FFMPEG_SHA256=d1406dea139dba8b99409d78222272fe25fe30cc5dad7e11c70874f45e4ed17f
RUN set -eux; \
    mkdir -p /out; \
    curl -fsSL --proto '=https' --tlsv1.2 -o "/out/ffmpeg-${FFMPEG_VERSION}.tar.xz" "https://ffmpeg.org/releases/ffmpeg-${FFMPEG_VERSION}.tar.xz"; \
    echo "${FFMPEG_SHA256}  /out/ffmpeg-${FFMPEG_VERSION}.tar.xz" | sha256sum -c -; \
    echo "${FFMPEG_VERSION}" > /out/VERSION

FROM scratch
COPY --from=fetch /out/ /
