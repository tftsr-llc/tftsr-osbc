#!/bin/sh
# Says whether the RTPEngine RPM in ./out was built from the files that go into it now: the packaged configuration, the hardening drop-in, the specs, patches and build steps.
# A stale RPM would put an old rtpengine.conf into every image of the SBC.
#
#   rpm-current.sh VERSION       exit 0 when ./out has the RPM of that version and it was built from the current files, 1 otherwise
#   rpm-current.sh record        write the digest of the current files next to the RPM (after a build)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out="${here}/out"
stamp="${out}/.inputs"

digest() {
    if command -v sha256sum >/dev/null 2>&1; then
        cat "${here}/rtpengine.conf" "${here}/rtpengine-hardening.conf" "${here}/rtpengine-forwarding.conf" "${here}/rtpengine-forwarding.service" "${here}/forwarding.sh" "${here}/start.sh" "${here}/rtpengine.spec" "${here}/rtpengine-mr26.3.1.5-tcp-close-race.patch" "${here}/rtpengine-mr26.3.1.5-redis-endpoint-log.patch" "${here}/rtpengine-mr26.3.1.5-reply-size.patch" "${here}/rtpengine-mr26.3.1.5-encoder-failure.patch" "${here}/rtpengine-mr26.3.1.5-asked-transcoding.patch" "${here}/rtpengine-mr26.3.1.5-keep-session.patch" "${here}/rtpengine-mr26.3.1.5-active-lets-calls-in.patch" "${here}/osbc-ffmpeg.spec" "${here}/Containerfile" "${here}/codecs-check.sh" "${here}/../ffmpeg-src.lock" "${here}/../rpms.lock" | sha256sum | cut -d' ' -f1
    else
        cat "${here}/rtpengine.conf" "${here}/rtpengine-hardening.conf" "${here}/rtpengine-forwarding.conf" "${here}/rtpengine-forwarding.service" "${here}/forwarding.sh" "${here}/start.sh" "${here}/rtpengine.spec" "${here}/rtpengine-mr26.3.1.5-tcp-close-race.patch" "${here}/rtpengine-mr26.3.1.5-redis-endpoint-log.patch" "${here}/rtpengine-mr26.3.1.5-reply-size.patch" "${here}/rtpengine-mr26.3.1.5-encoder-failure.patch" "${here}/rtpengine-mr26.3.1.5-asked-transcoding.patch" "${here}/rtpengine-mr26.3.1.5-keep-session.patch" "${here}/rtpengine-mr26.3.1.5-active-lets-calls-in.patch" "${here}/osbc-ffmpeg.spec" "${here}/Containerfile" "${here}/codecs-check.sh" "${here}/../ffmpeg-src.lock" "${here}/../rpms.lock" | shasum -a 256 | cut -d' ' -f1
    fi
}

case "${1:-}" in
record)
    printf '%s' "$(digest)" >"${stamp}"
    ;;
"")
    echo "usage: rpm-current.sh VERSION | record" >&2
    exit 2
    ;;
*)
    ls "${out}"/ngcp-rtpengine-"$1"-*.rpm >/dev/null 2>&1 || exit 1
    [ -f "${stamp}" ] || exit 1
    [ "$(cat "${stamp}")" = "$(digest)" ] || exit 1
    ;;
esac
