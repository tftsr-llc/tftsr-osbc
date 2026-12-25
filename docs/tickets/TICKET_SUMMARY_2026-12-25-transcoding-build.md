# Transcoding: the media relay is built with it

## Description

OSBC must transcode before release (owner decision 2026-12-24). This piece builds the media relay with transcoding: our own audio-only FFmpeg as a new
pinned build input, spandsp and bcg729 from the RPM snapshot. No trunk setting asks the relay to transcode yet, so call handling is not meant to change.
Design: [transcoding.md](../design/transcoding.md).

## Acceptance Criteria

- The relay reports exactly G.711, G.722, Opus, G.729 (with telephone-event, CN, red and X-L16); no AMR, no EVS. The RPM build fails otherwise.
- FFmpeg comes from the release tarball, pinned by sha256, its upstream signature checked with a committed, pinned key; only the named codecs are compiled in.
- A strict build reads nothing from the network; the two new or changed inputs are pinned by digest in the owner's Harbor.
- A pull request cannot be merged while a digest is PENDING.

## Work Implemented

- `packaging/rpms.list`: `spandsp-devel`, `bcg729-devel` (build), `spandsp`, `bcg729` (image). `packaging/rpms.lock` rewritten by the snapshot builder: 9 RPMs
  added, 35 removed, no version changed. The removed ones (cloud-init, sudo, DHCP client and their libraries) are no longer in `packaging/rpms.list` since the
  locked-appliance change; the old lock still carried them.
- New input `osbc-ffmpeg-src`: `scripts/build-input-images.sh ffmpeg-src` (and `--verify`), `packaging/ffmpeg-src.lock` and `.digest`, `packaging/ffmpeg-key/`,
  CI fetch step, Makefile and public-build variant.
- `packaging/rtpengine/osbc-ffmpeg.spec` (packages `osbc-ffmpeg-libs`, `osbc-ffmpeg-devel`), `codecs-check.sh`, `rtpengine.spec` built with transcoding
  (release 4), the SBC image installs `osbc-ffmpeg-libs`.
- Tests (`internal/hygiene/transcoding_test.go` and the input tests), written first; documents and third-party list updated.

## Testing Needed

- Owner: push the two images, `--verify` them, pin the digests (`packaging/rpms.digest`, `packaging/ffmpeg-src.digest`, the Containerfiles, the Makefile).
- Then `make sbc-image` and `make integration` with the new relay. Not run yet: the integration suite against a relay built with transcoding.
- Appliance and ISO build with the new snapshot.
- Later pieces: media tests of actual transcoding, DTMF, T.38, SRTP, kernel mode, load.
