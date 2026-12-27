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
- The full run found that a description could end the transcoding relay, and every call with it. Two patches (relay release 6): encoder failures and
  huge packet times no longer end the process; the relay transcodes only when a flag asks. Tests: `internal/render/relay_transcoder_integration_test.go`.
- Security review of those patches, fixed (relay release 7): no T.38 gateway from two descriptions; telephone-event that the other end does not list is
  forwarded; a packet time above 200 ms is dropped where the description is read. Probe tool: `test/mediaprobe`.
- Tests (`internal/hygiene/transcoding_test.go` and the input tests), written first; documents and third-party list updated.

## Testing Needed

- Done: the two images are pushed, verified and pinned; the strict image build passes with them (built under separate tags).
- `make integration` with the patched relay: the last full run predates the patches and failed on the relay crash. Run it again.
- Fuzzing of the media path of calls that did ask for transcoding, with hostile RTP, before any trunk setting can ask.
- Appliance and ISO build with the new snapshot.
- Later pieces: media tests of actual transcoding, DTMF, T.38, SRTP, kernel mode, load.
- After the merge of main and the forced upgrade (2026-12-27, relay release 8: the keep-session patch next to the two transcoding patches): the relay has
  not been built. `make integration` must build it and run everything, the recording tests included: the recording legs were never run against a relay
  with transcoding.
- Upgrades now move the relay's libraries too (`osbc-ffmpeg-libs`, `spandsp`, `bcg729`, `libtiff`, `libjpeg-turbo`, `libwebp`, `jbigkit-libs`), and the
  media holds them (13 packages). Unit tests only. Not run: the ISO build, and on a lab SBC an upgrade from a release without them, its way back, and the
  next upgrade after that. A fixed `osbc-ffmpeg-libs` needs a higher release number in `osbc-ffmpeg.spec`, or an upgrade does not take it.
- After review: library versions that differ from the kept release no longer refuse an upgrade, a newer installed library is lowered, the relay requires
  each library at least at its build version (`rpm -q` in the spec: not built yet), and a change of the FFmpeg build must raise its release.
