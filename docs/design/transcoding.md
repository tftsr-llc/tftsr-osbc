# Design: transcoding in the media relay

Status: design; the owner's decisions of 2026-12-25 are in section 11. Owner decision of 2026-12-24: OSBC must transcode before release. Facts below were read on 2026-12-24; what has not been
proven by a build or a test says so.

## 1. What changes, in short

- The relay is rebuilt with `with_transcoding=yes` (today `no`, `packaging/rtpengine/rtpengine.spec`). That also gives `play media`.
- A trunk may say which codecs the SBC can add for it. Without that, nothing is transcoded and the media path is as today.
- The license gates it. Emergency calls are not transcoded (section 6 has the one case worth a decision).

## 2. Libraries: how they get into the build

**The older statement is out of date.** [RTPENGINE-BUILD.md](../RTPENGINE-BUILD.md) and the roadmap say Rocky and EPEL do not ship the libraries. The EPEL 9
x86_64 repository metadata of 2026-12-24 lists `ffmpeg-free` 7.1.5-3.el9 (all `libav*-free` and `-devel` packages), `spandsp` 0.0.6-13.el9 (and `-devel`)
and `bcg729` 1.1.1-6.el9 (and `-devel`). Opus is in Rocky AppStream (`opus` 1.3.1, `opus-devel` in CRB). rtpengine `mr26.3.1.5` wants libavcodec,
libavfilter, libavformat, libavutil, libswresample, libswscale, spandsp, opus, a MariaDB client, and takes bcg729 when it finds it
(`utils/gen-common-flags`, `utils/gen-bcg729-flags`).

**Spike of 2026-12-25** (throwaway container, **aarch64**, live repositories; not the pinned snapshot, not an RPM, not x86_64): FFmpeg 7.1.6 built
audio-only is 2.2 MiB of libraries, and rtpengine `mr26.3.1.5` with its two patches builds and runs against it with spandsp and bcg729. `--codecs` gives
PCMU, PCMA, G722, opus, G729, G729a, telephone-event, CN, red and X-L16 as supported. A PCMU caller against a callee that takes only PCMA, G722, opus or
G729 heard its own tone back (encode and decode), and `play media` of a WAV file was heard. Not tried: DTMF, T.38, SRTP, `codec-strip-all` together with
`codec-transcode`, kernel mode, load.

Two ways:

| | A. EPEL `ffmpeg-free` | B. own audio-only FFmpeg (**chosen**) |
|---|---|---|
| Work | list the packages in `packaging/rpms.list`, refresh the snapshot | a pinned FFmpeg source image (like `osbc-rtpengine-src`), a build stage, a package `osbc-ffmpeg-libs` |
| Image | about 150 more packages, about 400 MiB installed (Mesa, LLVM, video, OCR and Samba libraries come along). Estimated from the metadata with a simple resolver, not measured by a build. `osbc-sbc:dev` is 761 MB today | 2.2 MiB; with spandsp, bcg729 and the image libraries spandsp needs (libtiff, libjpeg, libwebp, jbigkit) about 5 MiB |
| Attack surface | every decoder of a general FFmpeg is loaded into the process that reads hostile RTP, including AMR (`opencore-amr`) | only the decoders we name |
| Security updates | Fedora/EPEL, through the normal snapshot refresh | ours: watch FFmpeg releases, bump the pin, rebuild |

B: `--disable-everything --disable-autodetect --disable-programs --disable-network --disable-doc`, then only: PCM mu-law and A-law, G.722, libopus
(encoders and decoders), comfort noise, 16-bit PCM, `libswresample`, the WAV demuxer and the file protocol for prompts; no filters are needed. The spike's
configure line adds `--disable-avdevice --disable-postproc --disable-x86asm --enable-libopus`; the man page target is left out (`pandoc`). The source is a release tarball whose upstream signature the image script checks (`ffmpeg-7.1.6.tar.xz`, sha256
`d1406dea139dba8b99409d78222272fe25fe30cc5dad7e11c70874f45e4ed17f`, signed by `FCF986EA15E6E293A5644F10B4322F04D67658D8`), pinned by digest and the tarball's hash. spandsp, opus and bcg729
come from the snapshot in both cases.

Either way:

- `packaging/rpms.list`: build set gets `spandsp-devel`, `bcg729-devel` (and for A the `libav*-free-devel`), runtime set gets the libraries.
- **The owner has to push** a new RPM snapshot, and for B the FFmpeg source image ([BUILD-INPUTS.md](../BUILD-INPUTS.md) section 3). Until then the
  strict build stops at `digest=PENDING`.
- The source RPMs (or tarballs) of the new libraries join the corresponding source we offer ([CODE-LICENSING.md](../CODE-LICENSING.md) section 4).
- `rtpengine-hardening.conf` stays as it is, `MemoryDenyWriteExecute` included: to be proven by the live test.

## 3. Codecs, licences and patents

| Codec | Implementation | Licence | Patents (source) |
|---|---|---|---|
| G.711 mu-law, A-law | FFmpeg | FFmpeg: LGPL-2.1+, GPL if GPL parts are enabled ([ffmpeg.org/legal](https://www.ffmpeg.org/legal.html)); EPEL builds it GPL-3.0+ | a 1972 standard, any patent long expired (inference, no statement looked up) |
| G.722 | FFmpeg; spandsp is LGPL-2.1 for the library, GPL-2 for tests ([COPYING](https://raw.githubusercontent.com/freeswitch/spandsp/master/COPYING)) | as above | a 1988 standard, older than any patent term (inference, no statement looked up) |
| Opus | libopus | BSD | royalty-free patent licences, granted to everyone, ending for who sues over Opus ([opus-codec.org/license](https://opus-codec.org/license/)) |
| G.729 A | bcg729 | GPL-3.0, or a paid licence from Belledonne ([README](https://raw.githubusercontent.com/BelledonneCommunications/bcg729/master/README.md)) | Belledonne: patents of Annex A/B expired by November 2016. A secondary report says the Sipro pool went royalty-free on 2017-01-01; Sipro's own statement was not retrieved |

FFmpeg itself makes no patent promise ([ffmpeg.org/legal](https://www.ffmpeg.org/legal.html)). This is not legal advice.

AMR, AMR-WB and EVS are out of scope (patent licences; CODE-LICENSING.md section 4). With way A the relay could probably decode AMR anyway: the config
validator must refuse it, which is a second reason for way B.

**AGPL.** rtpengine is GPL-3+ with an OpenSSL exception (`debian/copyright`). FFmpeg (LGPL or GPL-3+), spandsp (LGPL-2.1), bcg729 (GPL-3.0) and opus (BSD)
can all be combined in a GPLv3 program. The OSBC programs stay separate processes that speak the control protocol to the relay: aggregation, as today.
No cgo, no linking from Go.

## 4. Configuration, API, GUI

One new trunk field, in the style of `allowed_codecs`:

    "transcode_codecs": ["PCMU", "PCMA"]

- Meaning: codecs the SBC **adds** to what this trunk is offered when the other side did not offer them. The relay transcodes only if the trunk picks an
  added one; if it picks one of the caller's, media is forwarded as today (kernel forwarding included).
- Values: the closed set `PCMU`, `PCMA`, `G722`, `opus`, `G729` (any case, no repeats). Each must also be allowed by the trunk's `allowed_codecs` if it
  has one. Anything else is refused by validation: the name goes into relay flags.
- Rendering: `codec-transcode-<name>` after the trunk's `codec-strip-all codec-except-*` flags (`internal/render/tls.go`, `codecFlags`). The relay takes
  care of the answer and of re-INVITEs; that is to be proven, not assumed.
- Of what the SBC sends, only this flag can start a transcoder (other control commands, such as play media, can too; the SBC does not send them yet). The relay is patched so that two descriptions that merely disagree pass through
  (`rtpengine-mr26.3.1.5-asked-transcoding.patch`); before this work goes live, its media path for asked calls needs fuzzing with hostile RTP.
- The script's own check, which refuses 488 an offer with no allowed codec (`osbc_codecs`), must let it through when the destination trunk can transcode
  one in, and must still check the answer.
- Trunk failover keeps one media session, so a trunk whose `transcode_codecs` differ is left out of the emergency chain like one whose `allowed_codecs`
  differ, with the same warning.
- API: the field follows from the config schema (`schema_docs.go`); status gets the number of calls being transcoded and the licensed number; metrics the
  same. GUI and CLI: the field on the trunk form, the two numbers on the status page. An alarm `transcoding.limit`.
- `allowed_codecs` alone keeps its meaning. A config without `transcode_codecs` renders byte for byte as today.

## 5. License

- **Feature.** `transcode_codecs` without the `transcoding` feature fails the render with `ErrNotLicensed`, as `siprec` does. The free tier never
  transcodes. Grace states keep it.
- **Number (decided, built).** `limits.transcoding_sessions` in `pkg/licensefile` (a `Limit`, only with the feature, `"unlimited"` for psap only).
  Absent: unlimited for psap, the sessions for lab and evaluation, none for business. The license server writes the number sold (packs of 10). A verifier
  without the field refuses the whole file, so it is in before the first release. Branches `feat/transcoding-license` (on `feat/release-keys-console`)
  and `feat/transcoding-sessions` (license server). The counting below is not built.
- **Counting.** A call counts when it is actually transcoded (the answer picked an added codec), not when a codec was offered. At the limit the SBC stops
  adding codecs to new calls, counts it and raises the alarm; calls that need no transcoding are not affected, and no running call is touched. Calls
  answered at the same moment may overshoot by a few: accept and report it rather than cut one.
- **PSAP.** Every PSAP license carries `transcoding`, with no number (license server `psap()`, `origin/main`): no cap applies.

## 6. Emergency calls (911)

**Decided: transcode an emergency call only as a rescue, opt-in,** where the call would otherwise have no audio.

- Otherwise nothing is added to an emergency call, whatever `transcode_codecs` says: TTY/TDD tones can be damaged by a lossy codec, and transcoding
  adds delay and a CPU path that can be overloaded.
- The opt-in is a trunk field of its own, `transcode_rescue` (PSAP trunks). It adds PCMU and PCMA after the caller's codecs, so the relay transcodes only
  when the trunk takes none of the caller's. That this is what the relay does, and that the order holds, is to be proven by the media test.
- The license number never refuses a rescue; the feature is still needed.

## 7. A spoken message to the dispatcher

The owner's ruling: when an answered call has no audio path, tell the dispatcher and then end it; if the message cannot be played, end it anyway.

- Play with the relay: `play media` (Kamailio `rtpengine_play_media`) with a `file`, selected by the dispatcher side's tag. The prompt is a short WAV
  (8 kHz, mono) in the package under `/usr/share/osbc/prompts/`, readable by the relay's user. The path is fixed; nothing from SIP goes into it.
- It works only when the relay holds the dispatcher's side of the session. If the SBC refused the SDP before the relay took it, the relay cannot reach the
  dispatcher. To be settled by a lab test per refusal reason (unsupported codec, encryption refused, relay error).
- The other route (the SBC sends G.711 itself) is only for what the relay cannot do and works only if the dispatcher's side takes G.711. Not proposed for
  the first slice: with transcoding built the relay covers the codec cases.
- The end of the call is delayed by the length of the prompt, by a timer, never by blocking a signalling worker. If the play command fails, end at once.
- A BYE or a person ending the call during the prompt wins, as everywhere.

## 8. Capacity

Transcoded streams leave kernel forwarding and use user-space CPU (rtpengine `ng_control_protocol.md`, `transcode`). Nothing is known yet about calls per
core: measure G.711 to Opus, G.722 and G.729 before stating a number in [SYSTEM-REQUIREMENTS.md](../SYSTEM-REQUIREMENTS.md). Relay memory and the
`delete-delay` behaviour are to be measured again.

## 9. Test plan

1. Unit: config validation; rendered flags per trunk; emergency calls render none; a config without the field renders as before; license gate, the new
   limit, decoding of old and new license files.
2. Build: `rtpengine --codecs` lists exactly the expected codecs as fully supported, and no others (AMR, EVS absent).
3. Integration, real media: per pair of PCMU, PCMA, G722, opus, G729 a call with a tone, the far end decodes the frequency; DTMF events pass; SRTP on one
   side; re-INVITE, hold, late offer, parallel forking, trunk failover; SIPREC of a transcoded call; `allowed_codecs` together with `transcode_codecs`.
4. The limit: call 11 of 10 is not transcoded, alarm raised, call 1 to 10 untouched; an emergency call unaffected.
5. Prompt: heard by the dispatcher side, then BYE; play failure ends at once.
6. HA takeover during a transcoded call (the restored relay session must still transcode). Kernel mode with mixed calls.
7. Hostile media: malformed RTP and Opus and G.729 payloads against the transcoding path; load test for CPU.

## 10. Effort, in pieces (each a pull request; S, M, L are relative)

| # | Piece | Size | Needs |
|---|---|---|---|
| 1 | Spike: build rtpengine with transcoding against EPEL libraries in a throwaway container, list codecs | S | no other integration run |
| 2 | (done) Way B: FFmpeg source image, package, hygiene tests; or way A: snapshot lines | L (B), S (A) | question 1; owner's Harbor push |
| 3 | (done) Spec and image: transcoding on, spandsp, bcg729, codec list test; docs (RTPENGINE-BUILD, BUILD-INPUTS, ROADMAP) | M | 2 |
| 4 | Config `transcode_codecs`, render, script codec check, emergency exclusion | M | 3 |
| 5 | License: feature gate | S | 4 |
| 6 | License: number (`pkg/licensefile`, license server, counting, alarm) | M | question 2 |
| 7 | API, metrics, GUI, CLI, manual | M | 4, 6 |
| 8 | Prompt to the dispatcher | M | 3; the no-call-drops work; question 6 |
| 9 | Live media, HA, load and hostile-input tests | L | 4 |

## 11. Owner decisions (2026-12-25) and open questions

1. FFmpeg: **our own audio-only build.**
2. The number of transcoded sessions **is a license field and is enforced** (business: the bought number, in tens; PSAP: unlimited), before the first
   release.
3. Emergency calls: **only as a rescue**, opt-in (section 6).
4. G.729 is **part of `transcoding`**, no feature of its own.

5. The spoken message: a **synthetic English voice**, "This call has no audio and will be disconnected. Call back the caller now."; sites can
   replace the file ([packaging/prompts](../../packaging/prompts/README.md)).

Open for the wiring piece: where a site puts its own file on the locked appliance, so that an upgrade keeps it.
