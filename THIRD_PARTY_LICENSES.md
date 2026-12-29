# Third-party software and bill of materials

OSBC itself is AGPL-3.0-only ([LICENSE](LICENSE), [NOTICE](NOTICE)). This file lists everything else that OSBC builds
on, runs, ships in its images, or uses to build and test it, with the license each one is under. The license field is
the one the packager declares; it must be re-checked before every release (the owner re-reads the final list against each project's own license statement). The
machine-readable list for the image is [docs/bom/osbc-sbc-image-rpms.tsv](docs/bom/osbc-sbc-image-rpms.tsv), generated
by `make bom` from the image itself (re-run it when the image changes).

## 1. Our source code

| Component | License | Notes |
|---|---|---|
| `tftsr-osbc` (everything under `cmd/`, `internal/`, `test/`, docs, build files) | AGPL-3.0-only | Contributions under the CLA ([CLA.md](CLA.md)). |
| Go standard library and runtime (linked into our binaries) | BSD-3-Clause | |
| `github.com/cloudflare/circl` `v1.6.5` (package `sign/ed448` and what it uses: `ecc/goldilocks`, `math/...`, `internal/...`) | BSD-3-Clause | Ed448 signatures for NENA i3 LogEvents (Go's standard library has no Ed448). Linked into the binaries that import `internal/i3log`. Its license text, with the Go authors' text that covers parts of it, is `packaging/licenses/circl-LICENSE`. |
| `golang.org/x/crypto` `v0.54.0` (package `cryptobyte` only) | BSD-3-Clause | Required by circl's `sign/ed448`. Text: `packaging/licenses/x-crypto-LICENSE`. |
| `golang.org/x/sys` `v0.47.0` | BSD-3-Clause | Named in `go.mod` because circl's own `go.mod` requires it; no package of it is built into our binaries. |
| Every other Go dependency | | None. Add every future module here, with its version (a test compares the versions with `go.mod`). |
| `packaging/rtpengine/rtpengine.spec` | **GPL-3.0-only** | Derived from the upstream `el/rtpengine.spec` (Sipwise, GPL-3.0). It stays GPL-3.0-only and carries that license header; it is not relicensed to the AGPL (the two licenses may be combined, AGPL-3.0 section 13). |
| `packaging/rpm-keys/RPM-GPG-KEY-kamailio`, `RPM-GPG-KEY-Rocky-9`, `RPM-GPG-KEY-EPEL-9` | third-party data | The public signing keys of the Kamailio, Rocky Linux and EPEL RPM repositories, used to verify packages. Not our work; included unmodified, their fingerprints are pinned in `packaging/rpm-keys/FINGERPRINTS` and checked at build time. |
| `packaging/ffmpeg-key/ffmpeg-devel.asc` | third-party data | The public release signing key of the FFmpeg project, used to verify the source tarball. Not our work; included unmodified, its fingerprint and sha256 are pinned by a test. |
| `packaging/prompts/no-audio.wav` | CMU Flite license (permissive, `packaging/prompts/LICENSE.flite`) | A spoken message made with the CMU flite 2.2 synthesiser and its `slt` voice (`packaging/prompts/README.md`). The engine is not shipped. |
| `packaging/rpms/upstream/*.repo` | third-party configuration | Describe the upstream repositories the RPM snapshot is made from; short configuration text. |

## 2. Run-time components in the SBC image (separate programs, not linked with our code)

Our programs talk to Kamailio and RTPEngine over sockets and generate their configuration; the generated
`kamailio.cfg`, `routes.cfg` and `osbc-egress.js` are data and scripts they interpret. They are distributed together in
one image (an "aggregate"), each under its own license.

| Component | Version in the image | License (as declared) | Source |
|---|---|---|---|
| Kamailio (SIP server) | 6.1.5 | GPL-2.0-or-later per the upstream file headers checked (see the notes below; the RPM field declares the narrower `GPL-2.0`, which we also meet); the project's own statement is in [COPYING](https://github.com/kamailio/kamailio/blob/6.1/COPYING) | Project: https://www.kamailio.org, source: https://github.com/kamailio/kamailio (tag 6.1.5), and the source RPMs. **The `tm` module is modified**: rebuilt from the pinned, hash-verified tag with `packaging/kamailio/kamailio-6.1.5-tm-late-provisional.patch` (upstream fix, backported) and `packaging/kamailio/kamailio-6.1.5-tm-wait-match.patch` (our own change); see docs/KAMAILIO-BUILD.md. Everything else is the released package |
| RTPEngine (media relay) | mr26.3.1.5 | GPL-3.0-only | https://github.com/sipwise/rtpengine (we build an RPM from the pinned, hash-verified tag, **modified**: upstream master fixes are backported in `packaging/rtpengine/rtpengine-mr26.3.1.5-tcp-close-race.patch`; see docs/RTPENGINE-BUILD.md) |
| FFmpeg libraries for the media relay (`osbc-ffmpeg-libs`: our audio-only build of the unmodified release) | 7.1.6 | LGPL-2.1-or-later | https://ffmpeg.org (release tarball, pinned by sha256 in `packaging/ffmpeg-src.lock`; configure line in `packaging/rtpengine/osbc-ffmpeg.spec`) |
| spandsp (G.722 and telephony DSP, used by the media relay) | 0.0.6 | LGPL-2.1-only for the library | the EPEL source RPM |
| bcg729 (G.729, used by the media relay) | 1.1.1 | GPL-3.0-or-later | https://github.com/BelledonneCommunications/bcg729 (and the EPEL source RPM) |
| Opus (used by the media relay) | 1.3.1 | BSD-3-Clause | https://opus-codec.org (and the Rocky source RPM) |
| RTPEngine kernel module `nft_rtpengine` (optional in-kernel forwarding; built per kernel by the appliance image, source in the `ngcp-rtpengine-kmod-src` package) | mr26.3.1.5 | GPL-3.0-only as part of RTPEngine; the module declares `MODULE_LICENSE("GPL")` | https://github.com/sipwise/rtpengine (`kernel-module/` from the same tag, copied unmodified) |
| chrony (NTP client, installed in the image with a configuration of ours) | 4.8 | GPL-2.0-only | https://chrony-project.org (and the Rocky source RPM) |
| Valkey (the session database of the media relay on a pair, from Rocky's AppStream, unmodified, with a configuration of ours) | 8.1.10 | BSD-3-Clause (the package declares BSD-3-Clause AND BSD-2-Clause AND MIT AND BSL-1.0) | https://valkey.io (and the Rocky source RPM); its license files are in `/usr/share/licenses/valkey/` |
| Rocky Linux 9 base system | 9.9 | many (see the TSV: mostly GPL, LGPL, MIT, BSD) | https://rockylinux.org, https://download.rockylinux.org/pub/sources/9/ |
| EPEL libraries for RTPEngine | hiredis (BSD), libwebsockets (as declared in the TSV: LGPLv2 and Public-Domain and BSD and MIT and Zlib), mosquitto (EPL-2.0) | as declared | Fedora EPEL source RPMs |
| OpenSSL | 3.5.x | Apache-2.0 | Rocky |

**Obligations, and where we stand (no image has been published yet, so none of this is claimed as done):**

- *License texts.* Many packages in the image ship no license file (the base image sets `tsflags=nodocs`, and 98 of the 244 packages
  install no file under `/usr/share/licenses`; Kamailio and our RTPEngine RPM are among them). **Before the first image is published:** change the
  RTPEngine spec to `%license LICENSE`, add any other missing GPL texts to the image (Kamailio's, Duktape's and RTPEngine's are installed in `/usr/share/licenses/osbc/`), and add a build check that fails when a GPL
  package has an empty `rpm -qL`.
- *Corresponding source.* For GPL-2.0 and GPL-3.0 parts we distribute commercially, the license requires the source to accompany the image
  or a written offer (GPLv2 section 3(b); a link to a download site is not enough, and Rocky removes superseded versions). **Before
  the first image is published:** mirror the exact source RPMs of every release (Kamailio, RTPEngine, the Rocky and EPEL packages) next
  to the image, and ship a `WRITTEN-OFFER` file in it, valid three years. Until then the image must not be distributed outside the project.
- *Modification, no linking.* We modify one module of Kamailio, `tm`: the SBC loads `/usr/lib64/osbc/kamailio/tm.so` (in the package `osbc`), built from the tag 6.1.5 plus
  `packaging/kamailio/kamailio-6.1.5-tm-late-provisional.patch` (upstream commit, listed in its header, GPL-2.0-or-later, applied 2026-12-25) and
  `packaging/kamailio/kamailio-6.1.5-tm-wait-match.patch` (our own change, GPL-2.0-or-later, applied 2026-12-25). The corresponding source of that module is the tag
  **and** the two patches and `packaging/kamailio/Containerfile`: they must be in the source mirror above. We do modify RTPEngine: the package is the upstream tag plus
  `packaging/rtpengine/rtpengine-mr26.3.1.5-tcp-close-race.patch` (upstream commits, GPL-3.0, listed in its header, applied 2026-12-08) and `packaging/rtpengine/rtpengine-mr26.3.1.5-redis-endpoint-log.patch` (our own change, GPL-3.0, applied 2026-12-09: three error messages that no longer print a Redis endpoint, which holds a password) and `packaging/rtpengine/rtpengine-mr26.3.1.5-reply-size.patch` (our own change, GPL-3.0, applied 2026-12-24: an answer that is too large for the control protocol is an error and no longer ends the process), `packaging/rtpengine/rtpengine-mr26.3.1.5-encoder-failure.patch` (our own change, GPL-3.0, applied 2026-12-25: a description that makes an encoder fail, or a huge packet time, no longer ends the process), `packaging/rtpengine/rtpengine-mr26.3.1.5-asked-transcoding.patch` (our own change, GPL-3.0, applied 2026-12-25: the relay transcodes only when the SBC asks, never because two descriptions disagree), `packaging/rtpengine/rtpengine-mr26.3.1.5-keep-session.patch` (our own change, GPL-3.0, applied 2026-12-24: a session from the session database that cannot be loaded no longer ends the version that was there) and `packaging/rtpengine/rtpengine-mr26.3.1.5-active-lets-calls-in.patch` (our own change, GPL-3.0, applied 2026-12-29: calls are answered while the relay writes every session to the peer). The
  corresponding source of the package is therefore the tag **and** the patch and spec: they must be in the source mirror above.
  We write no Kamailio module of our own, and our programs do not link with them. Our generated `osbc-egress.js` runs inside Kamailio's
  JavaScript module and calls Kamailio through its KEMI bindings (`KSR.*`); the FSF treats such bindings as a possible form of linking.
  This is harmless when the Kamailio modules involved are GPL-2.0-or-later. Checked against upstream's 6.1 tree on 2026-11-28: `COPYING` says "The GPL applies to this copy of Kamailio software",
  and the core (`src/main.c`, `src/core/kemi.c`, the KEMI binding layer our script uses), the `pv` module (the `KSR.pv.*` calls our script makes), the `dialog` module and the `app_jsdt` module carry "either version 2 of the License, or (at your option) any later version" notices (SPDX `GPL-2.0-or-later` where
  present). That is a spot check of the files that matter here, not of every file: the authoritative text is upstream's, linked above, and the RPM's narrower `GPL-2.0` field is the conservative reading.
- *Go.* The Go standard library is BSD-3-Clause: when Go binaries go into an image, ship Go's `LICENSE` and `PATENTS` files with them.
- *Per architecture.* The package list in `docs/bom/` is for one architecture (aarch64 plus noarch today); generate one per release
  architecture (x86_64 too).

Two notice duties, checked in the `osbc-sbc:dev` image on 2026-11-28:

- *Duktape (MIT), done.* The JavaScript engine behind Kamailio's `app_jsdt` module (Duktape 2.7.0) is compiled into `app_jsdt.so`. The MIT license requires its copyright and permission notice to accompany
  copies, and the Kamailio package installs no license files (`rpm -qL kamailio` is empty). The image therefore installs Duktape's notice, Kamailio's `COPYING`, RTPEngine's GPL-3.0 text and OSBC's own license files in
  `/usr/share/licenses/osbc/` (sources in `packaging/licenses/`, install step in `packaging/sbc/Containerfile`; a hygiene test checks the texts and an image test checks the installed files).
- *libwebsockets.* Its RPM already installs its license file (`/usr/share/licenses/libwebsockets/LICENSE`), which upstream describes as the MIT license with some BSD, zlib, Apache-2.0 (only when built against mbedtls) and public-domain (CC0) parts (Fedora's `License` field still
  says LGPLv2, a legacy tag). All of these are permissive and compatible with GPL-3.0 code. Nothing further is needed beyond keeping that file in the image and listing the source in the written offer.

## 3. Development, build and test tools (not shipped to customers)

| Tool | Version used | License | Use |
|---|---|---|---|
| Go toolchain | 1.27.5 | BSD-3-Clause | build and test |
| golangci-lint | 2.15.0 | GPL-3.0 | lint only (run as a program; none of its code is in OSBC; pinned in `tools/go.mod`) |
| govulncheck (`golang.org/x/vuln`) | 1.11.0 | BSD-3-Clause | vulnerability scan only (run as a program; none of its code is in OSBC; pinned in `tools/go.mod`) |
| Docker Engine and CLI | 29.7 | Apache-2.0 | build and test images |
| Colima | 0.10.3 | MIT | local container VM |
| tea (Gitea CLI) | 0.14.2 | MIT | pull requests and merges |
| Gitea | server version of the hosting site | MIT | hosting |
| rpmbuild, gcc, make, pkgconf and the RTPEngine build dependencies (glib2, libcurl, openssl, pcre2, zlib, hiredis, libpcap, libevent, json-glib, libnftnl, iptables, mosquitto, libjwt, libwebsockets, opus, mariadb-connector-c, systemd, spandsp, bcg729, gperf, pandoc and others) | Rocky 9 / EPEL | various | build RTPEngine in a build container (not shipped, except as linked into the RTPEngine RPM, covered by section 2) |
| `golang:1.27.5-bookworm` container image (from the owner's Harbor proxy cache, digest-pinned in `.gitea/workflows/*.yml`) | Debian and Go licenses (BSD-3-Clause for Go) | CI jobs, including the contributor check |
| Callgen (`tftsr-callgen`) | internal | as published by its owner | call generator for end-to-end tests |

## 4. Documents and data

The AudioCodes Mediant Software SBC User's Manual v7.6 was used as a **feature checklist only** (`docs/AUDIOCODES-GAP-ANALYSIS.md`);
no text or code was copied. Public standards references are cited where used. RFC and NENA texts are not
reproduced.

## 5. Keeping this file true

- `make bom` regenerates the image package list from the image. Review the diff in every pull request that changes
  the image or adds a dependency.
- A test (`internal/hygiene`) checks that the repository contains the license and notice files, that LICENSE is
  byte-for-byte the AGPL text, that every Go file carries its SPDX header and that the bill of materials lists Kamailio and RTPEngine; it does
  not detect drift of the package list, which changes only when `make bom` is run and the diff reviewed.
- Before the first public release: run `go-licenses` (when a module is added), generate an SBOM for the image
  (`syft`; CycloneDX or SPDX) and attach it to the release, re-read sections 1 to 3 against upstream (the owner decided not to use outside counsel for this).
