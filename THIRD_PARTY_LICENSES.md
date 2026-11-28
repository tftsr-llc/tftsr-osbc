# Third-party software and bill of materials

OSBC itself is AGPL-3.0-only ([LICENSE](LICENSE), [NOTICE](NOTICE)). This file lists everything else that OSBC builds
on, runs, ships in its images, or uses to build and test it, with the license each one is under. The license field is
the one the packager declares; it must be re-checked before every release (an attorney reviews the final list). The
machine-readable list for the image is [docs/bom/osbc-sbc-image-rpms.tsv](docs/bom/osbc-sbc-image-rpms.tsv), generated
by `make bom` from the image itself (re-run it when the image changes).

## 1. Our source code

| Component | License | Notes |
|---|---|---|
| `tftsr-osbc` (everything under `cmd/`, `internal/`, `test/`, docs, build files) | AGPL-3.0-only | Contributions under the CLA ([CLA.md](CLA.md)). |
| Go standard library and runtime (linked into our binaries) | BSD-3-Clause | We have **no third-party Go modules** (`go.mod` has no requirements), so there are none to list. Add every future module here. |
| `packaging/rtpengine/rtpengine.spec` | **GPL-3.0-only** | Derived from the upstream `el/rtpengine.spec` (Sipwise, GPL-3.0). It stays GPL-3.0-only and carries that license header; it is not relicensed to the AGPL (the two licenses may be combined, AGPL-3.0 section 13). |
| `packaging/kamailio/RPM-GPG-KEY-kamailio` | third-party data | The public signing key of the Kamailio RPM repository (kamailio.org), used to verify packages. Not our work; included unmodified, its fingerprint is checked at build time. |
| `packaging/kamailio/kamailio.repo` | third-party configuration | Describes the upstream repository; short configuration text. |

## 2. Run-time components in the SBC image (separate programs, not linked with our code)

Our programs talk to Kamailio and RTPEngine over sockets and generate their configuration; the generated
`kamailio.cfg`, `routes.cfg` and `osbc-egress.js` are data and scripts they interpret. They are distributed together in
one image (an "aggregate"), each under its own license.

| Component | Version in the image | License (as declared) | Source |
|---|---|---|---|
| Kamailio (SIP server) | 6.1.5 | GPL-2.0 (RPM field; upstream states GPL-2.0-or-later for most of it: **to be confirmed by counsel**) | kamailio.org source RPMs; https://github.com/kamailio/kamailio |
| RTPEngine (media relay, userspace only) | mr26.3.1.5 | GPL-3.0-only | https://github.com/sipwise/rtpengine (we build an RPM from the pinned, hash-verified tag, unmodified) |
| Rocky Linux 9 base system | 9.9 | many (see the TSV: mostly GPL, LGPL, MIT, BSD) | https://rockylinux.org, https://download.rockylinux.org/pub/sources/9/ |
| EPEL libraries for RTPEngine | hiredis (BSD), libwebsockets (as declared in the TSV: LGPLv2 and Public-Domain and BSD and MIT and Zlib), mosquitto (EPL-2.0) | as declared | Fedora EPEL source RPMs |
| OpenSSL | 3.5.x | Apache-2.0 | Rocky |

**Obligations, and where we stand (no image has been published yet, so none of this is claimed as done):**

- *License texts.* Many packages in the image ship no license file (the base image sets `tsflags=nodocs`, and 91 of the 241 packages
  install no file under `/usr/share/licenses`; Kamailio and our RTPEngine RPM are among them). **Before the first image is published:** change the
  RTPEngine spec to `%license LICENSE`, add the Kamailio and other missing GPL texts to the image, and add a build check that fails when a GPL
  package has an empty `rpm -qL`.
- *Corresponding source.* For GPL-2.0 and GPL-3.0 parts we distribute commercially, the license requires the source to accompany the image
  or a written offer (GPLv2 section 3(b); a link to a download site is not enough, and Rocky removes superseded versions). **Before
  the first image is published:** mirror the exact source RPMs of every release (Kamailio, RTPEngine, the Rocky and EPEL packages) next
  to the image, and ship a `WRITTEN-OFFER` file in it, valid three years. Until then the image must not be distributed outside the project.
- *No modification, no linking.* We do not modify Kamailio or RTPEngine (a modified GPL component would carry its own source),
  we ship no custom Kamailio module, and our programs do not link with them. Our generated `osbc-egress.js` runs inside Kamailio's
  JavaScript module and calls Kamailio through its KEMI bindings (`KSR.*`); the FSF treats such bindings as a possible form of linking.
  This is harmless if the Kamailio modules involved are GPL-2.0-or-later and a real conflict only if one is GPL-2.0-only, **which counsel
  must confirm** (the RPM declares `GPL-2.0`; upstream files carry "or later" notices for most of it).
- *Go.* The Go standard library is BSD-3-Clause: when Go binaries go into an image, ship Go's `LICENSE` and `PATENTS` files with them.
- *Per architecture.* The package list in `docs/bom/` is for one architecture (aarch64 plus noarch today); generate one per release
  architecture (x86_64 too).

Other points for counsel (see `docs/CODE-LICENSING.md`): the `libwebsockets` license mix, and whether Duktape (MIT), the JavaScript engine
behind Kamailio's `app_jsdt` module and built into the Kamailio package, has its notice shipped.

## 3. Development, build and test tools (not shipped to customers)

| Tool | Version used | License | Use |
|---|---|---|---|
| Go toolchain | 1.27.4 | BSD-3-Clause | build and test |
| golangci-lint | 2.15.0 | GPL-3.0 | lint only (run as a program; none of its code is in OSBC) |
| Docker Engine and CLI | 29.7 | Apache-2.0 | build and test images |
| Colima | 0.10.3 | MIT | local container VM |
| tea (Gitea CLI) | 0.14.2 | MIT | pull requests and merges |
| Gitea | server version of the hosting site | MIT | hosting |
| rpmbuild, gcc, make, pkgconf and the RTPEngine build dependencies (glib2, libcurl, openssl, pcre2, zlib, hiredis, libpcap, libevent, json-glib, libnftnl, iptables, mosquitto, libjwt, libwebsockets, opus, mariadb-connector-c, systemd, gperf, pandoc and others) | Rocky 9 / EPEL | various | build RTPEngine in a build container (not shipped, except as linked into the RTPEngine RPM, covered by section 2) |
| `golang:1.27-bookworm` container image (digest-pinned in `.gitea/workflows/*.yml`) | Debian and Go licenses (BSD-3-Clause for Go) | CI jobs, including the contributor check |
| Callgen (`tftsr-callgen`) | internal | as published by its owner | call generator for end-to-end tests |

## 4. Documents and data

The AudioCodes Mediant Software SBC User's Manual v7.6 was used as a **feature checklist only** (`docs/AUDIOCODES-GAP-ANALYSIS.md`);
no text or code was copied. Public pricing and standards references are cited where used. RFC and NENA texts are not
reproduced.

## 5. Keeping this file true

- `make bom` regenerates the image package list from the image. Review the diff in every pull request that changes
  the image or adds a dependency.
- A test (`internal/hygiene`) checks that the repository contains the license and notice files, that LICENSE is
  byte-for-byte the AGPL text, that every Go file carries its SPDX header and that the bill of materials lists Kamailio and RTPEngine; it does
  not detect drift of the package list, which changes only when `make bom` is run and the diff reviewed.
- Before the first public release: run `go-licenses` (when a module is added), generate an SBOM for the image
  (`syft`; CycloneDX or SPDX) and attach it to the release, have an attorney review sections 1 to 3.
