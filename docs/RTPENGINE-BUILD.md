# Building RTPEngine for Rocky Linux 9

This describes the reproducible RPM build of RTPEngine (Sipwise rtpengine,
https://github.com/sipwise/rtpengine) used by the SBC. Everything lives in
`packaging/rtpengine/`.

## How to build

Docker (or a compatible engine with BuildKit) is the only requirement.

    packaging/rtpengine/build.sh

This runs `docker build --target export` and writes the RPMs to
`packaging/rtpengine/out/`, which is git-ignored. Extra arguments are passed to
`docker build`, for example `--platform linux/amd64` to cross-build, or
`--build-arg RTPENGINE_TAG=... --build-arg RTPENGINE_COMMIT=...` to try another
release.

The build is natively architecture-specific. On an Apple Silicon host the
container is aarch64 and produces aarch64 RPMs. The production target is amd64,
and CI should run `build.sh` on a native amd64 runner to produce the RPMs that
are actually deployed. The same Containerfile and spec are used for both.

## Pinned version

- Upstream tag: `mr26.3.1.5`
- Commit: `1bbbe15c5d7646a02a38fbbb75cd83c3306956ae`

The Containerfile clones the tag and fails the build if `HEAD` does not match
the recorded commit, so a moved or re-pushed tag cannot change the result
unnoticed. To upgrade, change both build arguments (`RTPENGINE_TAG`,
`RTPENGINE_COMMIT`) together and re-verify.

## Patches

The package is **not** unmodified upstream. `packaging/rtpengine/rtpengine-mr26.3.1.5-tcp-close-race.patch` (applied by the
spec, release `-2`) backports seven commits that are only on upstream master; their ids are in the patch header.

- Why: mr26.3.1.5 can close one TCP ng control connection twice (two poller threads). The second `close()` hits whatever has
  been given the file descriptor since, a media socket among others (one-way audio). Clients that hang up without reading the
  answer, or reset the connection, crash the daemon (segmentation fault).
- Left out: upstream `9aa4cd06e` ("missing lock in notify_tcp_client"). It locks `tcp_connections_lock` then the stream,
  while closing a stream locks them the other way round, a deadlock when DTMF notification over TCP (`--dtmf-log-ng-tcp`,
  not set by the SBC) is on. The lock adds nothing: closing takes `tcp_connections_lock` to remove the stream before it closes
  the socket, so a stream seen by the notifier stays open while it holds that lock.
- Source obligations (GPL-3.0): whoever gets the binary gets the tag, this patch and the spec (THIRD_PARTY_LICENSES.md).
- Test: `internal/relay` (`-tags integration`) opens tens of thousands of short control connections and counts the closes.
- Upgrading: drop the patch when the new tag contains the commits. The build fails if it no longer applies.

## Reproducibility

- The base image is pinned by digest in the Containerfile (`ROCKY_IMAGE`):
  `rockylinux:9@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4`.
  Bump it deliberately (`docker pull rockylinux:9`, read the new digest from
  `docker image inspect`) and rebuild.
- Rocky and EPEL package versions are not frozen (the repos move), so every
  build writes the resolved set of installed packages, one NEVRA per line, to
  `build-deps.txt` next to the RPMs in `packaging/rtpengine/out/`. Archive it
  with the RPMs and diff two files to see what changed between builds.

## Build stages

1. `source`: clones the pinned tag, verifies the commit, and produces a source
   tarball with `git archive`, plus a copy of upstream's `el/rtpengine.sysusers`.
2. `build`: enables CRB, installs `epel-release`, installs the build
   dependencies, and runs `rpmbuild` against `packaging/rtpengine/rtpengine.spec`.
3. `export`: a `scratch` stage holding only the RPMs and `build-deps.txt`, so
   they can be copied out.

Only the standard Rocky Linux repositories (BaseOS, AppStream, CRB) and EPEL are
used. No COPR or other third-party repositories are involved. EPEL is needed for
`hiredis-devel`, `libjwt-devel`, `libwebsockets-devel`, `mosquitto-devel` and
`pandoc`. It is also needed at install time for the matching runtime libraries.

## What is included

Packages produced (`ngcp-rtpengine`, with `Provides: rtpengine`):

- `ngcp-rtpengine`: the userspace daemon `/usr/bin/rtpengine`, its man page, the
  systemd unit (`rtpengine.service`) with a hardening drop-in, sysusers/tmpfiles
  snippets, the SBC `/etc/rtpengine/rtpengine.conf` and `/etc/sysconfig/rtpengine`.
- `ngcp-rtpengine-utils`: `rtpengine-ctl`, `rtpengine-ng-client` and
  `rtpengine-get-table`.
- `-debuginfo` and `-debugsource` packages, generated automatically.

### Service account

The `%pre` scriptlet creates the `ngcp-rtpengine` user and group. The sysusers
definition is a spec `Source1` (copied from the verified checkout), because
`%sysusers_create_package` expands at spec parse time, before `%prep`, and so
cannot read a file from the unpacked tarball (the scriptlet was empty before).
`/var/spool/rtpengine` is owned `ngcp-rtpengine:ngcp-rtpengine`, mode 0750. The
spec now fails with an error if `upstream_version` is not defined, instead of
silently building version 0.

### SBC configuration

`packaging/rtpengine/rtpengine.conf` replaces upstream's example and is
installed as `%config(noreplace)`: `table=-1`, `interface=127.0.0.1` as a
documented placeholder (the config engine renders the real interface),
`listen-ng=127.0.0.1:22222` (matches the Kamailio `rtpengine_sock`), no CLI or
HTTP listener, no transcode sections, `timeout=60`.

### systemd hardening

`/usr/lib/systemd/system/rtpengine.service.d/hardening.conf` (from
`packaging/rtpengine/rtpengine-hardening.conf`) sets NoNewPrivileges,
ProtectSystem=strict (writable: `/var/spool/rtpengine`, plus `/run/rtpengine`
through the unit's `RuntimeDirectory`), ProtectHome, PrivateTmp,
PrivateDevices, ProtectKernel{Tunables,Modules,Logs}, ProtectControlGroups,
ProtectClock, ProtectHostname, RestrictAddressFamilies, RestrictNamespaces,
RestrictRealtime, RestrictSUIDSGID, LockPersonality, MemoryDenyWriteExecute and
`SystemCallFilter=@system-service`.

- `AF_NETLINK` must stay in `RestrictAddressFamilies`: with only
  INET/INET6/UNIX the daemon segfaults at startup (found by testing under
  systemd).
- `CAP_NET_ADMIN` is dropped (ambient and bounding); only `CAP_SYS_NICE` is
  kept. **When the kernel module is built and `table` becomes >= 0, restore
  `CAP_NET_ADMIN` in both capability lists in the drop-in.**
- `RestrictRealtime=yes` blocks realtime scheduling; relax it if `scheduling`
  or `priority` are ever set to a realtime policy.
- `systemd-analyze security` reports an exposure of 2.1 (OK). The remaining
  findings are PrivateNetwork/PrivateUsers/IPAddressDeny, which a media relay
  cannot use.

The spec is derived from upstream's `el/rtpengine.spec`, reduced to the above.
Upstream's version string and Source0 URL are not used, because the tarball is
generated from the verified checkout.

## What is not included

- **Kernel forwarding module** (`nft_rtpengine`): optional. It must be built
  against a specific running kernel (DKMS or a per-kernel build), so it is left
  for later. Without it the daemon forwards media in userspace, which is fine
  for this stage. The daemon must be started with `--table=-1`, otherwise it
  tries to create nftables rules for the kernel module and exits with a fatal
  error (see verification below). The upstream `-kernel` and `-dkms` subpackages
  are not built.
- **Transcoding**: built with `with_transcoding=no`. Transcoding needs
  `ffmpeg-devel` (libavcodec, libavformat, libavutil, libswresample, libswscale,
  libavfilter) and `spandsp-devel`, none of which are in Rocky 9 BaseOS,
  AppStream, CRB or EPEL. Upstream sources them from RPM Fusion and a COPR
  repository, which this task excludes. Because transcoding is to be a licensed
  feature later, it is a follow-up (see below). Codec libraries such as bcg729
  and the codec chain are likewise not built.
- **Recording daemon** (`rtpengine-recording`) and `rtpengine-perftest`: these
  require the transcoding libraries.

## Verification performed

The RPMs were installed into a fresh `rockylinux:9` container (with
`epel-release` for runtime libraries) and exercised on aarch64:

- `rtpengine --version` prints `Version: 26.3.1.5-1.el9`.
- `rtpengine --help` prints the usage text.
- `ldd /usr/bin/rtpengine` reports no missing libraries.
- Running `timeout 2 rtpengine --table=-1 --no-fallback --interface=127.0.0.1
  --listen-ng=127.0.0.1:22222 --foreground` stays running until the timeout
  (exit status 124), and a bencoded `ping` sent to the NG port answers
  `d6:result4:ponge`.
- Without `--table=-1`, the daemon exits with `Failed to create nftables chains
  or rules` because no kernel module is present. This is expected and is not a
  packaging fault. With `--cap-add=NET_ADMIN` the failure changes to a missing
  rtpengine nftables expression, which confirms the same cause.

Also verified on aarch64:

- `rpm -qp --scripts` shows a populated `%pre` (`systemd-sysusers ...`); a fresh
  install gives `getent passwd ngcp-rtpengine` and `/var/spool/rtpengine` as
  `ngcp-rtpengine:ngcp-rtpengine 750`; `rpm -V` is clean.
- With the shipped config, the daemon starts (`Startup complete`) and a bencoded
  `ping` to `127.0.0.1:22222` returns `d6:result4:ponge`.
- Under real systemd (privileged container, systemd as init) the hardened unit
  is `active`, answers the ping, and the main process has `NoNewPrivs: 1`,
  `Seccomp: 2` and only `CAP_SYS_NICE`.

Not verified: real media forwarding and the amd64
build. The `ngcp-rtpengine-utils` package was built and installed but its
commands were not exercised.

## Follow-ups

1. Run the build on a native amd64 runner in CI and publish those RPMs.
2. Decide how to provide transcoding: obtain `ffmpeg-devel` and `spandsp-devel`
   (and matching runtime libraries) from an approved source, or build them
   in-house. Then build with transcoding enabled and add the `recording` and
   `perftest` packages back to the spec.
3. Build the kernel module per target kernel (DKMS or a prebuilt kmod) when
   in-kernel forwarding is wanted, then drop `--table=-1` and set the table in
   the service configuration.
4. Sign the RPMs and publish them to the internal repository; the current
   packages are unsigned.
5. Review `/etc/sysconfig/rtpengine` for the SBC deployment (the config engine renders the `interface` line of `rtpengine.conf` from
   `media_addresses` and restarts the relay when they change).
