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
`--build-arg RTPENGINE_SRC_IMAGE=...` to use another source image. (`make rtpengine-rpm` passes what is needed: the build context is `packaging/`,
the packages come from the RPM snapshot and the source from the pinned source image, [BUILD-INPUTS.md](BUILD-INPUTS.md) section 7; the build needs no network.)

The build is natively architecture-specific. On an Apple Silicon host the
container is aarch64 and produces aarch64 RPMs. The production target is amd64,
and CI should run `build.sh` on a native amd64 runner to produce the RPMs that
are actually deployed. The same Containerfile and spec are used for both.

## Pinned version

- Upstream tag: `mr26.3.1.5`
- Commit: `1bbbe15c5d7646a02a38fbbb75cd83c3306956ae`

The source is the image in the owner's Harbor pinned by `packaging/rtpengine-src.digest`, made from a clone of the tag by
`scripts/build-input-images.sh rtpengine-src`, which fails if `HEAD` is not the recorded commit and writes the commit and a hash of the whole tree to
`packaging/rtpengine-src.lock`. The Containerfile fails the build if the image's commit or tag is not its own, so a moved or re-pushed tag cannot change
the result unnoticed. To upgrade, change both build arguments (`RTPENGINE_TAG`, `RTPENGINE_COMMIT`) together, make and push a new source image, and pin it.

## Patches

The package is **not** unmodified upstream. `packaging/rtpengine/rtpengine-mr26.3.1.5-tcp-close-race.patch` (applied by the
spec, release `-2`) backports seven commits that are only on upstream master; their ids are in the patch header.

- Why: mr26.3.1.5 can close one TCP ng control connection twice (two poller threads). The second `close()` hits whatever has
  been given the file descriptor since, a media socket among others (one-way audio). Clients that hang up without reading the
  answer, or reset the connection, crash the daemon (segmentation fault).
- A second patch, `rtpengine-mr26.3.1.5-redis-endpoint-log.patch` (release `-3`), is our own: when the daemon cannot parse a Redis
  endpoint it printed the string, cut at the `@` of `PASSWORD@IP:PORT/DB`, which is the password of the session database of a pair
  (the journal of the appliance is kept on disk). The three messages now name the option and not the value. An environment variable
  (`RTPENGINE_REDIS_AUTH_PW`) was tried and rejected: systemd-coredump puts the whole environment of a crashed process into the journal.
- A third patch, `rtpengine-mr26.3.1.5-reply-size.patch` (release `-4`), is our own too: a rewritten SDP longer than the 99,999 bytes that a string of the
  control protocol may have ended the daemon (an assertion), and the media of every call with it. It is now an error of that one command, and so is a reply
  that does not fit in a datagram. The SBC does not let a message get there by itself ([SDP-LIMITS.md](SDP-LIMITS.md)); the patch is the second line of defence.
- Two more of our own (release `-7`), both for the build with transcoding. `rtpengine-mr26.3.1.5-encoder-failure.patch`: an encoder that cannot be set up (Opus at a rate or channel count it
  refuses, redundancy in mismatched sections) no longer ends the process, and a packet time above 200 ms is dropped where the description is read.
  `rtpengine-mr26.3.1.5-asked-transcoding.patch`: codecs are transcoded only when the control protocol sends a `codec-transcode` flag (or `codec-accept`,
  `codec-consume`, a force flag, DTMF blocking, injection or triggers). Upstream also starts whenever an offer and its answer disagree, which lets either end
  of a call choose what the relay decodes; such media now passes through. It also removes the T.38 gateway, which a description alone could set up (T.38 between
  two ends passes through), and forwards telephone-event that the other end does not list instead of losing it. Other control commands still create coders when
  the SBC (or anyone who reaches the control port) sends them: play media, `transform`, subscriptions that inject audio, the audio-player flag. The SBC sends none
  of these today. A packet-time, DTMF-detection or T.38 flag does not start transcoding here, unlike upstream. The codec that a leg is made with (`create`)
  is no request either (release `-9`): without that rule, `connect` of such a leg to a call (the recording of a call that was taken over) transcoded what the call sent into it,
  and turned DTMF events into tones.
- One more, `rtpengine-mr26.3.1.5-keep-session.patch` (release `-8`), is our own: the standby of a pair ended a session before it loaded the version the
  active node had just written, and lost the call when the new version could not be loaded (a port of it was taken, often that of a recording's copy). The
  version that was there is now put back ([HA-REPLICATION.md](HA-REPLICATION.md), "Every session on both nodes").
- One more, `rtpengine-mr26.3.1.5-active-lets-calls-in.patch` (release `-10`), is our own: the `active` command writes every session to the peer's database, and
  each write holds the lock that every offer and answer needs too. The loop took it again before a waiting thread had woken, so calls were not answered until the
  command had ended (3 s for 6,000 sessions on an x86-64 test VM, more than the 2 s the signalling service waits). The lock is now left free for a moment after
  each write; the command takes about 1 s longer for 6,000 sessions, and longer while calls are set up meanwhile (4.4 to 5.9 s where it took 3 to 3.5 s on the
  test VM).
- Left out: upstream `9aa4cd06e` ("missing lock in notify_tcp_client"). It locks `tcp_connections_lock` then the stream,
  while closing a stream locks them the other way round, a deadlock when DTMF notification over TCP (`--dtmf-log-ng-tcp`,
  not set by the SBC) is on. The lock adds nothing: closing takes `tcp_connections_lock` to remove the stream before it closes
  the socket, so a stream seen by the notifier stays open while it holds that lock.
- Source obligations (GPL-3.0): whoever gets the binary gets the tag, these patches and the spec (THIRD_PARTY_LICENSES.md).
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
- The forwarding units and scripts (see Kernel forwarding below):
  `rtpengine-forwarding.service`, `/usr/libexec/rtpengine/forwarding` and
  `/usr/libexec/rtpengine/start`, and the drop-in that orders the daemon after
  the forwarding unit.
- `ngcp-rtpengine-kmod-src` (noarch): the source of the `nft_rtpengine` kernel
  module under `/usr/src/ngcp-rtpengine-kmod-<version>`. The RPM does not contain a
  built module; the appliance image builds one for its kernel.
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
installed as `%config(noreplace)`: `table=-1` (the forwarding mode is chosen at
start, see Kernel forwarding below), `interface=127.0.0.1` as a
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
- The daemon holds only `CAP_SYS_NICE` (ambient and bounding), in both forwarding
  modes. It does not hold `CAP_NET_ADMIN`: the daemon is the network-facing
  process, so it must not. In kernel mode it is started with `--table=0
  --xtables --nftables-chain=` (see Kernel forwarding), so it runs no nftables
  command; the nftables rules are made and removed by root steps of the unit
  (`ExecStartPre=-+`, `ExecStartPost=+` and `ExecStop=+` in the forwarding
  drop-in). No `setpriv` step is needed. The unit
  `rtpengine-forwarding.service` holds `CAP_SYS_MODULE`, `CAP_NET_ADMIN` (to load
  and unload the module and to make its rules). The unit joins the daemon's group
  (`SupplementaryGroups=ngcp-rtpengine`) to write the module's control files; it
  holds no `CAP_DAC_OVERRIDE`. These are the only grants beyond the daemon's.
- `RestrictRealtime=yes` blocks realtime scheduling; relax it if `scheduling`
  or `priority` are ever set to a realtime policy.
- `systemd-analyze security` reports an exposure of 2.1 (OK). The remaining
  findings are PrivateNetwork/PrivateUsers/IPAddressDeny, which a media relay
  cannot use.

The spec is derived from upstream's `el/rtpengine.spec`, reduced to the above.
Upstream's version string and Source0 URL are not used, because the tarball is
generated from the verified checkout.

## What is not included

- **Kernel forwarding module** (`nft_rtpengine`) is not in the RPM. It is built
  per kernel by the appliance image (`packaging/appliance`) and loaded at start
  when it works. Without it the daemon forwards media in userspace. The upstream
  `-kernel` and `-dkms` subpackages are not built.
- **Recording daemon** (`rtpengine-recording`) and `rtpengine-perftest`: not built (the spec builds `daemon/` only).

## Transcoding

The daemon is built with transcoding (`with_transcoding=yes`): G.711, G.722, Opus and G.729 (design:
[transcoding.md](design/transcoding.md)). **The SBC does not ask for it yet**: there is no trunk setting, so the SBC starts no transcoding.

| Library | From |
|---|---|
| libavcodec, libavformat, libavfilter, libavutil, libswresample, libswscale | OSBC's own audio-only FFmpeg: `packaging/rtpengine/osbc-ffmpeg.spec`, package `osbc-ffmpeg-libs`, in `/usr/lib64/osbc-ffmpeg/lib`, found through the daemon's run path |
| spandsp, bcg729, opus | the RPM snapshot (EPEL and Rocky AppStream) |

The FFmpeg source is the release tarball, a pinned input of its own ([BUILD-INPUTS.md](BUILD-INPUTS.md)). To upgrade it: change
`FFMPEG_VERSION` and `FFMPEG_SHA256` in the Containerfile (and the public one) and `Version:` in the spec, run
`scripts/build-input-images.sh ffmpeg-src` (it checks the upstream signature), push, and pin. Watch FFmpeg's releases for security fixes: no
distribution updates these libraries for us.

The build fails unless `rtpengine --codecs` lists exactly the expected codecs (`codecs-check.sh`): no AMR and no EVS.

## Kernel forwarding

The forwarding unit (`rtpengine-forwarding.service`, run before the daemon) and
the root steps of the daemon's unit are all `/usr/libexec/rtpengine/forwarding`.
Every run has one overall deadline (`budget`): each command gets what is left of
it, so a slow `nft` cannot hold a unit past its timeout. The budgets are 8 seconds
for `clear-rules` and `make-rules` and 20 seconds for `start`, `fallback` and
`reset`. The unit timeouts are explicit: `TimeoutStartSec=30` for the forwarding
unit, `TimeoutStartSec=60` and `TimeoutStopSec=60` for the daemon (replacing the
base unit's `TimeoutSec=15s`). On the SBC `osbc-boot.conf` gives the stop 25 seconds: one
`fallback` and some room ([KEEP-CALLS.md](KEEP-CALLS.md#the-media-relay)). The paths are fixed in the scripts: the daemon's
unit reads `/etc/sysconfig/rtpengine`, so nothing takes a path from the environment.

The scripts signal no process. systemd stops the daemon (SIGTERM after `ExecStop`),
and the script's `ExecStop` only removes the rules first. The PID file belongs to
the daemon's user, so root never sends a signal based on it.

- `start` (forwarding unit, before the daemon): clears the earlier kernel state,
  loads the module (`modprobe nft_rtpengine proc_uid=... proc_gid=...`), checks
  the nftables `ip` and `ip6` filter tables, and records `RTPENGINE_FORWARDING=kernel`.
  A step that fails records `userspace` with the reason in the journal
  (`KERNEL FORWARDING NOT USED`). `start` always exits 0.
- `clear_kernel` (used by `start`, `fallback` and `reset`): removes the module's
  jump rule (by handle; it is tagged `rtpengine-media`), then the rules (the
  daemon's `--nftables-stop`, and a flush when the chain is still there). A rule
  that survives the flush is killed with its table (`kill 0` to the control file,
  logged at crit). The table is deleted (`del 0`) only at a reference count of 2,
  which is a table without rules, and then the module is unloaded (`rmmod`). A
  module that stays loaded forwards nothing once its rules are gone, so the relay
  runs in userspace, with the reason logged.
- `clear-rules` (daemon `ExecStartPre=-+`, and `ExecStop=+`): removes the rules
  before the daemon starts or stops. It does nothing when there are no rules. The
  `-` prefix means a failure never fails the unit. When the rules cannot be
  removed, the start is userspace and the table is killed.
- `make-rules` (daemon `ExecStartPost=+`, after the daemon is ready): in kernel
  mode, makes the rules. It refuses unless `/proc/rtpengine` belongs to the
  daemon's user. The module's rules are reached only through a jump from the
  INPUT chain (`udp dport <port-min>-<port-max> jump rtpengine_0`, the range of
  `/etc/rtpengine/rtpengine.conf`, or the daemon's defaults 30000-39999), so
  5060, DNS and other UDP ports are not taken by the module. The daemon runs with
  `--nftables-base-chain=none`, so it makes the chain and the module's rule without
  a jump of its own. A failure fails the unit: the fallback then runs, and the next
  start is userspace. No call can use the kernel path before its rules exist.
  The port range of the jump is read from `/etc/rtpengine/rtpengine.conf` only, not
  from `CFG_FILE` in `/etc/sysconfig/rtpengine`.
- `fallback` (daemon `ExecStopPost=+`, after every stop): clears the kernel state
  (`clear_kernel`), also after a clean stop, so that the module does not keep
  forwarding to the peers of the last calls while no daemon runs. After a failure
  (`SERVICE_RESULT` is not `success`) a kernel mode becomes userspace.
- `reset` (operator, as root): clears the kernel state and forgets the decision.
  Then `systemctl restart rtpengine` decides again.

The control files of the module belong to the daemon's user and are
group-writable by its group. The forwarding unit joins that group
(`SupplementaryGroups=ngcp-rtpengine`) to write `del 0` and `kill 0`; it holds no
`CAP_DAC_OVERRIDE`.

The userspace decision is sticky: a daemon that fell back is not sent back into
kernel mode by the next restart, which is what the unit's `Restart=on-failure`
and `PartOf` would otherwise do. The decision stands until `reset`, or until a
boot. The unit has `RuntimeDirectoryPreserve=yes`: without it, systemd removes the
state file at the stop that `PartOf` makes with each restart of the relay. (This
was found on sbc-2: the state was gone after a crash and the restart went back to
kernel mode.)

In kernel mode the daemon runs with `--table=0 --xtables --nftables-chain=`
(`/usr/libexec/rtpengine/start`). The empty chain means the daemon runs no nftables
command, so it needs no `CAP_NET_ADMIN`. `--xtables` only makes the daemon create
kernel table 0 itself (`kernel_create_table`): the daemon deletes table 0 at its
start, and without a rule nothing else creates it. Without it the daemon cannot
open table 0 and falls back to userspace inside itself while the state says
kernel. It does not change the rules, which `make-rules` makes with the nftables
expression. (Found on sbc-2 after a fresh boot; the earlier round had worked only
with a table left over from an earlier run.)

### Blocked state: answer

There is no blocked state any more, and no kernel state stops a start. A
`blocked` state used to refuse the daemon's start when the module could not be
cleared. That refusal could stop the relay on an appliance (a failed restart, a
crash, a config apply), so it was removed. Now every failure of the kernel path
ends in userspace, and the daemon always starts:

- the module does not load, its procfs tree or nftables tables are missing;
- the module stays loaded (references left by an earlier delete);
- the rules cannot be removed (flushed, and the start is userspace);
- the daemon crashes or fails to start in kernel mode (`fallback`).

Residual risk: when rules cannot be removed or flushed, the module's rules may still
forward media to the peers of an earlier call until a boot. The journal line says
so. The relay itself is not blocked.

### The module's reference leak: cause

Measured on sbc-2 (a fresh boot, rules present, refcount 4 with rules and the daemon
running, 2 without):

- A `del 0` written while rules refer to table 0 returns EBUSY, and each refused
  delete raises the refcount by one. The module's `del` handler (`nft_rtpengine.c`,
  `proc_main_control_write`) takes a table reference with `get_table()` and, when
  `unlink_table()` fails, returns without dropping it. Removing the rules afterwards
  leaves the extra reference: 4 to 5, then 5 to 3 after the rule removal, and
  `rmmod` reports the module in use.
- The daemon's own delete (at its start, and at its exit, `kernel_delete_table`)
  retries five times on EBUSY, so a daemon start or exit with rules present leaks
  five references. An earlier stop of this kind left the refcount at 7.
- A module with leaked references cannot be unloaded, and a reboot clears it.

Our side avoids the leak: the delete is tried only at a refcount of 2 (no rules),
and the rules go before the daemon exits (`ExecStop=+clear-rules`). The module bug itself is
upstream (see Open items).

The module is unsigned, so loading it taints the kernel
(`nft_rtpengine: loading out-of-tree module taints kernel`).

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

Not verified: forwarding under load (the target is 6000+ concurrent calls), and
the `ngcp-rtpengine-utils` commands, which were built and installed but not
exercised.

### Kernel forwarding on sbc-2 (x86_64, Rocky 9.9, kernel 5.14.0-741.29.1.el9_9)

Tested on one appliance (sbc-2, 172.0.0.122) with a second host on the same
LAN as the media client. Each run sent 300 RTP packets each way through the
relay over the NIC.

- Kernel mode: 300 of 300 packets relayed in each direction. The module's own
  stream counters show 300 packets per stream and 0 errors, and the relay's
  userspace media sockets had an empty receive queue, so the packets were
  forwarded in the kernel.
- Userspace fallback (module file moved aside, then the relay restarted): the
  wrapper logged the `KERNEL FORWARDING NOT USED` line, the daemon ran with
  `--table=-1`, and 300 of 300 packets were relayed in each direction over the
  NIC.
- Same host: when both endpoints use the host's own address, kernel mode relayed
  0 of 300 in each direction, while the same call over the NIC worked. This
  path is not a production path and its cause is not isolated. A veth and network
  namespace test also relayed nothing in kernel mode, which is also unexplained.
- A test client that sent a constant SSRC of 0 produced `SSRC mismatch` kernel
  log errors. With a fixed nonzero SSRC they did not occur.
- SELinux was enforcing. No AVC records appeared in the journal or the kernel
  log. `auditd` is not installed on sbc-2, so the audit log was not available.
- No kernel oops was logged.

Third round (the daemon without `CAP_NET_ADMIN`; the kernel-mode start with
`--xtables`; a fresh boot of sbc-2 with `rtpengine` enabled as a test, then
disabled again). Traffic: 300 RTP packets each way from a client on the same LAN,
through the relay over the NIC.

- Fresh boot with `rtpengine` enabled: the unit comes up in kernel mode
  (`RTPENGINE_FORWARDING=kernel`, daemon `--table=0 --xtables --nftables-chain=`,
  rules present, no `FAILED TO OPEN KERNEL TABLE` line). Before the fix below, the
  same boot had the state `kernel` and the daemon in userspace inside itself.
- Kernel forwarding with the unprivileged daemon (`CapEff` `0x800000`, that is
  `CAP_SYS_NICE` only): 300 of 300 in each direction. The module shows `Targets: 2`
  and the daemon logs `Kernelizing media stream` for both legs.
- SIGSEGV to the daemon during a held kernel call: the state became `userspace`
  (`KERNEL FORWARDING NOT USED: rtpengine stopped (core-dump) in kernel mode`), the
  module was unloaded (refcount 5 to 0), the restarted daemon ran with `--table=-1`,
  and `modprobe` was not run. 0 of 100 packets each way came back on the old
  call's relay ports (no stale targets). A new call relayed 300 of 300 in each
  direction in userspace.
- `forwarding reset`, then a restart: the state became `kernel` again.
- Restart and stop/start cycles: the refcount stays at 5 through restarts (2 for the
  table, 2 for the rules, 1 for the daemon's open control file). A clean stop
  unloads the module (`lsmod` 0, refcount gone), and each start loads it again in
  kernel mode. No warnings in the journal.
- Before the fixes of this round the sbc-2 module could not be unloaded (see the
  leak above). Its references were cleared by a reboot.
- Not proven: forwarding under load (the target is 6000+ calls); a same-host call
  (both endpoints on the relay's own address), which relayed nothing in kernel mode
  in the second round and was not investigated further.

Fourth round (security review of the third round; the changes are in Kernel
forwarding): fresh boot with `rtpengine` enabled, then disabled again.

- Fresh boot: kernel mode, the module's INPUT jump present
  (`udp dport 16384-65535 jump rtpengine_0 comment "rtpengine-media"`), no
  unknown-key or failure lines in the journal, daemon CapEff `0x800000`,
  `/proc/rtpengine` owned by the daemon's uid.
- Kernel forwarding through the restricted jump: 300 of 300 each way over the NIC,
  `Targets: 2`. 100 datagrams sent to UDP 5060 on the same address (outside the
  media range) all reached a socket on 5060, and the module's targets did not
  change.
- SIGSEGV during the held kernel call: the state became `userspace` and stayed so,
  the module unloaded (refcount to 0), the jump and the rules were gone, the daemon
  ran with `--table=-1`, and 0 of 100 packets each way came back on the old call's
  relay ports.
- `forwarding reset`, then restart: kernel mode again. Restart and stop/start
  cycles: refcount 5 through restarts; a clean stop removed the jump and rules and
  unloaded the module with no leak.
- Not proven live in this round: `kill 0` on a table whose rules cannot be removed
  (covered by unit tests only), a run that exceeds its deadline on a real `nft`
  (covered by a test with a moving clock), and `make-rules` refusal on a foreign
  procfs owner (covered by a unit test; the live owner was the daemon's uid).

## Follow-ups

1. Run the build on a native amd64 runner in CI and publish those RPMs.
2. Transcoding: the trunk settings that ask the daemon for it, and load figures ([transcoding.md](design/transcoding.md)).
3. Sign the kernel module for the appliance. It is unsigned and taints the
   kernel. Check the appliance build's per-kernel output against the running
   kernel before a release.
4. Sign the RPMs and publish them to the internal repository; the current
   packages are unsigned.
5. Review `/etc/sysconfig/rtpengine` for the SBC deployment (the config engine renders the `interface` line of `rtpengine.conf` from
   `media_addresses` and restarts the relay when they change).

## Open items (recorded, not in this change)

- Module signing and Secure Boot: the module is unsigned and taints the kernel.
- An alarm when kernel forwarding is not in use (the journal line
  `KERNEL FORWARDING NOT USED` is the only signal today).
- kdump and `panic_on_oops`: the module has not been tested for oopses under load.
- Malformed-RTP testing of the module.
- The module's reference leak (see The module's reference leak above): our side
  no longer triggers it (the delete is gated on a refcount of 2, and the rules go
  before the daemon exits). The module's own `del` failure path still leaks one
  reference per refused delete, so a leak from another source (a daemon crash
  inside a delete, a manual `del` while rules exist) is not prevented here. The
  upstream fix (drop the table reference on the `unlink_table()` failure path) is
  to be reported upstream; until then a reboot clears a leak.
- The daemon's shutdown path: systemd sends SIGTERM after `ExecStop` removed the
  rules, and kills the daemon after `TimeoutStopSec=60` if it does not exit. The
  rules are gone before the daemon exits either way.
- The fresh-boot enablement of `rtpengine` is not decided here: the appliance
  ships with the service disabled, and the test enabled it only for the boot test.
- Kernel forwarding under load (the target is 6000+ concurrent calls).
