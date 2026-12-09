# RTPEngine kernel forwarding (nft_rtpengine) on the appliance

## Description
The relay forwards media in the kernel through the `nft_rtpengine` module when it loads, so that media does not pass through the daemon's userspace
loop. The module is used only when every step of its setup succeeds at boot; otherwise the relay forwards in userspace, as before. The module's
rules are reached only through a jump from the INPUT chain limited to the configured media port range, so that no other UDP port (SIP on 5060,
DNS) reaches the module. The root steps run from fixed paths with fixed timeouts, and the daemon holds only the capability it needs.

## Acceptance Criteria
- With the module loaded and the rules made, media on the configured range is forwarded in the kernel; a packet outside the range is not taken
  by the module.
- A stop of the relay removes the jump and the rules before the daemon exits, and the module is unloaded when no reference remains.
- A failed start, a refused table or a module that cannot be loaded leaves the relay in userspace; the decision holds until a reset.
- Rules that cannot be removed are flushed, and when they survive the table is killed and the event is logged at crit.
- The stop signals no process from the script; systemd sends the termination signal itself.
- Every root command runs under one deadline per run, well under the unit timeout; a refused or expired run never blocks the unit.
- The rules are not made unless the module's control tree belongs to the daemon's user.
- The daemon holds only CAP_SYS_NICE; the root steps hold only CAP_SYS_MODULE and CAP_NET_ADMIN.

## Work Implemented
- `packaging/rtpengine/forwarding.sh`: clear-rules, make-rules, start, fallback and reset. Each run has one deadline (`budget`) and each command gets
  only the time left (`run_t`). The jump is found by its exact comment (`rtpengine-media`) and its numeric handle, and removed by handle; a listing
  that cannot be read is a failure. The media range is read from `/etc/rtpengine/rtpengine.conf`.
- `packaging/rtpengine/start.sh`: the daemon's kernel-mode start (`--table=0 --xtables --nftables-chain=`).
- `packaging/rtpengine/rtpengine-forwarding.service` and `rtpengine-forwarding.conf`: the root oneshot unit (SupplementaryGroups=ngcp-rtpengine,
  explicit timeouts, ExecStop and ExecStopPost hooks, the daemon's ExecStartPre and ExecStartPost hooks with the `-` prefix where a failure must not
  fail the unit).
- `packaging/rtpengine/forwarding_test.go`: the harness with fake nft, modprobe, rmmod, date, id and daemon, covering the paths above.
- `docs/RTPENGINE-BUILD.md`: the kernel forwarding design, budgets, capabilities and open items.
- `packaging/rtpengine/rtpengine.spec`: installs the four forwarding files (Source4 to Source7), requires kmod and nftables, and describes the
  kernel mode. Kept to these edits because the branch fix/relay-double-close edits the same file.

## Testing Needed
- The appliance layer builds on x86 (`docker build` of packaging/appliance/Containerfile): the module checks run in the image's kernel, which neither the integration suite nor CI builds.
- Package tests: `go test -race -count=1 ./packaging/rtpengine/`, `make lint` (both build tags), `shellcheck` on `forwarding.sh` and `start.sh`.
- On the lab SBC after the package is rebuilt (the installed copy of the scripts must be replaced from this tree):
  - A fresh boot in kernel mode with the jump present and limited to the range.
  - Media forwarded in the kernel in both directions; traffic to the SIP port unaffected.
  - A crash during a held kernel call falls back to userspace, and the module unloads after the stop.
  - Restart and stop cycles keep the module reference count stable and leave no jump behind.
- Not yet tested on a live host: a deadline that expires on a real nft, a rule that cannot be removed (kill path), and a control tree owned by another user.
- Load test with the target call count before the kernel path is enabled in the appliance image.
