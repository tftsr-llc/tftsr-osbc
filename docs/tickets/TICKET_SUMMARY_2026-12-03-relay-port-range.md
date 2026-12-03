# The relay's default port range, widened

## Description

The relay's default range was 30000 to 39999: 10000 ports (about 2500 sessions leaked by a restart fill it) and 32768 to 39999 of it overlaps the kernel's ephemeral ports, which other sockets take. It is now 16384 to 32767: 16384 ports, below the ephemeral range.

## Acceptance Criteria

- The packaged `rtpengine.conf`, the renderer's template and the firewall's range say the same (a test keeps them equal); the firewall of a service link opens 16384 to 32767 on its media addresses.
- The reaper and the port alarms read the range from the relay's configuration.

## Work Implemented

- `packaging/rtpengine/rtpengine.conf`, `internal/render/rtpengine_template.go`, `internal/render/firewall.go` (`MediaPortMin`, `MediaPortMax`), the tests, the live firewall scan (it probes the edges of the new range: 16384, 24000, 32767 open, 16383 and 32768 filtered), CONFIG.md, ROADMAP.md.

## Security review

Fixed: the Makefile rebuilds the relay's RPM when the files that go into it changed (a stale RPM carried the old range into every image; an image test now compares the relay's file in the image with the packaged one); the image reserves the range from the kernel's ephemeral ports (`sysctl.d`); a SIP port inside the media range on a media address is refused; `hostnet-run-*` and `firewall-run-*` are ignored by git. Documented: the first apply after the upgrade restarts the relay and the outside firewall has to open the new range first (CONFIG.md); the range edges (16384 even, 32767 odd: 8192 whole RTP/RTCP pairs).

## Testing Needed

- `go test -race ./...`, `make lint`; `make integration` (the firewall scan and the reaper's port count).
- On an installation: open 16384 to 32767 (UDP) in any firewall outside the SBC; 30000 to 39999 is no longer used.
