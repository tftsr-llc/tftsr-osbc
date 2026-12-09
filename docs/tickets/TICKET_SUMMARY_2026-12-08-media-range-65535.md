# Media range widened to 16384-65535

## Description
Ten thousand concurrent calls need about 44,700 media ports at the call rates the target implies, because an ended call keeps its ports for five
seconds (`delete-delay`). The shipped range 16384-57343 (40960 ports, 10240 calls) leaves no headroom. The relay's range is now 16384-65535
(49152 ports, 12288 calls on one media address). The kernel's ephemeral ports move out of the way to 10000-16383, below the relay's ports.

## Acceptance Criteria
- The relay's packaged and rendered configuration, the firewall rules of a service link, and the image's sysctl file all carry the same range.
- The kernel's ephemeral range is below the relay's range, at least 4000 ports wide, above the well-known ports, and holds none of the fixed
  listeners (SIP 5060 and 5061, HA sync 7912, API 8443, valkey 6379).
- The range carries at least 10000 calls on one media address, and a SIP UDP listen port inside the range on a media address is still refused.
- The live firewall scan probes the new edge (65535 open on a service link) and the port below the range (16383 filtered).

## Work Implemented
- `internal/config/config.go`: `MediaPortMax = 65535`.
- `internal/render/rtpengine_template.go` and `packaging/rtpengine/rtpengine.conf`: `port-max = 65535`.
- `packaging/sbc/sysctl-osbc.conf`: `ip_local_reserved_ports = 16384-65535`, `ip_local_port_range = 10000 16383`. The range is 6384 ports: it
  contains no listener of the appliance by default, so no reservation of those ports is needed.
- `internal/config/config.go`, `interfaces.go`: `EphemeralPortMin` and `EphemeralPortMax` (10000 and 16383); a listen port (UDP, TCP, TLS) and the management ports
  (`https_port`, `ssh_port`) inside that range are refused at validation, so a fixed listener cannot be given a port the kernel hands out.
- Tests: the sysctl test asserts the ephemeral range is below the media range and clear of the fixed listeners; a new test asserts the media range
  ends at 65535; the firewall, forwarding (jump rule) and image tests use the new range; the live firewall probe list uses 65535 and 16383.
- Docs: CONFIG.md (the port range, capacity, the upgrade note for the outside firewall, which now covers 16384-57343 as well), NETWORK.md,
  ROADMAP.md (capacity line), RTPENGINE-BUILD.md (the jump rule example).

## Testing Needed
- `go test -race -count=1 ./...` and `make lint` (both build tags). The integration tests that changed (the image sysctl test, the reaper's
  port count of 49152, the firewall probe list, the siprobe comment) run only in the integration run, not yet executed.
- **Upgrade:** a node must have the new sysctl values before the relay uses the ports above 57343. The image's sysctl file takes effect at boot;
  a running node needs `sysctl --system` or a reboot first. Otherwise the kernel may still hand out 57344-65535 as ephemeral ports.
- **Upgrade (HA pair):** both nodes are upgraded and applied in one maintenance window; a takeover by a node still on the old release loses
  the audio of calls on ports above 57343.
- **Upgrade:** open UDP 16384-65535 in every firewall outside the SBC before the first apply; the apply restarts the relay and cuts the audio of
  the calls in progress.
- Load test: calls at the target rate with media, with the port count checked against 49152.
