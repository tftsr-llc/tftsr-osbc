# Media ports for more than 4096 calls

## Description
A call takes four ports on a media address, so the range 16384-32767 stopped the SBC at about 4096 concurrent calls. The target is 6000 or more.

## Acceptance Criteria
- The range carries at least 10000 calls on one media address.
- The kernel hands none of those ports to anything else and keeps at least 8000 of its own.
- The reaper's listing holds every session the range can carry.

## Work Implemented
- RTP range 16384-57343 (relay configuration, packaged file, host firewall, listen-port validation).
- sysctl: the range is reserved and the ephemeral ports are 57344-65535.
- Relay listing: limit 20000 (was 10000), answer bound 16 MB (was 4 MB).

## Testing Needed
- **Upgrade:** open UDP 16384-57343 in firewalls outside the SBC before the first apply; that apply restarts the relay and cuts the audio of calls up.
- Load test: calls above 4096 with media.

## Found by the full integration run
The probe called media "moved" when a port appeared anywhere in the relay's answer, its own local ports included, which may now be 40000 and up. It now looks at the address sent to only.
