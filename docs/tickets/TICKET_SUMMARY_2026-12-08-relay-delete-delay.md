# Media relay runs out of ports under short calls

## Description
Load test on the appliance (4 vCPU, 6000 calls of signalling at 140 calls a second, 45 s calls): 139 of 20200 calls
got 503. The relay logged "Ran out of ports". It keeps an ended call, with its four ports, for `delete-delay` seconds
(default 30): 6000 live calls and about 4200 ended ones need the whole range of 40960 ports.

## Acceptance Criteria
- An ended call gives its ports back after a few seconds, in the shipped and the generated `rtpengine.conf`.
- 6000 calls at that rate fail none.

## Work Implemented
- `delete-delay = 5` in `packaging/rtpengine/rtpengine.conf` and the renderer's copy; docs/CONFIG.md.

## Testing Done
- Unit test (failed before the change).
- Lab SBC with the delay lowered by hand to 2 s, nothing else changed: 6000 calls, 0 of 20111 failed.

## Testing Needed
- The next appliance image, with 5 s as shipped, at 6000 calls.
- Upgrade: the first configuration applied rewrites `rtpengine.conf` and restarts the relay, cutting the audio of
  calls in progress, as for any change of that file.
