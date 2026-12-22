# HA: the addresses of both heartbeat paths are not changed at once

## Description

A node that starts again with new addresses on both heartbeat paths does not hear its peer, which still uses the ones of before. It takes the healthy peer for dead and powers it off. Since #268 the running HA service does not take such a change while it hears its peer, but any other start of the process (a crash, a reboot) still did.

## Acceptance Criteria

- A commit or rollback that changes the addresses of both paths of a running pair is refused, with the way to do it.
- A change of one path is refused when the HA service would then hear its peer on no path that it hears it on now: the other path is down, or its own change still waits.
- An operator can always go back to the addresses the service runs on, and can correct a wrong address when the service does not run.

## Work Implemented

- `config.HA.PathsChanged` and `PathStep`; the gate of the store (`stepGateLocked`) uses it next to `TimingStep`.
- `ha.Node.PathsMayChange` and the request `paths` on the control socket: the HA service decides with the addresses it uses and the paths it hears its peer on.
- `Store.SetHAPathCheck` and `haReady`; `pathsReady` in `cmd/osbc-api` asks, for up to 10 s while the service starts.
- Docs: `HA-REPLICATION.md`.

## Testing Needed

- Unit tests: which paths changed (also with another spelling of an address), the gate on a commit and on a rollback, the question to the service in each of its answers.
- Live, on the lab pair: a commit of both paths is refused with the message and nothing changes.

## Security review

First round: a wrong address could not be taken back while it waited (the check compared whole settings, and the test used an answer the real service never gives), two wrong addresses on a lone active node could not be corrected, a short restart of the HA service skipped the check, and the other path was not checked to be up. All fixed by letting the HA service decide; tested with the real node.

Second round: cleared for a merge. Two low findings are fixed too: a service that had just started counted as one that does not answer, and a commit that waited while `osbc-api` ended went through unchecked.

## Known limits

- While no peer is heard, any change is accepted, also when the peer is healthy and only silent for a moment. The running service does not take such a change once it has heard its peer; a crash or a reboot meanwhile does.
- With the HA service down for more than 10 s, two commits, one for each path, are accepted. The service then starts on both.
- When the addresses of both links change in the operating system without a commit, the running service goes deaf by itself, and can fence.
- Removing the `ha` section and adding it again with other addresses is a new installation and is not checked.
