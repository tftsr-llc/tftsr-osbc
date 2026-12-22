# HA: the addresses of both heartbeat paths are not changed at once

## Description

A node that starts again with new addresses on both heartbeat paths does not hear its peer, which still uses the ones of before. It takes the healthy peer for dead and powers it off. Since #268 the running HA service does not take such a change while it hears its peer, but any other start of the process (a crash, a reboot) still did.

## Acceptance Criteria

- A commit or rollback that changes the addresses of both paths of a running pair is refused, with the way to do it.
- Two commits, one for each path, are refused when the HA service has not taken the first.
- An operator can always go back to the addresses the service runs on, and can correct a wrong address when the service does not run.

## Work Implemented

- `config.HA.PathsChanged` and `PathStep`; the gate of the store (`stepGateLocked`) uses it next to `TimingStep`.
- `Store.SetHAPathCheck` and `haReady`; `pathsReady` in `cmd/osbc-api` asks the HA service with the `runs-on` request.
- Docs: `HA-REPLICATION.md`.

## Testing Needed

- Unit tests: which paths changed (also with another spelling of an address), the gate on a commit and on a rollback, the question to the service in each of its answers.
- Live, on the lab pair: a commit of both paths is refused with the message and nothing changes.

## Known limits

- When the addresses of both links change in the operating system without a commit, the running service goes deaf by itself, and can fence.
- Removing the `ha` section and adding it again with other addresses is a new installation and is not checked.
