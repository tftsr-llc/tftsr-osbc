# Rolling upgrade of a pair (M4.8g)

## Description
A pair is upgraded one node at a time, each from its own mounted ISO, with no switch back. During the roll the two nodes run different releases, so the standby must refuse a peer that is too far away.

## Acceptance Criteria
- The active node tells its release with every offer of the shared configuration; nothing is told by a development build.
- A standby refuses an offer from a release more than one release away (different major, or minor numbers more than one apart, or a release that is not three numbers), with a reason that says to upgrade the nodes one after the other; the refusal stages nothing.
- An offer without a release (a node from before this check) and a development build are taken.
- The order of the roll is documented: standby, switchover, former active node.

## Work Implemented
- `buildinfo.CompatiblePeer`; `Store.SetRelease` and the `release` field of the offer (`internal/cfgstore/replica.go`); `Sender.Release` (`internal/replica/sender.go`); both wired in `cmd/osbc-api`.
- `docs/UPGRADE.md` (the rolling upgrade), `docs/MAINTENANCE.md`, `docs/ROADMAP.md`.

## Testing Needed
- Unit tests (included). Live on the lab pair: roll a pair between two releases, see the refusal with a third release, and see that calls survive the switchover. The freeze of configuration edits during a roll is still open.
