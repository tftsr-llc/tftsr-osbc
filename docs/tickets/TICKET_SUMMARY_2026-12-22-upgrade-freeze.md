# The configuration is frozen during a rolling upgrade

## Description

The two nodes of a pair are upgraded one after the other and can run different releases for hours or days. A configuration change made in that time can be refused by the older node, or be lost if an upgrade is undone. The owner decided on 2026-12-22 that changes are refused from the start of the first upgrade until both nodes run the same release, and that an administrator can lift that by typing a phrase, audited, so that an urgent routing fix is never blocked. Design: [UPGRADE.md](../UPGRADE.md).

## Acceptance Criteria

- Saving, importing, committing and rolling back a configuration are refused with 409 `frozen` on both nodes, from before the quiesce of the first node until both run the same release.
- An upgrade that did not end, and a power loss in the middle of one, keep the configuration frozen; one that was undone, or refused before anything changed, does not.
- What the active node runs still reaches the standby, and a commit that waits can be confirmed or goes back by itself.
- An administrator, and nobody else, lifts the freeze for an hour with the typed words; the audit log has who, why it was frozen and until when.
- The Configuration page says that it is frozen and why.
- A pair with a node of the release before this, and development builds, work as before.

## Work Implemented

- `internal/freeze`: what a node knows of the two upgrades, and the lifting.
- `internal/upgrade`, `cmd/osbc-upgrade`: the file `/var/lib/osbc-upgrading` around an upgrade and a recovery; an upgrade can be stopped while it waits for the calls, and the node is resumed.
- `internal/cfgstore`: the refusal; the answers of the standby tell its release and whether it is being upgraded. `internal/replica` hears them.
- `internal/api/freeze.go`: `GET /v1/config/freeze`, `POST /v1/config/freeze/lift`; the banner on the Configuration page.
- Docs: `UPGRADE.md`, `MAINTENANCE.md`, `API.md`, `ROADMAP.md`.

## Testing Needed

- Unit tests: the whole roll as each node sees it; every test of the upgrade checks that the configuration is frozen exactly while an upgrade did not end.
- Live on the lab pair: two releases that differ, a change refused on the active node, the freeze lifted, the change on both nodes, and the end of the freeze when the releases match.

## Security review

Two rounds. Fixed: an upgrade killed or stopped while it waited for the calls left the configuration of both nodes frozen and the node quiesced (also when the service of the web interface was stopped, which took the reader of its output away); a restart of the management service, or a power loss, ended the freeze early; a peer replaced by a development build, or a pair taken apart, kept what was known of the old one.
