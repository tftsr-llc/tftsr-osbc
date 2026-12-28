# Media closed by default

## Description

A media port took packets from any address, so audio could be injected into a call or a silent party's audio taken over. Owner decision (2026-12-27): media is closed to everything but trusted endpoints. Each trunk lists its media networks or states that its audio comes from its SIP addresses. An address that is not listed means a call with no audio, 911 included (accepted by the owner).

## Acceptance Criteria

- A commit is refused while a trunk, or the callers that are no trunk, has neither `media_networks` nor `media_from_sip_addresses`.
- A rollback, the console's network commands, replication and the start of a stored configuration are never refused for it. A stored configuration without the statement runs as before, with a warning.
- The firewall lets only trusted endpoints reach a media address whose users all stated; refused packets are counted and alarmed.
- Host names are kept current with the trust times of SIP.
- A commit or rollback that closes or narrows media while calls are up takes the live-audio phrase.
- Without an `interfaces` section the SBC says what stays open.

## Work Implemented

- `media_from_sip_addresses` per trunk and in `security`; warnings `media_not_stated` and `media_unfiltered`; `media_proxy_name` is gone.
- nftables: accept rules per source (networks, ports, host-name sets), then a counted drop. Established flows are accepted before them.
- `osbc-mediafw` (service and 10 s timer, `CAP_NET_ADMIN` only) resolves names, writes `/etc/osbc-firewall/names.d`, reads the drop counter. `osbc-apply` runs it before the rules load.
- Commit gate in the API; alarms `media.dropped` and `media.filter`.
- Documents: CONFIG.md, NETWORK.md, ALARMS.md, ROADMAP.md.

## Upgrade note

The source ports of a media-only proxy set element now limit its media. A configuration that was already closed by `media_networks` and has such an element with `ports` would be restricted at the upgrade, with no commit and so no live-audio phrase. No released or main configuration can be affected: proxy sets are only on unreleased branches, and main has none. Whoever ran a build of those branches should check such elements before upgrading.

## Testing Needed

- `make integration`, including `TestClosedMediaThroughTheSBC` (written, not run). Its expected string is derived, not observed.
- On an appliance with SELinux enforcing: `osbc-mediafw.service` runs, `nft` reads the file in `names.d`, the counter is read; the include of an empty `names.d` loads.
- Boot, and an apply that adds a host name, with calls up.
- A carrier whose media nodes differ from its SIP addresses.
