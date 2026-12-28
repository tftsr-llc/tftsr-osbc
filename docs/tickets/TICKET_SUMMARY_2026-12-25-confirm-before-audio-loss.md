# Ticket summary: confirm before live audio is lost (2026-12-25)

## Description

Owner decision 2026-12-25: a stop, upgrade or HA settings change on the active node that would cut live audio must require a typed confirmation. Before, a stop or upgrade waited at most 10 s and an HA settings switchover about 60 s for the standby to have the media, then went on without asking, and live audio was lost, 911 calls included. No call drops unless a person ends it or a BYE arrives.

The count of calls that would lose audio comes from `fix/relay-foreign-delete` (not yet merged to `main`), which this branch merges on top of `feat/no-call-drops`. Merge order: both of those before this one.

## Acceptance Criteria

- Every operator path (console, REST, web console, CLI) refuses an action that would cut live audio until the person types a phrase naming the number of calls.
- The refusal shows how many calls, and how many 911 calls (or that this is not known).
- The refusal and the confirmation are in the audit log.
- New HA settings are never handed over by themselves while that would cut audio.
- A shutdown that cannot ask anyone is not delayed or blocked any further than before.

## Work Implemented

- `internal/ha/audioloss.go`: one rule for what a stop of the node, or a restart of the media relay, costs. Anything not known counts as audio lost.
- HA settings hand-over: the 60 s limit is gone. It is held until the standby has the media (or no call is up), or an administrator confirms a switchover with the phrase. The alarm `ha.settings.pending` names the phrase.
- Console: `restart`, `poweroff`, `ha leave`, `service restart ha|media`, `config rollback`, `config import`, `network revert`, `backup restore` and `upgrade recover` are refused while they would cut audio; the word `anyway` plus the typed phrase goes on.
- REST: `confirm_audio` on `config.commit` and `config.rollback` when the change alters the relay's file or the addresses of a heartbeat path (409 `audio_at_risk`). `upgrade.apply` with `drop_calls` also needs `confirm_audio` when calls are up; the web page asks for it.
- A phrase may name only a little more calls than there are (a tenth, at least 3).
- A held change of heartbeat addresses is alarmed at once as one path; unreadable settings clear the hold.
- CLI and web page ask for the phrase when they get `audio_at_risk`.
- Audit: `audio_calls`, `audio_emergency_calls`, `confirmed`.
- Docs: HA-REPLICATION ("Actions that would cut audio"), API, CLI, CONSOLE.

Limits:

- The number of 911 calls is known only when the standby lacks media. When every call of the node would lose audio it is said to be not known.
- The call count is up to 90 s old (published every 30 s). A call that began since is not counted.
- The console asks for `config import` and `network revert` whenever calls are up, also when the change would not touch the relay. Console `setup` and `network set-address|web-address|web-allow` are not gated.
- An API token can send the phrase.
- The automatic revert of an unconfirmed commit can restart the relay and asks nobody.

## Sessions without a call record (owner decision 2026-12-26)

The media relay can keep sessions that have no dialog, whose audio may be live. Every action above now counts one as audio at risk while it had a packet in the last 2 minutes, and when anything about it is unknown; a marked 911 one asks for `CUT THE 911 AUDIO IF IN USE`.

- Source: the relay itself, asked at the time of the action (`relay.CountLeftovers`, `sigstatus.LeftoverAudio`). The reaper's list is up to a minute old and lists no session that became one since, so it is not used.
- Console: asks directly (root). REST: the new spool operation `leftover-audio` of `osbc-maint`; no service got new rights.
- A relay on another host is not restarted by anything on this one, so it is not asked.
- `ha switchover` (all surfaces, also asked by the standby) and the automatic hand-over of new HA settings: the HA service asks its own relay (4 s), with the published dialog list (written every 30 s, accepted up to 90 s; a session younger than the list is a new call). The list does not count when the signalling service is not active or restarted since it was made; a relay unit that is down means no sessions. New settings are held until such a session is silent. The API and console accept the 911 phrase for a switchover.
- An upgrade that drains calls waits for such sessions like calls; with `drop_calls` the phrase asked at the request covers them. After 3 minutes with no call up and only an unknown answer it gives up and resumes; an unknown answer never drops anything.
- `osbc-upgrade-web.service` may now use IPv4 to 127.0.0.0/8, to ask the relay. It has no `SocketBindDeny=any` and no `RestrictNetworkInterfaces=lo` (as `osbc-maint` has): the dnf/rpm steps run inside this unit and it was not shown that they tolerate them. `IPAddressDeny=any` with loopback only is what limits it.
- Not covered: everything that cannot ask, and `osbc-upgrade apply -drop-calls` typed in a root shell.
- Not proven: what the real relay puts in "last packet" for a session that never had a packet (if it is the time the stream was made, such a session asks for up to 2 minutes); that a leftover's audio is lost in a hand-over to a standby that has all calls (assumed lost).

## Testing Needed

Done: unit tests and the web page's node tests; no image build and no integration test.

To run later:

- `TestASessionWithoutADialogCountsAsAudioWhileItHasPackets` (written, not run).
- Lab pair: that `osbc-ha` (its own user, sandboxed) gets an answer from `systemctl show` for `kamailio` and `rtpengine`.
- Lab: try `SocketBindDeny=any` and `RestrictNetworkInterfaces=lo` on `osbc-upgrade-web.service` through a whole upgrade.
- Lab pair, after a restart of the signalling service with a call up: `ha switchover` and an HA settings commit (held while audio flows).
- Lab: an upgrade from the web page with such a session (waits; proves that the unit's loopback rule reaches the relay).
- Lab: restart the signalling service with a call up, then console `service restart media` and a relay-changing commit (phrase asked while audio flows, not after 2 minutes of silence); the same with a 911 call; a commit starts `osbc-maint.service` and gets its answer.
- `make integration` (in full), in particular `./internal/ha/...`, `./cmd/osbc-api/...`, `./cmd/osbc-console*`, `./internal/render/...`.
- Lab pair: an HA settings commit with calls up while the standby lacks media (held, alarm, `ha switchover anyway` moves it); the same with an idle pair (goes on by itself), including a change of the HA link addresses.
- Lab pair and single SBC, with calls up: console `poweroff`, `restart`, `ha leave`, `service restart media`; a commit that adds `ha` from the web page and from `osbc-cli`.
- A healthy pair with calls up: `poweroff` of the active node asks nothing and no audio is lost.
- `systemctl poweroff` of the active node with media missing: unchanged (waits 10 s at most).

## Open Questions

1. A shutdown that cannot ask (`systemctl stop`, `reboot` from a root shell, power button, hypervisor) still goes on after 10 s and can lose audio. Is that accepted, or should it be handled some other way? Nothing was invented that would hang a shutdown.
2. Should the number of 911 calls be published with the call count, so that it is known in every case?
