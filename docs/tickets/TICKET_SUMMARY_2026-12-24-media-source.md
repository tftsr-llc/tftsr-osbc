# Where the media of a call may come from

## Description

The SBC gave the media relay no limit on the source of a call's media, and the firewall opened the media ports to every address. Audio from an address that has no part in a call could reach a running call, and a side
that had not sent anything yet could lose its audio to somebody who sent first. Nothing counted or told it. RTCP had the same gap; MSRP has a check of its own.

A stricter relay is not safe for every peer: a party behind NAT, one that sends from another port than it signals, or one whose address changes without a re-INVITE would have no audio. An emergency call must rather have audio than be strict.

## Acceptance Criteria

- With no change of the configuration the relay is told exactly what it was told before, and every kind of call that has audio keeps it.
- An administrator can choose for each trunk, and for the callers that are no trunk, from where the relay takes media, in the web interface, the CLI and the file, with the cost of each choice written beside it.
- The choice holds for both directions of setting up a call, for early media, hold, resume, a re-INVITE from either side and after a takeover, and never reaches the other side of the call.
- The media ports are open to the known networks only when the networks of everybody who uses the media address are known; otherwise they stay open and a note says for whom.
- An alarm and a counter tell of audio from an unexpected source and of a far address that changed, with the calls it concerns, once for each call, at a cost the relay can bear with 6000 calls.
- RTCP is covered by the firewall and by the relay's check.
- Nobody the script lets in is left out by the firewall: a trunk with a host name counts on every listener, as the script trusts it there.
- An emergency call is looked at first by the watch, however many other calls there are, and its alarm is major.

## Work Implemented

- Configuration: `media_source` (`any`, `learned`, `signalled`, `follow`) and `media_networks` for a trunk and in `security` (`internal/config/mediasource.go`), with validation, help texts, the notes `media_ports_open`, `media_address_unused` and `media_source_follow`, the warnings `media_learned_open` and `media_source_emergency`, and the
  export format (documents made before still import). The trunks of a parallel rule must have the same `media_source`. `security.media_source` other than `any` needs the addresses of every trunk.
- Script (`internal/render/kamailio.go`, `routing.go`): the words for the relay are kept for each side of the dialog and go with every offer and answer of that side. A configuration without a choice renders the same script as before.
  A caller known only by the address a host name resolved to gets no choice.
- Firewall (`internal/render/firewall.go`): the media ports of an address are limited to the known networks when all are known.
- The watch (`internal/relay/mediawatch.go`, `cmd/osbc-reaper`, `internal/sigstatus/media.go`): once a minute `list` and one `query` for each call, a second look at calls in doubt, a report in `/run/osbc-reaper`, the alarms
  `media.source.unexpected` (major), `media.source.changed` (warning) and `media.source.changed.emergency` (major) and the metrics `osbc_media_source_unexpected_total`, `osbc_media_source_changed_total` and
  `osbc_media_source_watch_incomplete`. A call is in doubt only when a second source sent since the last look; packets of all sources but the largest are added up; each call is counted once.
- Tests: the relay with every choice and kind of peer, plain and SRTP, with RTCP and after a takeover (`internal/relay/mediasource_integration_test.go`); whole calls through the script, emergency calls too (`internal/render/mediasource_integration_test.go`);
  the firewall seen from outside; the script compared with the firewall for 576 configurations of two links (`internal/render/mediapeers_test.go`).
- Documentation: `docs/NETWORK.md` (what each choice gives and costs), `CONFIG.md`, `ALARMS.md`, `MONITORING.md`, `ROADMAP.md`.

### Merged with main (2026-12-27)

- The report and the state of the watch share `/run/osbc-reaper` with the list of held sessions; the unit's `RuntimeDirectory` makes it (no line in tmpfiles).
- A `$var` that is given a dialog variable as it is holds 0 when the value is missing (a call set up before this release, or whose copy lacks it): the words are read as text now, so nothing is added.
- A commit or rollback that narrows where the media ports take audio from, with calls up (or a count that cannot be read), asks for the phrase of live audio (`render.NarrowsMedia`).
- From the security review of c33250a3: the choice of a call that moved to another trunk is written into the table the other node of a pair reads (`tsrc`, `csrc`); every trunk counts as able to carry an emergency call; the warning `media_source_caller_any` names trunks whose incoming calls get `any` although a choice is written.
- The firewall test reads the resolver's names from `osbc-dns.json`.
- **Lost by the merge, for the owner to accept or change:** main's relay has `ssrc-reporting = none` (no answer too large for a datagram), so it lists no RTP sources. `media.source.unexpected` is raised only for what a
  `learned` or `signalled` side throws away: a second sender into an `any` or `follow` side raises nothing. `media.source.changed` is as before. The acceptance criterion on an alarm for audio from an unexpected source
  is met in part.

### For the release notes

- Nothing changes until `media_source` or `media_networks` is set. Three new alarms may appear.
- An older release refuses a configuration export that holds the new fields.

## Testing Needed

- On an installed SBC, a commit that narrows `media_networks` with calls up: the phrase is asked in the web interface and the CLI, and which calls lose audio once it is typed (the firewall takes it at once).
- Not asked: a commit with a time to confirm that goes back by itself to narrower `media_networks`.

- The new files and the folder `/run/osbc-reaper` on an installed SBC: the unit `osbc-reaper.service`, the report, and both alarms on the alarm page.
- A pair: a call with a choice taken over by the other node through the whole SBC (the relay's part and the copy of the dialog are tested apart).
- With carriers: whether each sends from the address and port it signals, and from which networks, before any choice other than `any`.
- The relay with kernel forwarding: every test here ran with forwarding in user space. By its source the module drops what a strict side refuses and counts each stream apart, but that was read, not run.
- `follow` with a carrier or a peer that needs it: at the relay it gives all of the audio only to a party behind NAT, and not behind every NAT ([NETWORK.md](../NETWORK.md#where-media-may-come-from)).
