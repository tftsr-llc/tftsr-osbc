# SIPREC: recording calls at a recording server

The SBC is a SIPREC session recording client (SRC, RFC 7866 with the metadata of RFC 7865). On request it opens a recording session at a recording server and sends it a copy of the media of a call, one stream for each direction, with metadata that says who is on the call. It is a paid, licensed feature (`siprec`; [LICENSING.md](LICENSING.md)): a configuration with a `siprec` section is refused without it.

## What starts a recording

Two things, and both are the administrator's: the management API (`POST /v1/recordings`, permission `recordings.manage`, admin role; every request is in the audit log), and **the configuration**. A trunk with `"record": true`, or a routing rule with `"record": true`, has every call it takes recorded from the moment the call is answered: the script marks the dialog, lists the answered call for the recording service, and the service starts the recording within about 2 seconds. The mark is never taken back, so a call that moves to another trunk goes on being recorded. A recording an administrator ends through the API stays ended (the service does not start it again while the call stands); a recording that no server took is tried again after a wait that grows ([Tries and media ports](#tries-and-media-ports)). **Nothing a SIP peer sends can start or end a recording** (the vendor behaviour of starting one by an INFO message is a spoofing vector and is not built): a call is recorded only when the trunk or the rule that took it says so. `record` needs the `siprec` section. On a trunk it marks the calls routed *to* that trunk (not those that arrive from it); a parallel rule takes only its own `record` (the trunk that will answer is not known when the call is marked, so a trunk of a parallel rule may not record). For these recordings a call is an emergency call (no limit on recordings, tried for as long as it stands, the alarm `siprec.unrecorded`) only when the dialog says so: the NENA identifiers or the SBC's own emergency mark, never the To header, which the caller writes. If the recording service restarts, the calls still marked are recorded again, those an administrator had ended included. On a pair the list of marked calls is copied to the other node with the dialogs, and the recording service of the standby waits (the management service tells it the role every 5 seconds; a role not heard for 30 seconds, or reported as unknown, is taken as active, so that a lost word never costs a recording; the price is that a standby whose word is lost for that long dials the marked calls too, which gives the recording server sessions with no audio, and the calls an administrator ended through the API are recorded again by the new active node, because that stop is kept in the memory of one node only): after a switch the new active node records the marked calls that are up, emergency calls first, within a few seconds, and the node that gave up the role ends its recordings. A call is recorded by the new node from the switch on, not from its answer, so the recording at the server is a new session. A restarted node asks its peer for the list (`dmq_init_sync`), and an entry is used only when its From-tag is the dialog's own. A recording attempt that cannot be made is written to the journal at most once a minute.

```
POST /v1/recordings            {"call_id": "<Call-ID of an answered call>"}   -> the recording's state
GET  /v1/recordings            the calls that are held, and the recording servers that hold them   (recordings.read: operator, admin)
DELETE /v1/recordings/{call_id}   ends the recording; the call goes on
```

Errors: `404 no_call` (no answered call has that Call-ID, or two do), `404 not_recorded`, `502 no_server` (no recording server answered), `502 no_media` (the media relay gave no copy), `409 no_audio` (nothing to record: no audio since this node took the call over, or its media has ended), `429 limit`, `429 no_ports` (recording may take no more media ports), `503 unavailable` (the recording client cannot be reached), `404 not_available` (the running configuration has no `siprec` section).

## How it works

Three programs, each with the least it needs:

| Program | Does | Runs as |
|---|---|---|
| `osbc-api` | takes the request, checks the role, writes the audit record, asks the recording client over loopback (127.0.0.1:8098) | `osbc` |
| `osbc-siprec` | asks the media relay for a copy of the media, opens the recording session, keeps the table of recordings, ends them on request or when it stops | `osbc-siprec` (no other group) |
| `osbc-dialog` | answers on a unix socket: the dialog data (tags, URIs, NENA identifiers) of an answered call by its Call-ID, the list of marked calls, and the codecs of one | `osbc-dialog` (group `kamailio`) |

The recording client never reaches the signalling service's control socket, which could end calls: the helper is the only part that holds that group, and it asks `dlg.dlg_list` for one Call-ID and nothing else. Only the management service may connect to the client's control port (a firewall table, `osbc-siprec-guard.nft`).

The media is copied by the relay (RTPEngine `subscribe request`, `subscribe answer` and `unsubscribe`; for a call that may have been taken over from the other node of a pair, [another way](#after-a-takeover); verified against the pinned release on the lab image): the call's own media is not touched, and ending the recording stops the copy.

1. `subscribe request` for the From-tag and the To-tag of the call gives an SDP with two send-only streams.
2. The client labels the streams (`a=label:1`, `a=label:2`) and sends the server an INVITE with a `multipart/mixed` body: that SDP and the metadata (`application/rs-metadata+xml`, `Content-Disposition: recording-session`), with `Require: siprec` and the `+sip.src` feature tag in the Contact.
3. The server's 200 carries its SDP; the client gives it to the relay (`subscribe answer`; [the codecs](#the-codecs-the-server-takes) are completed first), sends the ACK, and the relay starts sending the media.
4. Ending: `unsubscribe`, then a BYE.

The metadata is RFC 7865 `complete` data: the session with its start time, both participants (their URIs), two streams (one for each sender), and the associations. **Every time is UTC.** When the dialog carries the NENA call and incident identifiers (an emergency call with i3 logging) they are in the session's extension data (namespace `urn:tftsr:osbc:siprec:nena:1`, elements `callid` and `incidentid`).

## Recording servers

`siprec.servers` is an ordered list. With `mode` `active-standby` (the default) the first server that answers records the call and the others are tried, in order, only when it does not. With `parallel` and `parallel: N` (2 up to the number of servers) the call is recorded at N servers at once, taken in order, a failed one being replaced by the next. A server that does not answer within `timeout_seconds` (default 8) counts as failed (the INVITE is repeated at 500 ms, 1 s, 2 s as RFC 3261 says).

## The codecs the server takes

A recording server may take only some of the codecs it is offered (RFC 3264, section 6.1), and need not take the digits (`telephone-event`). **It must take at least one audio codec of each stream**, with the number it was offered with. These answers are a failed try (the next server is asked; the call counts as not recorded when none is left):

- none of the codecs of a stream;
- a stream that is declined (port 0), the video of a call too: the relay takes no such answer;
- SRTP or DTLS for audio that was offered as plain RTP: the relay would say ok and send nothing the server can use. The audio of a side with SRTP may be offered as SRTP; there the server may take SRTP with a key of its own, or plain RTP, and gets it decrypted;
- a direction that does not receive (`a=inactive`, `a=sendonly`) for audio, by the stream's own line or the session's: the relay would say ok and send nothing.

What a server gets that takes only some of the codecs:

- **The relay sends it the packets of the call as they are, whatever it took**: every codec, and the digits, with the numbers of the offer. A server must pass over a payload type that it did not take. Nothing is transcoded (the relay is built without it), so a codec that was not taken costs no processor time, and the packets can stay in the kernel's forwarding.
- RTPEngine by itself refuses an answer that lacks a codec of the offer ("Failed to process subscription answer"), and the call was then not recorded. So the client gives it the server's answer with the codec lines of the offer; the address, the ports, the direction and all else are the server's own (`internal/siprec/heard.go`). The flag `allow transcoding` would do the same with the relay as it is built now, and would make it transcode in silence the day it is built with transcoding.
- **A call that uses a codec the server did not take** (from the start, or after a change in mid-call, by a re-INVITE or without a word) is recorded as packets that the server may not be able to play. Every 10 seconds the client asks the relay about the calls where that can be. Such a call counts in `siprec.calls.not_recorded`, the status has it in `unheard`, `GET /v1/recordings` shows the codec in `unheard_codec` (`recording` stays `true`), the page Recordings says it in the column Sound, and the journal names it once. The recording goes on: the call may go back. With `parallel`, one server that took the codec is enough.
- The relay names the codec it has seen **most** of on a stream. A call that changes to a codec that was not taken is therefore noticed only when it has used it for longer than the one before: after ten minutes in PCMU, ten minutes later. **A recording server should take every codec that the trunks may use**; `allowed_codecs` of the trunk keeps a call to those that it takes.

## Tries and media ports

The copy of a call takes as many media ports as the call (four), and a relay with no free port gives a new call no audio. So recording is bounded, and **the audio of calls comes first, before the recording of an emergency call too**:

- **A try that fails leaves nothing.** The client chooses the tag of every leg it asks the relay for (`osbcrec-...`), so it can take it away (`unsubscribe` of that tag) also when the relay refuses, or does not answer. What cannot be taken away at once is taken away later (every 10 seconds). `delete` is never used: it could end the call.
- **The wait grows**: 10, 20, 40, 80, 160 and then 300 seconds. An emergency call is never given up: it is tried every five minutes for as long as it stands. Any other call is tried 6 times (five minutes), then it is left, and counted in `siprec.calls.not_recorded` until it ends. All calls together get 30 repeated tries a minute that fail, at most 10 in a round of two seconds, emergency calls first; a first try is never held up.
- **When the recording servers are back** (a recording is made, whoever asked for it, after none was for 30 seconds), all calls they did not take are tried again at once, 10 in each round, emergency calls first, the ones that were left too. There is no probe of an idle server: with no new call the first emergency call to be tried again finds it, within five minutes.
- **Recording holds at most half of the media ports** (24,576 of 49,152), and takes none that would leave fewer than a quarter of the range free. A recorded call needs eight ports, four of its own and four for the copy, so with every call recorded at one server that is about 4,600 calls.
- **Recordings of calls that are not emergency calls stop earlier**: at three quarters of what recording may hold (18,432 ports), and when fewer than three eighths of the range would be left (about 3,840 calls, all recorded). The next 760 or so emergency calls are then still recorded.
- An emergency call that is not recorded for want of ports raises `siprec.unrecorded`, once. A call that is not recorded for that reason is looked at again every 30 seconds. When the ports in use cannot be counted, the alarm `siprec.ports.unknown` says that only the bound on what recording holds is kept.
- **Emergency calls have their own places for the dials** (eight, beside four for the others), and a round does not wait for the dials of the one before: a new emergency call is dialled within about two seconds, whatever the recording servers do with 200 other calls. **When the servers are dead each dial takes its whole time**: `timeout_seconds` for each server of the list (16 seconds with two servers and the default). More than eight emergency calls that come up at once then wait for a place, one such time for each further eight, and with only the first server dead every call is recorded later by its `timeout_seconds`. A server found dead is not passed over: it would then be missed when it is back. A short `timeout_seconds` (2 or 3 on a local network) keeps both waits short.
- **A call that is in the list and is not found as listed counts as not recorded** after three rounds ([ALARMS.md](ALARMS.md#recording-client)).
- A call whose session the relay does not hold, or that has carried no audio since a takeover, is not a try: it is looked at again after 2 seconds up to a minute, with a query that opens nothing. A call that was already not recorded stays counted while it is silent.
- The relay names no codec for a side that sent nothing since it has the call, and for one whose codec it cannot name. It lists no packet sources (`ssrc-reporting = none`), and its packet counts are restored with the call, so the client compares two looks: 25 packets or more in between are audio. The call is then recorded, offered every codec its sides declared; without those lists it is not recorded and is alarmed like any failed try. A look less than 2 seconds after another, with fewer packets in between, is told what that one was. So a taken-over call with a side the relay names no codec of, and that had packets before, is recorded one look later. A recording asked for by hand waits those 2 seconds itself and looks once more before it answers `409 no_audio`.

## After a takeover

The relay of the node that takes over restores its sessions from the session database. RTPEngine (mr26.3.1.5) does not write there the SDP parameters it was given for a call, and `subscribe request` describes the copy from them. For a restored session the request is refused (`Failed to create SDP`, in the relay's log `Unknown media protocol`), **the ports it opened stay open, and the media protocol of the call itself is lost: a side with SRTP then gets its audio in the clear, which it cannot play.** Naming the protocol in the request does not help. So on a pair the client sends that request only for a session that this relay surely made: the call came into the list of marked calls while this node was active, and the session was made (`created` in `query`) after the relay was started (`statistics`) and more than 5 seconds after this node became the active one. That it was written to the database says nothing: a node that becomes active has its relay write every session, those it loaded too ([HA-REPLICATION.md](HA-REPLICATION.md), who owns the media sessions). For any other call it makes two legs of its own in the call:

1. `query` for each side: the codec the relay sees on the audio, and the copies there are.
2. `create` twice (a leg for each side, two ports each); the client writes the offer from them, with the codec of the call.
3. When the recording server has answered: `create answer` for each leg, then `connect` with the flag `directional`, which adds the leg as a listener to one side. Nothing of the call is written, and its audio goes on without a gap (`internal/siprec/takeover_integration_test.go`, for a plain call and one with SRTP on a side).
4. The copy that the other node had made, which the restored session goes on sending, ends when the new one stands, not before. Its four ports are free only when the call ends: the relay does not restore which ports belong to it. That is once for each takeover, not for each try.

What such a recording cannot do:

- **The payload type of a codec comes from the signalling.** The relay tells the name of the codec it sees but not its number, and AMR, AMR-WB, EVS and Opus (wireless 911 uses the first three) have no fixed one. So the
  script keeps, for a call that is recorded and no other, the codecs each side declared (number, name, parameters; at most 600 bytes a side, only well-formed ones) in the table `recc`, which goes to the other node of a pair
  as the list of marked calls does, follows a re-INVITE or an UPDATE when it is accepted (a refused one changes nothing) and is cleared when the call ends. The client asks `osbc-dialog` for them, checks them again and offers the recording server
  **every codec the side declared**, with numbers and parameters, the one the relay saw first: a call may change to another codec without a word. The recording server must take the codec the call has. A codec declared with two
  numbers (AMR in both packings) is offered with both.
- With no such list (the call was set up before both nodes had this release, or by a node that did not mark it) only codecs with a fixed number are recorded: PCMU, PCMA, G.722, G.729, GSM, G.723, G.728. Another call is counted in
  `siprec.calls.not_recorded`.
- It starts when the call has carried audio since the takeover (a second or two).
- **Only audio is copied.** Video and real-time text (T.140) of the call are in a recording that was made where the call was set up, and not in one made after a takeover. A call without audio is not recorded then.
- A side with more than one audio stream is not recorded.

What else ends: `DELETE /v1/recordings/{call_id}` after a takeover also takes away the copy the other node had begun, which the relay goes on sending.

**Upgrade of a pair from a release without the table `recc`:** while one node is older, that node writes an error to its Kamailio log for each change of a list it is sent (it has no table of that name); nothing else happens. The older node keeps no lists, and a node that starts beside it gets none for the calls that are up: those with a codec that has no fixed number are not recorded after a takeover, and counted in `siprec.calls.not_recorded`. Calls set up when both nodes have the new release are not concerned.

## A recording that loses its audio

A recording is a session at the recording server and a copy that the media relay sends. The session can stand while nothing is sent, and nothing tells the client. The case that was seen (2026-12-24, a switchover with both nodes up): the relay of the new node still took the calls for the other node's; its recordings began; then the client of the old node ended its own recordings, the old relay wrote the calls to the session database, and the new relay read them again from there, **without the copies made meanwhile**. Every new recording went silent after about three seconds and was listed as recorded. Two things prevent that:

- **A node of a pair that is not the active one says nothing to its relay.** It knows by the word of the management service, and at once because it does not hold the address of the SBC any more. It ends its sessions at the recording servers (a BYE, from the node's own address, as the address of the SBC is the other node's now: **a recording server that takes SIP from listed addresses only must have the addresses of both nodes in its list, or it ends the old session by its own timer**). Its copies stay in its relay until that forgets the call: four ports for each recorded call, and no audio goes there. When the node takes the call back first, its next recording takes the old copy away. The same holds when the service is stopped on such a node.
- **The client looks.** Every 5 seconds it asks the relay about at most 500 copies, those not looked at for the longest time (with more than 500 recordings each has its turn every 10 seconds, and so on). A copy is broken when the relay does not have it any more, or when a side has sent 50 packets since the last look that something was copied, **the other side of the call got them**, and the recording server got none. A call on hold, one with silence suppression and one with no audio yet are not taken for broken: there the other side gets nothing either.

A recording with a broken copy is ended (BYE) and counts as not recorded: `recording: false`, `siprec.calls.not_recorded`, and for an emergency call `siprec.unrecorded` and a line in the journal with its Call-ID. **The call is recorded again within about two seconds**, emergency calls first, however many there are, in a new session at the server; what was said meanwhile is missing. When the new recording loses its audio too, the next follow after 10, 20, 40, ... and then 300 seconds: six for an ordinary call, for an emergency call as long as it stands. A recording that stood for ten minutes starts this count anew. One that was asked for by hand is made again as well. With `parallel` servers a recording that is lost while another stands is not replaced.

## Emergency calls: fail open

**A recording failure never ends or refuses a 911 call.** A call is an emergency call here when its dialog carries the NENA identifiers (i3 logging) or is addressed to 911, 112 or a `urn:service:sos` URN (the dialog says so, never the request): when no recording server answers, the request still succeeds, the call is not recorded, the state says `recording: false`, and the alarm `siprec.unrecorded` (critical) is raised. A call that is not an emergency call gets `502 no_server` instead. The call itself is never touched by either outcome: a recording is asked for after the call is answered, and the call's own media does not pass through the recording client. A call to another emergency number, with no NENA identifiers, is not known as an emergency call: the same failure answers `502 no_server` (the call still goes on). Emergency calls are also not held to `max_recordings` (non-emergency recordings are counted; the limit is not configurable in the section yet).

## What is trusted of a recording server

Nothing it sends is taken as an instruction. Its answers count only from the address and port the INVITE went to. The media goes to the address it signalled from: **the SDP of its 200 must have the same number of media sections as the offer, and every connection address in it must be the address the answer came from** (no other address, no host name, no ICE candidates), or the session is ended and the server is counted as failed. A recording server whose media address differs from its signalling address is therefore not usable yet.

**The media goes only to the address and port in that SDP.** RTPEngine by itself sends to whoever sent the last packet to a port, which is meant for peers behind NAT: anybody who sent UDP to the media ports would have got the audio of a recorded 911 call in the clear, and the recording server none. The client tells the relay not to (`asymmetric`), for both ways of copying. **So a recording server behind a NAT that changes its media address or port gets no media**: it must be reachable at the address and port it answers with. A re-INVITE of the recording server is refused with 488, and the journal of `osbc-siprec` says so, once for each recording. **A recording server that moves its media by a re-INVITE** (to another of its nodes, for example) goes on getting it at the address and port of its first answer. If nothing listens there any more, the rest of the call is lost with no alarm: UDP does not say that nobody listens. Such a server must end the recording with a BYE, which is seen, or keep its address.

A recording ends when the call ends (the client asks the signalling service every 10 seconds and sends the server a BYE for a call that is gone), when an administrator ends it, when the client stops (a clean stop ends them all, in parallel), or when the server sends a BYE (it is answered, the copy of the media is stopped, the call is marked `recording: false` and, for an emergency call, `siprec.unrecorded` is raised). An emergency call that went on with no recording is dialled again by the next `POST`.

## Alarms

`siprec.status.unknown`, `siprec.unrecorded`, `siprec.no_server`, `siprec.calls.not_recorded`, `siprec.ports.unknown`: see [ALARMS.md](ALARMS.md#recording-client).

## Limits to know

- The client reaches the media relay's control port as any local service can: a taken-over client could end or silence calls there. A narrow helper like `osbc-dialog` for the three relay commands is not built.
- The signalling and the metadata of a recording go in clear over UDP or TCP; over `tls` (`transport` and `tls_context`) the recording server is verified and the signalling is encrypted. The media to the recording server is plain RTP in all three (SRTP to the recording servers is not built): use it on a network you trust.
- When the client restarts or is killed, recordings are ended cleanly if it can; after a crash the relay keeps copying until the call ends, and the table is empty. Changing the `siprec` section restarts the client and so ends its recordings.
- The journal line of the fail-open alarm names the call's Call-ID.
- The most a request may take is 45 seconds: the number of servers times `timeout_seconds` must not be more.
- The media sections of a recording are those of the caller (first half) and the callee (second half), as the relay lists them.

## Not built yet (Open)

- Starting a recording in early media (a recording starts when the call is answered), and rules by the caller's number (a routing rule selects by source trunk, classification rule and the number called).
- SRTP to the recording servers, and a connection kept for many recordings (one connection is opened for each).
- Over TCP and TLS the media address the recording server answers with must be the address the SBC connected to (and an `a=rtcp` line may name no other): a server behind NAT, a TCP or TLS proxy or a virtual address that answers with another address is refused, and the call is not recorded there (the alarm and the journal say so). A connection that drops, or a TLS renegotiation request (not supported), ends the recording as a server's BYE does.
- Recording a call that has moved to another trunk (a failover or a parallel fork after the recording started): the recording follows the media of the dialog's two tags, which the relay keeps, but a re-INVITE that changes the media is not passed on to the recording server (no re-INVITE for the recording session). This is decided, not a gap to close: RFC 7865 has no hold, a hold could only be shown to the recorder by pausing the media (`a=inactive`), and that risks losing evidence of a 911 call. The relay keeps copying media through a hold, so the recording goes on through it.
- Keeping the recording servers' sessions across a restart of the client or a switch of a pair (the table is in memory; after a restart of the client the calls still marked are recorded again, those an administrator had ended included; the recording servers are left with sessions that no one ends, they time out on their side). A client that stops cleanly ends them.
- Metadata updates during the call (a hold, a transfer): the session is `complete` at the start. Not built on purpose (owner-visible decision, 2026-12-20): a hold is not shown to the recorder, and the recording is never paused.
- Per-call cost in the license (`siprec_streams` is in the license file but is not enforced yet).
