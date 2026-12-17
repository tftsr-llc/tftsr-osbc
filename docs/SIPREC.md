# SIPREC: recording calls at a recording server

The SBC is a SIPREC session recording client (SRC, RFC 7866 with the metadata of RFC 7865). On request it opens a recording session at a recording server and sends it a copy of the media of a call, one stream for each direction, with metadata that says who is on the call. It is a paid, licensed feature (`siprec`; [LICENSING.md](LICENSING.md)): a configuration with a `siprec` section is refused without it.

## What starts a recording

Only an administrator, through the management API (`POST /v1/recordings`, permission `recordings.manage`, admin role; every request is in the audit log). **Nothing a SIP peer sends can start or end a recording** (the vendor behaviour of starting one by an INFO message is a spoofing vector and is not built). There is no rule that records by caller, trunk or number yet: see [Open](#open).

```
POST /v1/recordings            {"call_id": "<Call-ID of an answered call>"}   -> the recording's state
GET  /v1/recordings            the calls that are held, and the recording servers that hold them   (recordings.read: operator, admin)
DELETE /v1/recordings/{call_id}   ends the recording; the call goes on
```

Errors: `404 no_call` (no answered call has that Call-ID, or two do), `404 not_recorded`, `502 no_server` (no recording server answered), `429 limit`, `503 unavailable` (the recording client cannot be reached), `404 not_available` (the running configuration has no `siprec` section).

## How it works

Three programs, each with the least it needs:

| Program | Does | Runs as |
|---|---|---|
| `osbc-api` | takes the request, checks the role, writes the audit record, asks the recording client over loopback (127.0.0.1:8098) | `osbc` |
| `osbc-siprec` | asks the media relay for a copy of the media, opens the recording session, keeps the table of recordings, ends them on request or when it stops | `osbc-siprec` (no other group) |
| `osbc-dialog` | answers one question on a unix socket: the dialog data (tags, URIs, NENA identifiers) of an answered call by its Call-ID | `osbc-dialog` (group `kamailio`) |

The recording client never reaches the signalling service's control socket, which could end calls: the helper is the only part that holds that group, and it asks `dlg.dlg_list` for one Call-ID and nothing else. Only the management service may connect to the client's control port (a firewall table, `osbc-siprec-guard.nft`).

The media is copied by the relay (RTPEngine `subscribe request`, `subscribe answer` and `unsubscribe`, verified against the pinned release on the lab image): the call's own media is not touched, and ending the recording stops the copy.

1. `subscribe request` for the From-tag and the To-tag of the call gives an SDP with two send-only streams.
2. The client labels the streams (`a=label:1`, `a=label:2`) and sends the server an INVITE with a `multipart/mixed` body: that SDP and the metadata (`application/rs-metadata+xml`, `Content-Disposition: recording-session`), with `Require: siprec` and the `+sip.src` feature tag in the Contact.
3. The server's 200 carries its SDP; the client gives it to the relay (`subscribe answer`), sends the ACK, and the relay starts sending the media.
4. Ending: `unsubscribe`, then a BYE.

The metadata is RFC 7865 `complete` data: the session with its start time, both participants (their URIs), two streams (one for each sender), and the associations. **Every time is UTC.** When the dialog carries the NENA call and incident identifiers (an emergency call with i3 logging) they are in the session's extension data (namespace `urn:tftsr:osbc:siprec:nena:1`, elements `callid` and `incidentid`).

## Recording servers

`siprec.servers` is an ordered list. With `mode` `active-standby` (the default) the first server that answers records the call and the others are tried, in order, only when it does not. With `parallel` and `parallel: N` (2 up to the number of servers) the call is recorded at N servers at once, taken in order, a failed one being replaced by the next. A server that does not answer within `timeout_seconds` (default 8) counts as failed (the INVITE is repeated at 500 ms, 1 s, 2 s as RFC 3261 says).

## Emergency calls: fail open

**A recording failure never ends or refuses a 911 call.** A call whose dialog has NENA identifiers is an emergency call here (the dialog says so, never the request): when no recording server answers, the request still succeeds, the call is not recorded, the state says `recording: false`, and the alarm `siprec.unrecorded` (critical) is raised. A call that is not an emergency call gets `502 no_server` instead. The call itself is never touched by either outcome: a recording is asked for after the call is answered, and the call's own media does not pass through the recording client. A call counts as an emergency call here only when its dialog carries the NENA identifiers, which it does when i3 logging is configured; without that, the same failure answers `502 no_server` (the call still goes on). Emergency calls are also not held to `max_recordings` (non-emergency recordings are counted; the limit is not configurable in the section yet).

## Alarms

`siprec.status.unknown`, `siprec.unrecorded`, `siprec.no_server`: see [ALARMS.md](ALARMS.md#recording-client).

## Not built yet (Open)

- Rules that start a recording by themselves (by trunk, caller or number), and starting one at connect or in early media. Today only the API starts one.
- Recording servers over TCP or TLS (UDP only; the configuration refuses the others).
- Recording a call that has moved to another trunk (a failover or a parallel fork after the recording started): the recording follows the media of the dialog's two tags, which the relay keeps, but a re-INVITE that changes the media is not passed on to the recording server (no re-INVITE for the recording session).
- Keeping the recordings across a restart of the client or a switch of an HA pair: the table is in memory; after a restart the recording servers are left with sessions that no one ends (they time out on their side). A client that stops cleanly ends them.
- Metadata updates during the call (a hold, a transfer): the session is `complete` at the start.
- Per-call cost in the license (`siprec_streams` is in the license file but is not enforced yet).
