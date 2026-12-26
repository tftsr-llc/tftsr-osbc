# SIPREC: recording after a takeover, without using up the media ports

## Description
After a takeover the recording client tried for ever to record the marked calls the node had taken over. RTPEngine refused each `subscribe request` ("Failed to create SDP: Unknown media protocol") and kept the ports it had opened: 36,524 of 49,152 on an idle lab node in under two hours. Calls that were really up were not recorded after a failover.

Cause: RTPEngine mr26.3.1.5 does not write the SDP parameters of a call (`media->sp`) to the session database. `subscribe request` on a restored session takes the protocol from them, finds none, sets the protocol of the new leg **and of the call's own media** to none, opens ports, fails to write the SDP and returns without taking the leg away. The error names no tag, and the client had let the relay choose it, so it could not clean up. One refused request also makes the relay send the audio of an SRTP side in the clear.

## Acceptance Criteria
- A failed try leaves the relay with the ports it had, and the call's media as it was.
- Tries are limited: a growing wait, a limit for each call and one for the node. A call with no session or no audio since the takeover is not a try.
- Recording cannot use up the ports of new calls.
- An alarm says in plain words how many calls are not recorded.
- A call that is up after a takeover is recorded again, with no change to its audio, also when a side has SRTP.
- Nobody but the recording server gets the audio, whoever sends to the media ports.
- A recording server that takes only some of the codecs of a call, or not its digits, records it, and a call in a codec it did not take is alarmed.
- After a switchover with both nodes up the recordings of the new node go on, whatever the old node does. A recording that gets nothing of its call's audio is not listed as one: it is alarmed and made again.
- No caller avoids the recording without an alarm, and no emergency call waits for the recordings of other calls.

## Work Implemented
- `internal/siprec/media.go`: the client chooses the tag of each leg and takes it away on any failure (again later if the relay did not answer); on a pair, `create`, `create answer` and `connect` in place of `subscribe request` for a session that may be a restored one; the copy of the old node ends when the new one stands.
- `internal/siprec/ports.go`: recording holds at most half of the media ports and leaves a quarter free; ordinary recordings stop at three eighths.
- `internal/siprec/watcher.go`: waits of 10 s doubling to 5 min, 6 tries for an ordinary call, an emergency call is never given up; 30 repeated tries a minute that fail, 10 in a round; when the recording servers are back all calls they did not take are tried again at once, emergency calls first; which calls are this node's own.
- Codecs with no fixed payload type (AMR, AMR-WB, EVS, Opus): `route[REC_KEEP]` and `recCodecs` in the script keep what each side of a recorded call declared in the table `recc` (copied to the peer); `osbc-dialog` gives it, `internal/siprec/codecs.go` checks and uses it. (A dialog variable does not do: the copy of a dialog on the other node has none of those set at the answer.)
- `internal/siprec/{group,service,control,client}.go`, `internal/api/recordings.go`: a failure of the relay is told apart from one of the recording servers (`no_media`, `no_audio`, `no_ports`).
- The relay sends a copy only to the address of the recording server's answer (`asymmetric` in `subscribe answer` and `create answer`). Before, a stranger who sent UDP to the media ports got the audio. This was so before this work too.
- After the review: the round of the watcher locks nothing while a recording ends, and does not wait for its dials; places of their own for emergency calls; a listed call that is not found as listed counts as not recorded; a Call-ID of 1024 bytes of any kind can be looked up; a 911 call without ports raises the critical alarm once; all declared codecs are offered; the list of a re-INVITE counts with its 2xx; `DELETE` takes away the copies of the other node; a session that only our own legs are in is removed; `Flush` goes on after a leg it cannot take away.
- After the closing review: the relay refused every answer of a recording server that lacked a codec of the offer, the digits too ("Failed to process subscription answer"), for calls that were never taken over; this was so before this work. `internal/siprec/heard.go` gives the relay the server's answer with the codecs of the offer; the relay forwards the packets as they are. The flag `allow transcoding` was tried and not taken: the same today (the relay is built without transcoding, processor time the same within the noise), and silent transcoding in a relay built with it.
- `siprec.calls.not_recorded` also counts the calls that use a codec no recording server took (`unheard`, `unheard_emergency` in the status), for both ways of copying.
- An answer of a recording server with SRTP or DTLS for audio offered as plain RTP, or with a direction that does not receive, is a failed try: the relay said ok to it and sent nothing that can be used, and the call was listed as recorded. A stream that is declined is refused with a plain reason (the relay takes no such answer).
- After the lab run (the recordings of the new node went silent about 3 s after `ha switchover`, listed as recorded). Cause: the old node's client ended its recordings at its relay (`unsubscribe`), which wrote the calls to the session database; the new relay, for which they were still the other node's, read them again without its own copies. Now a node that is not the active one says nothing to its relay (`Subscriber.Left`: the word about the role, or the address of the SBC is not at the host) and ends its sessions from its own address; `internal/siprec/copies.go` looks every 5 s for copies that are gone or silent, counts them as not recorded and has them made again. `internal/siprec/switchover_integration_test.go` runs two relays on one session database in the order of the lab.
- `GET /v1/recordings` has `unheard_codec` for a call in a codec that no recording server took. The page Recordings shows it in plain words with the name of the codec, in the column Sound; every column of the table has a header.
- For the manual, in the chapter on recording with a pair, word for word: "If your recording server accepts SIP only from listed addresses, list the own address of each of the two nodes as well as the shared address of the pair: after a switchover the old node ends its recordings from its own address."
- A request of a recording server that is refused with 488 (a re-INVITE) is in the journal, once for a recording.
- `test/siprobe/record.go`, `internal/render/siprec_codecs_integration_test.go`: a call with audio through the real script, relay and recording client, to a recording server that takes one codec of two.
- `internal/render/kamailio_integration_test.go`: the wait for the relay is a minute, and a failure shows what the relay wrote.
- Notice `siprec.ports.unknown` (minor) and `ports_unknown` in the status when the ports in use cannot be counted.
- Alarm `siprec.calls.not_recorded` (major); the status has the number of calls not recorded and the ports held.
- `internal/render/siprec.go`: `pair` in the service's configuration.
- Tests in containers without the host's network (`internal/siprec/rig_integration_test.go`); the older live test runs there too.
- Documented: more than eight emergency calls at once wait for the dials when all recording servers are dead; a recording server that moves its media may be lost with no alarm.
- Docs: SIPREC, ALARMS, HA-REPLICATION, API.

## Testing Needed
- Unit and integration tests are in the repository (`go test -tags integration -run 'Takeover|TakenOver|OldNode|RestoredSession|CopyOfEach|Stranger|WhileItsRecording|WrongWord|OfTheCodecs|DidNotTake|GetsNoAudio|RecordingOfAnSRTP|OldNodeDoesNot|OldNodesWrite|TellsABroken' ./internal/siprec`, `-run ACallIsRecordedAtAServer ./internal/render`).
- Image: `/proc/self/net/udp` can be read under the unit's sandbox (status: `ports_max` 24576, no `ports_full` and no `ports_unknown` on an idle node).
- Lab pair, with the relay's kernel forwarding, which the containers do not have: a marked plain call and a marked TLS/SRTP call, power off the active node; both are recorded within about 10 s, audio in both directions without a gap, listen to the recording. Then the same with the BYE lost: no growth of the ports in an hour.
- A wireless call (AMR-WB, EVS) through a takeover, listened to at the recording server.
- A recording server away for ten minutes with calls up, then back.
- A real recording server: it takes the offer of a call that was taken over, with all its codecs, and sends its media from and to the address and port of its answer (a server behind NAT gets nothing).
- With the relay's kernel forwarding: UDP sent to the media ports of a recording from another machine changes nothing (no packet to the sender, the server goes on getting the audio).
- A real recording server set to take PCMU only, a call that offers PCMU, PCMA and digits: recorded, both streams of the call and of the copy still marked `kernelized` in the relay's `query`, no `transcoding` flag. Then a call in PCMA: `siprec.calls.not_recorded` within half a minute.
- `ha switchover` with marked calls up, plain and TLS/SRTP: the recordings of the new node go on for minutes, no `siprec.calls.not_recorded` after the first seconds; the recording server gets the BYEs of the old node. Then a planned stop of the active node, and a switch back.
- With the relay's kernel forwarding: recorded calls that talk, are on hold and are silent for some minutes: no recording is made anew (journal of `osbc-siprec`: no line "is no longer recorded").
- The page Recordings in a browser, with a call in a codec the recording server did not take.
- Switch back (a second takeover), and a restart of `osbc-siprec` with calls up.
- A call taken over with a codec the relay cannot name, on the real relay with `ssrc-reporting = none`: after two looks it is recorded with the declared codecs, or alarmed without them, not left as silent. With two recording servers, both ways: a taken-over call with a muted side reaches the second server. Not yet run: the integration tests with the option set in the test rig. Also check that a taken-over call on hold, with RTCP on the audio port, raises no alarm.
- On a pair a node that becomes active has its relay write every session (`cli active`), so "written" no longer marks a session the relay made: `subscribe request` is now sent only for one made after the relay started and after this node became active. Lab: restart rtpengine on the active node with a recorded TLS/SRTP call up: the recording comes back, the call keeps audio both ways, ports do not grow.
