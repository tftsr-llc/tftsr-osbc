# MSRP relay

Text-to-911 (NENA i3 text, RFC 6443) and RCS carry their text over MSRP (RFC 4975). RTPEngine does not relay MSRP, so today the SBC answers 488 to
an offer that has an MSRP stream, rather than let the sender's address through in the SDP. The relay in `internal/msrp` is the part that ends
this: a **back-to-back relay**. It ends the caller's MSRP session and opens its own toward the trunk, so neither side learns the other's address.

## Decision: our own relay in Go, not Kamailio's `msrp` module

The Kamailio `msrp` module is in the RPMs and was the planned spike. It is not used, for these reasons:

- It runs in the signalling workers. A hostile peer's frame would be parsed in the process that carries every call, and a slow MSRP peer would
  hold a worker that SIP needs. The LoST and i3 logging services are sidecars for the same reason.
- The relay needs limits the module does not have (content types, message size over chunks, request rate, pending requests, a leg bound to an
  address list). They are cheaper to build and to test as a library than as script.
- A Go package can be fuzzed, run with `-race` and tested with plain TCP, with no Kamailio.

## What is built (first slice)

- `Frame`, `ReadFrame`, `WriteTo`: the frame format with a limit on every line, on the headers and on the body. A body is found by its end
  line, never by a length the sender states. Nothing is written that could end a frame early (a line break in a value, a body holding its own
  end line). `FuzzReadFrame` checks that what is read is written and read back as the same frame.
- `URI`, `ParsePath`: `msrp` and `msrps` URIs with a host, a port, a session identifier and `;tcp`. No user information, no zone identifier, an
  IPv6 address only in brackets.
- `Relay`, `Session`: two legs per session. A leg is either **accepted** (the peer connects to the relay) or **dialled** (the relay connects to the
  peer's path, after a check that the address is on the leg's list; a name is never resolved here). A connection finds its session by the session
  identifier in the To-Path of its first frame (128 random bits), and only from an address on the leg's list; a leg holds one connection at a time.
- What crosses: SEND and REPORT, with the To-Path and From-Path rewritten for the other leg, and only `Message-ID`, `Byte-Range`, `Content-Type`,
  `Success-Report`, `Failure-Report`, `Status` and `Content-Disposition`. Every other header stops at the relay. The caller's own path never
  reaches the trunk.
- The empty SEND that binds a connection (and keeps it alive) is answered by the relay and not passed on. Answers cross back with the sender's
  transaction identifier; a request nobody answers is answered 408 to its sender after `TransactionTimeout`.
- Policy: content types (default: `text/plain`, `application/im-iscomposing+xml`, `message/imdn+xml`; others get 415. `message/cpim` is left out until its inner headers, which can hold addresses and a second content type, are parsed and filtered), message
  size over all its chunks (413), requests per second per session (403), requests waiting for an answer (403), messages under way, an unknown
  method (501), a To-Path that is not the leg's own (481). Idle sessions end; a frame has `FrameTimeout` to arrive once it has begun; a frame that is
  wrong or too slow ends the session, a dropped connection leaves the leg free for the peer to connect again.
- Found by the security review and fixed: a header that may be there once is refused when repeated (the other side could take the unchecked value);
  `Byte-Range` is read as plain digits, must fit the body and the size limit, and is written back in canonical form; the size of a message is its highest byte,
  not a sum that a flag resets; an incomplete message is forgotten after twice the transaction time; each leg has its own request budget, its own open
  messages and its own open requests, so one side cannot use up the other's; `Failure-Report: no` makes no entry waiting for an answer and `partial` expires
  without a 408; a REPORT is never answered and carries no body; the text after a status is the relay's own, never the peer's, and so is the text of a
  REPORT's `Status`; a leg the relay connects out on goes only to an address on its list that is not unspecified, loopback, link-local, multicast or broadcast,
  on a port of 1024 or more; the end of such a leg ends the session; a failed write ends the connection; a connection that has said what it is for no longer
  counts against the room for new connections, which is also limited per address.
- Second review, fixed: a failed write to a leg a peer connects to leaves the session (the sender gets 481); a binding SEND with `Byte-Range: 1-0/0` is
  answered; the range of a SEND or REPORT must agree with itself (end, start and total) and a REPORT is always written as a complete one; a SEND chunk
  has a range or is refused; `Failure-Report: partial` requests have a room of their own; the relay's own refusals follow `Failure-Report`; a chunk that is
  refused later does not use up a message slot; an answer for a connection that has ended is not sent to the peer that took the leg after it; closing
  the relay ends connections that have not yet said what they are for.
- Counters: `Stats()`.

## Second slice: the control interface and the program

- `Session.SetPeer`: a leg whose peer path is known only when the SDP answer arrives (the trunk's, for a call from a caller). A message for a leg with
  no peer path yet waits for it (as for a connection) and is refused with 481 after `BindTimeout`. A leg the relay connects out on is connected when its
  peer is set, after the checks of Open.
- `msrp.Control`: JSON over HTTP, for the signalling service. `POST /v1/sessions` (two legs: local host and port, `secure`, `accept`, `peer`, `allow`) answers
  the relay's own `a=path` for each leg; `POST /v1/sessions/{id}/legs/{0|1}/peer`; `DELETE /v1/sessions/{id}`; `GET /v1/stats`. Unknown fields,
  trailing data and bodies over 16 KB are refused; a full relay is 503, a leg the relay would not make is 422, a second peer is 409.
- `cmd/osbc-msrp`: the program. `run -config FILE` reads the file the SBC writes (`msrp.ServiceConfig`: the control address, the service addresses with the
  relay's port, the limits and the content types; read as strictly as the SBC's own configuration), `check -config FILE` only validates it, and the
  flags remain for running it by hand. The control address is always 127.0.0.1:8097, held by `osbc-msrp.socket` from boot on, and so is the relay's port on each service address (a drop-in `10-listen.conf` that `osbc-msrp dropin` writes for the set-up): the program
  binds nothing, serves the descriptors it is handed and refuses a set that is not exactly the control address and the configured service addresses, so no
  local user can answer the signalling service or take a session's messages in the relay's place.
- Packaging: `osbc-msrp.service` (a user of its own, no other group, no unix sockets, binds nothing, reaches no loopback or link-local address), `osbc-msrp.socket`,
  `osbc-msrp-guard.nft` (only the user `kamailio` may connect to 8097), `osbc-msrp-setup` and its unit (the apply helper starts it: check, write the drop-in, hold the ports,
  restart, and fail if the service did not stay up; or give the ports up when the section goes), `/etc/osbc-msrp` (root's, read through the service's group), the image entries and the appliance check.
  The apply sets the relay up before the signalling service is restarted and takes it down after it. The relay's port is let in by the interface firewall
  on the signalling addresses of a service link.

## Third slice: the signalling side

Scope of the first working call: **one MSRP-only stream** (`m=message ... TCP/MSRP` or `TCP/TLS/MSRP`, one `a=path`), from a caller to a trunk that is marked
`msrp`. A re-INVITE that changes the stream of such a call is refused (488). Audio with MSRP beside it is below.

**Where the work is done.** Not in the script: the relay reads, checks and rewrites the descriptions itself (`internal/msrp/sdp.go`, `calls.go`: a Go package
that is tested and fuzzed), and the script only hands it the SDP as it is and sends on what comes back.

- **Built: the call interface** on the control port. `POST /v1/calls` takes the caller's offer (`application/sdp`) with the headers `X-Caller-Source` (the
  signalling source address of the caller), `X-Caller-Local` (the address of the SBC the caller reaches), `X-Trunk-Allow` (up to 16 addresses of the trunk) and
  `X-Trunk-Local`; it opens the session and answers the offer to send to the trunk (and `X-Session`). `POST /v1/calls/{id}/answer` takes the trunk's answer and
  answers the description for the caller. Anything but 200 is a refusal (the script answers 488); a refused answer ends the session. The description that goes on
  is made of the relay's own address, port, path and role and the session numbers of the o= line only, and the types both sides accept; nothing of the other side's
  address, port, path, user name or session name is in it.
- **Roles.** The relay offers `setup:passive` to the trunk, whose answer must be `active`. A caller that is active or actpass connects to the relay (it is
  answered `passive`); a passive caller is connected to by the relay (answered `active`), at the address it names, which must be its signalling source address.
- **Limits.** Per source address at most 8 offers wait for their answer (503 beyond), and one that waits 3 minutes is ended; the relay's session limit applies.
  The advertised addresses must be among the addresses the relay serves, and every listen address has the same port.
- **What the script does** (`route[MSRP_OFFER]`, `route[MSRP_ANSWER]`, `route[MSRP_END]`). The call's first INVITE with a plain `application/sdp` body that has an
  `m=message` line, to a trunk with `msrp: true`, is handed to the relay *before* the media relay is touched; the body that goes to the trunk is the one the relay wrote.
  The script gives the relay `X-Caller-Source: $si` (the packet's source, never a value of a header the caller wrote), `X-Caller-Local: $Ri`, the trunk's addresses
  (`X-Trunk-Allow`: its sources and alternates, 1 to 16, so a trunk for MSRP must have addresses, not only a name) and the SBC's address the trunk knows. The reply
  is asked for in one line (`X-Reply-Format: hex`, `<call>:<hex of the description>`) because the signalling service's HTTP client keeps the first line of a reply only.
  A relay that refuses the offer makes the call 488 (and frees its slot); one that cannot be reached, 503. The dialog keeps the relay's call identifier
  (`msrp_sid`) and the answer given to the caller (`msrp_ans`, given again to a later reply with an SDP: the 200 after a 183, a retransmission).
- **The answer.** A 1xx (not 100) or 2xx reply with an SDP in an MSRP call goes to the relay (`POST /v1/calls/{id}/answer`) and the caller gets what the relay writes.
  An answer the relay does not take is refused like any other refused answer: a provisional one is dropped, a final one is replaced by a description with no
  media and the call is ended at the caller's ACK. The relay ends the session itself when it refuses an answer.
- **The end.** `POST /v1/calls/{id}/end` (the client has no DELETE; either leg's identifier names the call; unknown or ended already is 204) is said at the
  dialog's end (BYE, the cap on a call, a missing ACK), when a call fails before it was answered (CANCEL, a refusal, no answer), and when an answer is refused. The
  relay's idle time ends a session whose end was never said (the end of a call the SBC itself makes can be skipped by Kamailio when the BYE is answered too fast).
- **Nothing else with MSRP.** Any other message with MSRP in it (a trunk without the flag, a late offer, a re-INVITE, an UPDATE, an MSRPS stream to a trunk that is
  not set for it or a plain one to a trunk that is, more than one stream) is refused by the checks that were always there (488). In a call the relay holds, any SDP in a later INVITE, UPDATE, PRACK or ACK is refused
  with 488 (no re-INVITE changes the stream). Such a call is not moved to another trunk when its trunk fails (the session lets only the first trunk's addresses
  connect): a trunk's own alternate addresses are tried, a routing list or a LoST overflow is not.
- **Two replies at once.** The trunk's replies to one INVITE (a 183 and the 200, a retransmission) can be handled by two workers at once: `/answer` is serialised and a
  second answer within 30 seconds gets the first one again (the session is not ended). Only the first INVITE's reply goes to the relay; a description in any other
  reply of an MSRP call is replaced by one with no media. Bytes beyond the Content-Length of an offer or an answer are refused.
- **Waits and idle time.** A SIP worker waits for the relay 750 ms (2000 ms when LoST is on: the module's wait is shared), so a relay that hangs costs workers only
  briefly. A session idles out after 6 hours, not minutes: a quiet emergency session is not an ended call, and the signalling ends the session with the call; the
  long limit only covers an end that was lost (a restart of Kamailio loses its dialogs: no reaper covers MSRP sessions yet).
- **The types in the descriptions** are negotiated by the SBC but enforced by the relay per its own list (`content_types`), not per call. A caller that is passive
  is connected to at the address it names when the offer is made, so the relay trusts the address only because it is the packet source.
- **Tests.** Static ones on the script (the order of the routes, the guards, the end in every path, no MSRP code without the section); live ones through Kamailio and
  the relay from this tree in the container (`msrp_integration_test.go`, `test/siprobe/msrp.go`): a call with a text each way and neither side's path in the
  other's description, a trunk without the flag, audio beside MSRP, a relay that is down (503), an answer the relay refuses, a CANCEL, a re-INVITE; and mutation
  tests (the end not said, the flag not checked, a later description taken, the answer not given to the relay).

## Audio with text beside it

A call that offers audio and MSRP never depends on the text. The script takes every message section out of the description (of the body, or of the SDP part of
a multipart) before the checks and the media relay see it, and puts a declined stream (`m=message 0`) back in its place in what goes to that side, so its
description keeps its shape through holds and refreshes. The other side is offered no text. This applies whether or not there is an `msrp` section or a relay.

To a trunk with `msrp: true`, and an offer with one message stream, the text is relayed beside the audio:

- The relay is given the message stream alone. Its stream is put where the caller's was in what the trunk is offered, and, from the trunk's first answer,
  in what the caller is answered. The connection line is on the stream itself; the rest of the description stays the media relay's.
- If the relay refuses or does not answer, or the trunk declines the stream, the stream stays declined and the audio goes on. Nothing here refuses the call.
- A query the relay does not answer holds up one call for as long as a query may take (750 ms, 2 s with location routing). For the next 10 s calls with
  audio do not ask it anything: new ones go ahead with the text declined, and a session that would be ended is left for the relay to end (3 minutes without
  an answer, 6 hours without traffic).
- Holds and refreshes from either side are given the same stream. A later offer with another stream (port or path) goes on with the stream declined, so
  that whatever else it changes (a transfer's audio) takes effect, and the session ends when the offer is accepted; a refused offer leaves it standing. A 2xx with another stream, port 0, or from another fork than the one the relay answered for, ends the session; the audio goes on.
- A call that moves to another trunk before any answer takes a new session there, or none when that trunk has no `msrp: true`. A move to another address of
  the same trunk keeps the session.
- The session ends with the call.

An answered call carried without the text it offered counts once in the signalling service's counter `text_declined` (`osbc_signalling_events_total{kind="text_declined"}`)
and raises the alarm `msrp.text.declined` ([Alarms](ALARMS.md)).

## MSRPS

TLS on both legs of a session. It is on when the `msrp` section names a `tls_context`; the listener is at `tls_port` (default 2856) on every service address.

- **Configuration.** `msrp.tls_context` is a context of the relay's own: the certificate and key it presents, and in `ca_file` the authority the **callers'**
  certificates must chain to. A trunk's `msrp_tls_context` names a context whose `ca_file` vouches for that **trunk's** certificate. Neither may be a context
  the SIP side uses, no two trunks may have the same context or the same `ca_file`, and a trunk's authority is never the callers'. `verify_client` is
  refused on these contexts (it would be ignored).
- **Wholly secure or wholly plain.** A trunk with `msrp_tls_context` takes only an `msrps` offer (`TCP/TLS/MSRP`), a trunk without it only a plain one. Nothing
  is turned from one into the other; the trunk's answer must match the offer, or the call ends.
- **No file is shared with anything else.** The relay's private key and every authority of MSRPS must be a file no other TLS context (and, for the key, the
  event signing) uses, under whatever name. A trunk's MSRPS context holds a `ca_file` and nothing else.
- **The relay's certificate** must name every service address (subject alternative name) and be usable both as a server's and a client's certificate; the
  set-up refuses one that does not name an address.
- **Verification, per leg.** Both sides must present a certificate. A peer that connects may have one for servers only (public authorities issue no other); a
  peer the relay connects out to needs one for servers. It must chain to the leg's authority, be valid now, and name the peer's IP address among its
  subject alternative names (a host name in it is not looked at: the relay knows its peers by address). This is so whether the peer connects to the relay or the
  relay connects to the peer. A connection that is secure never takes a plain leg, and a plain one never a secure leg. TLS 1.2 at least; `min_version` of the
  relay's context raises it to 1.3.
- **The sidecar's files.** The apply copies the relay's certificate and key to `/etc/osbc-msrp` (`msrp-relay.crt`, `msrp-relay.key`) and writes the authorities'
  certificates (only certificate blocks) into the sidecar's configuration. The sidecar has no right to `/etc/osbc/tls`. A renewed file is taken up by the next
  apply, which restarts the relay alone. **That restart ends the text sessions under way**, also when the apply was for something else: renew the files and
  apply when that is acceptable.
- **Revocation lists.** A context of MSRPS may have `crl_urls`, as a SIP context may (see [CONFIG.md](CONFIG.md)): the same service fetches, checks and
  keeps the lists, and the same alarms say when one is missing or ending. The relay reads the kept file at each handshake, so a new list counts at once, with
  no apply and no restart. A revoked certificate is refused, whichever side connects. While there is no current list for an authority its certificates are
  **not** checked (the alarm says so). A connection already made is not looked at again: it lasts until its session ends. The relay logs each certificate it
  refuses as revoked, and why it cannot read a list file. A list it cannot read, or one the installer keeps and the relay
  does not hold, is the alarm `msrp.revocation.unchecked`.

## Files (RCS)

Files cross only where `msrp.files` says so: `content_types` of their own and `max_bytes`, the most of one file. Both are required. The types are offered in
the descriptions beside the content types and are accepted by the same rules; a type cannot be in both lists, and `message/*`, `multipart/*` and
`application/sdp` are refused, because nothing looks at what is inside them.

- **One type to a message.** A message keeps the media type of its first chunk (415 otherwise), so a text cannot borrow the file's size.
- **Pace, not refusal.** A file is many chunks sent without waiting. They are not counted among the requests of the session: each leg may send 256 chunks a
  second, and a faster sender is made to wait (its connection is read no faster). The chunks have room of their own for answers that are waited for, so a
  file does not use what a text may send. Frames stay at 64 KiB at most.
- **Bytes are paced too:** `bytes_per_second` for each side of a session (default 1 MiB) and `total_bytes_per_second` for the relay (default 8 MiB), so that
  files do not fill the link the emergency texts use. A side that is faster than its own pace waits. No side waits for the
  relay's budget: when other sessions have used it, the chunk is refused (403) and so are the later chunks of that file (413), so that one caller's text is
  never held up behind other callers' files.
  Set `total_bytes_per_second` for the files that may go at once: beyond it they fail rather than slow down (with the defaults, above about eight).
- **Delivery reports have their own room** on each side. A file's reports never use up the requests the other side may send its texts with. A side may report as often as the chunks of a
  file come only after a file was sent to it.
- **The description of the file** (RFC 5547) crosses: `a=sendonly` or `recvonly`, `file-selector`, `file-transfer-id`, `file-disposition`, `file-date` and
  `file-range`, each in a strict form; `file-icon` is dropped. A selector's type must be one that crosses and its size within `max_bytes`. Without
  `msrp.files` any of these makes the offer refused (488). The file's name is passed on as it is, like the text of a message.
- **Not built:** files by HTTP, which are not this relay's.

## Not built yet (the next slices, in this order)

1. (done: the section, the licence gate, the unit, the guard table, the image entries, the apply and the firewall port)
2. (done: the call interface and the signalling script, for one MSRP stream)
3. (done: MSRPS, its revocation lists and the file policy.)
4. (done: audio and MSRP in one call, see [Audio with text beside it](#audio-with-text-beside-it).)
5. (done: alarms and metrics, see [ALARMS.md](ALARMS.md#msrp-relay) and [MONITORING.md](MONITORING.md).)
