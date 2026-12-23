# SIP trace (on demand)

**Status: built, 2026-12-22.** Owner decisions of that day: a trace is started by a person, with a filter and a time limit, and is held in memory only; it shows the headers and the SDP without the encryption keys, and leaves the caller's location and every other body out; it is for the operator and admin roles, and each trace is audited.

## What it does

On the page **SIP trace** an operator starts a trace for one number, one trunk or one Call-ID, for up to a time limit, and reproduces the problem. The page shows the calls that were caught, and for each the ladder of its messages (time, from, to, method or status) and the text of each message. **End and clear** ends the trace and forgets it. A restart of the service, and a switchover (the other node has its own service), end it too: nothing is written to disk and nothing is copied to the other node.

It does not show a call that happened before the trace was started. For that there is the call history ([CDR.md](CDR.md)), and a capture feed to a collector ([CAPTURE.md](CAPTURE.md)) for a site that wants every message kept.

## How a message gets to the page

1. **The signalling service** has one table (`trace`) and one queue (`trace`, 512 places). When the table says a trace runs, the script compares each message with the filter and puts a copy of one that fits into the queue. When no trace runs a message costs one look at the table. A message of a call that does not fit is never copied. The entry of the table holds the time the trace ends, and the script compares it with the clock: a trace ends on time even when nothing is there to end it.
2. **`osbc-trace`**, a small service of its own (own user, no network, no disk), starts and ends the trace and takes the copies from the queue, both over the control socket of the signalling service, as `osbc-cdr` does. It cuts out what must not be shown **before** it keeps a message, so that its memory never holds it for longer than that takes.
3. **`osbc-api`** asks `osbc-trace` over a unix socket and serves the page. It checks the role and writes the audit record.

Why a queue and the control socket, and not a copy over loopback as the capture feeds and i3 logging make: there is no port that another program on the host could take over, and a message is in one place only. Checked on Kamailio 6.1.5: `htable.seti` starts a trace at run time, and `mqueue.fetch` gives a message back whole.

## Filters

| Filter | Fits |
|---|---|
| `call_id` | Messages with exactly this Call-ID. |
| `number` | An INVITE whose From, To or Request-URI user ends with these digits (3 to 15; parameters of the user, as in `911;phone-context=+1`, do not count), and from then on every message with its Call-ID. |
| `trunk` | An INVITE that comes from an address of the trunk, or is sent to it, and from then on every message with its Call-ID. Of a call that goes out to the trunk, the INVITE the SBC received (and its 100) is not seen: the trunk was not chosen yet. A trunk is known by the addresses the configuration gives it; the changing address of one given by name is not known. |

One trace at a time on a node. The time limit is 1 to 60 minutes (10 by default).

## Limits

| What | Limit | When it is reached |
|---|---|---|
| Calls | 200 | no new call is taken; the page says so |
| Messages of a call | 500 | the later ones are counted, not kept |
| One message | 16 KiB | cut out and counted |
| All messages | 32 MiB | no more are taken; the page says so |
| The queue | 512 messages | the script counts what does not fit, and a call never waits |

## What is cut out

- **Bodies:** only `application/sdp` is kept, also as a part of a `multipart` body. Of any other body (PIDF-LO, ADR, ISUP, a message text) the type and the size are shown. A body that cannot be read safely is left out whole.
- **SDP:** the known lines and attributes are shown. Of an `a=crypto` line the number and the cipher suite stay; `k=` and the free text and contact lines (`i=`, `u=`, `e=`, `p=`) lose their value; of an attribute that is not known only the name is shown, because it can hold a key.
- **Headers:** of the authentication headers, in both directions, only the parameters that hold no secret (user name, realm, algorithm and the like); nothing of a header whose name says it holds a key, a token or a cookie, and nothing of `User-to-User`; of `Geolocation`, `Call-Info` and headers named after a location, each address with its scheme and host only.
- **Everywhere, the first line and the SDP too:** a `geo:` address, the path of a web address, and the headers inside a SIP address (`?...`: a `Refer-To` with `Replaces` is cut there; the cause of a diversion stays), its password, and the cell of a mobile caller. A text that holds one of them in an encoded form is left out whole.
- What is left still names people: numbers, names and addresses of the caller. That is why a trace is for two roles, ends by itself and is audited.

- A message whose lines or parts cannot be read for sure is shown without them.

The filter of the signalling service, and the copies in its queue, hold what is not yet cut: they are in its memory for a fifth of a second, are emptied when a trace ends, and can be read by whoever can read that memory already.

The answers the SBC gives by itself, such as the refusal of a call, are in the trace. The capture feeds do not have them (CAPTURE.md).

## API

| Route | Role | |
|---|---|---|
| `POST /v1/trace` | operator, admin (`trace.manage`) | starts a trace: `{"filter": "number", "value": "5551234", "minutes": 10}`; 409 while one runs |
| `GET /v1/trace` | the same | the state, the counters and the calls |
| `GET /v1/trace/calls/{id}` | the same | the messages of one call |
| `DELETE /v1/trace` | the same | ends the trace and forgets it |

The calls of a trace are opened at the pace of changes (30 at once, then 60 a minute; 429 `rate_limited`), because each is a record in the audit log.

Audited: the start (who, the filter, the minutes; of a number the last four digits only, since the audit log is read by people who may not trace), the end, and each call that was opened (its Call-ID), because it can be a 911 call. A trace is not started, and a call not shown, when the audit log cannot take the record.

## Not in it

Media (a recording is made by SIPREC), RTP statistics of a call (a second step: RTPEngine has them while the call is up), replies the script makes itself where Kamailio gives the script no copy, and messages between the nodes of a pair.
