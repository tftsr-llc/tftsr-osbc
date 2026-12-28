# REFER (call transfer)

Owner decision of 2026-12-25 (replaces the 2026-12-03 decision that REFER stays refused): transfer is supported, **set per trunk** with
`trunks[].refer`:

| Value | What the SBC does with a `REFER` this trunk sends inside a call |
|---|---|
| `refuse` (default, and when left out) | answers `405`, as before. The rendered script of a configuration with no `pass` trunk is unchanged, byte for byte. |
| `pass` | forwards the `REFER` to the other side of the call and the `NOTIFY` progress back. **Built.** |
| `handle` | the SBC places the transfer call itself. **Designed only, not built**; the value is refused by validation. |

The setting belongs to the trunk that **sends** the `REFER` (the one that asks for the transfer), as `redirects` belongs to the trunk that sends a
3xx. The side that receives it needs no setting: the call it then makes is a new call and is judged as one.

## Owner rule: no call is dropped

The SBC never ends a call because of a transfer. Every refusal is a reply to the `REFER` (or `NOTIFY`) alone, made before the dialog module sees
the request; the original call stays up. A transfer that fails at the far side is reported by `NOTIFY` and the original call goes on. It ends only
when a person ends it or a `BYE` arrives.

Refusals use `403` (one transaction) or `405`, never `481`, which by RFC 5057 ends the whole dialog.

## Pass mode

### What Kamailio does

Kamailio stays a proxy: `REFER` and `NOTIFY` are added to the in-dialog methods it relays, only when a trunk has `pass`. In order, for a request
with a To tag and a Route header:

1. the dialog must be known (`404`), and the sender must be the party it claims to be (`403`): the checks every in-dialog request passes;
2. `route[REFER_GATE]`, before `loose_route()`: may this side transfer this call (below), is the request well formed. A refusal ends here;
3. `loose_route()`, the next hop from the dialog (never from the request);
4. `route[REFER_REWRITE]`: the `Refer-To` and `Referred-By` are written anew, the `NOTIFY` body is cut to its status;
5. relayed like any request of the call (topology hiding included).

An out-of-dialog `REFER` is still `405`.

### Who may transfer

A `Replaces` and `refer_to: "peer"` identify a caller-side party by its address **and** the listener it came in on. For `peer`, every trunk that has
the address must say `peer`, else the SBC is used.

- A request from the callee side: the dialog's trunk (`trunk_id`) has `pass`. The winner of a parallel rule is the trunk that answered; all trunks of
  such a rule must agree on `refer`.
- A request from the caller side: the caller's address is a source of a trunk (on that trunk's own listen address), and **every** trunk that has the
  address as a source has `pass`. A caller that is not a trunk (an `allowed_sources` or classification source) may not transfer. A hostname trunk
  with no `sources` cannot be recognised as a caller: list its `sources`. The same gap works the other way round: such a trunk that
  does **not** pass, sending from the address of a trunk that does, is taken for that trunk. The configuration warns (`refer_unknown_source`) when a
  trunk that refuses has no known address while another passes.

Nothing is stored for this: it is computed from the configuration and the dialog, so it holds after an HA takeover.

### Where Refer-To points (`refer_to`)

`trunks[].refer_to` on the trunk that sends the `REFER`:

| Value | `Refer-To` as passed | Who performs the transfer |
|---|---|---|
| left out | `sbc`, except a `psap` trunk's transfer of an emergency call, which is `peer` | |
| `sbc` | the number at the SBC's address | the SBC sees the new call and applies its rules |
| `peer` | the user part exactly as sent, at the address of the side that receives the `REFER` | that side; the SBC never sees the new call |

**911 transfer with a FIPS code (the normal case, nothing to set beyond `refer: "pass"` and `psap: true`).** The 911 call arrives on the ESInet trunk
and is answered by the PSAP trunk. The PSAP sends

    REFER sip:caller@...
    Refer-To: <sip:48201@pbx.psap.internal>

and the ESInet, the trunk the call came in on, receives

    Refer-To: <sip:48201@ESINET-ADDRESS>

The ESInet looks the code up and performs the transfer. The SBC neither routes nor resolves it, relays the `NOTIFY` progress, and the original call
stays up until a `BYE`. A code may be any run of digits, letters, `*`, `#`, `+`, `.`, `_`, `-` (up to 64); `%23` and `%2A` stay as sent, and a `tel:`
target stays `tel:`. The host is never the one the PSAP wrote, and URI parameters are dropped. A target naming a third host is therefore not
preserved, and `urn:` targets are refused.

With `refer_to: "sbc"` the same code becomes `sip:48201@SBC`, the ESInet would send a new `INVITE` to the SBC, and the SBC has to route it: the route
table matches digits only, so a code with `*` or `#` needs a routing rule that does not test the number, else the new call gets `404` (the original
call stays up). `transfer_codes` lists the codes that are emergency destinations in that case.

### Refer-To: toll fraud and topology

This section is about `sbc`. With `peer`, none of the SBC's rules apply to the transfer: turn it on only for a peer that may perform what the trunk
asks.

**The transfer call runs under the permissions of the side that receives the `REFER`, not those of the trunk that asked. `pass` therefore lets that
trunk choose numbers which the other side will then dial**, including numbers the asking trunk could not dial itself. Turn it on only for a trunk
trusted to that extent.

A transfer makes somebody else place a call. **A transfer target must pass the same routing and permission rules as a new call**, and the SBC does
not copy those rules into a second place. Instead it rebuilds `Refer-To` as

    Refer-To: <sip:NUMBER@SBC-address:port>

so that the party that acts on the `REFER` sends a new `INVITE` to the SBC, where it is a new call from that party: source trust, classification,
routing and number rules, `max_calls`, `max_cps`, the license, emergency handling and call detail records all apply. Nothing else of the original
`Refer-To` survives.

Accepted: exactly one `Refer-To` (long or compact `r`), holding a `sip:`, `sips:` or `tel:` address whose user part is digits with at most one
leading `+` (up to 32; with `Replaces`, any plain user name; on a PSAP's emergency transfer, a code of digits, `*`, `#`, `+`). The only headers behind `?` are `Replaces` and, on a PSAP's transfer of an emergency
call, `Geolocation`, `Geolocation-Routing` and `Call-Info`; they are passed on as written, escapes included, except that an escaped control byte is
refused. Also refused with `403`: `method=`, a `%` or `?` anywhere else, more than one value or line, a NUL byte anywhere in the `REFER`. The scheme
may be in any case.

The address named is the SBC's address on the side that receives the `REFER` (the mask address with `topology_hiding`).

**Limit of this choice.** A far side that does not send the new call to the host of `Refer-To` (some carriers take only the number and complete the
transfer in their own network) places a call the SBC never sees. That is that network's own permission and billing. A peer known to work that way, or
one that refuses a `Refer-To` elsewhere, is what `peer` is for.

### Referred-By

Every `Referred-By` (long or compact `b`) is removed. When it held a plain `sip:user@host`, the user is kept and the host replaced by the SBC
address; otherwise none is sent. No internal address crosses.

### NOTIFY and the subscription

`REFER` creates an implicit subscription (RFC 3515) inside the dialog. `NOTIFY` is relayed only:

- from the side **opposite** to one that may transfer (so: on a call where a transfer could have been asked);
- with exactly one `Event` of `refer` (with or without `;id=`); any other event is `489` (ends only that subscription);
- with a body of type `message/sipfrag` that starts with a SIP status line, or no body. The body is **replaced by the status line alone**
  (`SIP/2.0 NNN Transfer`): a sipfrag can carry `Contact`, `Via` or other headers of the network behind the SBC.

No subscription state is kept, so a `NOTIFY` follows a takeover. An unsolicited `NOTIFY` of event `refer` on such a call is relayed; the receiver
has no subscription and answers it itself. `SUBSCRIBE` (refreshing the subscription) is not relayed; the subscription lives as long as the far side
keeps it.

### Attended transfer (Replaces)

`Refer-To: <sip:USER@host?Replaces=CALL-ID%3Bto-tag%3DX%3Bfrom-tag%3DY>` is passed when `Replaces` names a call **the SBC holds, answered, of which
the sender of the `REFER` is a party**, with the two tags in their places, and whose other side is a trunk. Anything else is `403`, so a trunk cannot
take over another customer's call by guessing. The SBC is a proxy, so `Call-ID` and tags are the same on both sides and cross unchanged; only the
host of the address is replaced by the SBC's. The sender's and the other side are told apart by the dialog's trunk and by the trunks' addresses: a
caller-side party needs its address among a trunk's sources (a PSAP that places the consultation call itself needs a fixed address or `sources`), and
a replaced call whose other side shares its address with a second trunk is refused.

The calls are noted in the table `xdlg` (`Call-ID` digest to the parties) from answer to end, replicated to the peer node.

The transfer call, an `INVITE` with that `Replaces` from the side the `REFER` went to, goes to the trunk of the replaced call, whatever its number,
and alone (no parallel ringing, no list of further destinations, no hand-over to the location routing's default trunk). The SBC adds `Require: replaces`, so a far end that does not find the call refuses
it (RFC 3891) and it never becomes a new call to a number the sender chose. The same header is added to every new `INVITE` of a trusted source whose
`Replaces` names a call the SBC holds, expected or not (later than 60 seconds, another address): such a call is never refused by the SBC for it, but it
is routed by its number, so it succeeds only on the trunk that holds the replaced call. An `INVITE` whose `Replaces` names a call that has ended and is
not expected is left as sent. **An `INVITE` to an emergency destination (911, `emergency.numbers`, `urn:service:sos`) never gets the header**: the
SBC makes no such call refusable. The other limits are those of a new call. The replaced call is ended by
the far end's own `BYE`, never by the SBC.

An emergency call may be named as the replaced call only by a PSAP.

### 911 and emergency calls

A trunk marked `psap: true` (a 911 center; needs `refer: "pass"`; never the default) may transfer an emergency call **that it answered**: the trunk
is the dialog's destination trunk. The side that placed the 911 call never gains this, nor does a PSAP on a call it placed itself (a call back).
Everywhere else a `REFER` or `NOTIFY` on an emergency call (911, a marked call, a LoST-routed call, a PSAP call back) is `403`, and so is a `REFER` to
a number of `emergency.numbers` or 911. The original call stays up until a `BYE` or a person ends it.

On a PSAP's transfer of an emergency call, `Refer-To` may name 911 or another emergency number and carry `Geolocation`, `Geolocation-Routing` and
`Call-Info`; the `REFER` may carry a PIDF-LO body (`application/pidf+xml`) and be up to 16384 bytes. A body of the `REFER` is for the party that
receives it: only what that party puts in its own `INVITE` reaches the next one. Headers of the transfer call cross unchanged like any call's.

Which side answered is read from the dialog (the `answered` mark, or its state, which a copy of the dialog on the peer node has): a call that is not
answered is not transferred by the 911 center.

**How the transfer call is known** (`refer_to: "sbc"`, and attended transfer). When the SBC passes such a `REFER` it notes, on its side, the address(es) the `REFER` goes to and the number (or
the digest of the replaced `Call-ID`) it named, for 60 seconds and one `INVITE` for each `REFER` (each ends on its own, so a later transfer to the same number does not keep an
earlier one), however many addresses that side has; a repeat of that one request (same `Call-ID`, From
tag, `CSeq`, branch and Via sender) is given the same answer, and so are up to three further tries of the same call (same `Call-ID`, From tag and
source address, a higher `CSeq`), as after an authentication challenge; no other `INVITE` is (table `xfer`, replicated). With several listeners and no
`topology_hiding`, the listener the `INVITE` comes in on has to be that side's too (with `topology_hiding` the `Refer-To` names one address, so only
the source address is compared). Two trunks with one address on two listeners are then two sides. Nothing the `INVITE`
says about itself counts, so it cannot be forged: it needs the source address of that trunk, a PSAP's `REFER` on a verified emergency, and the
number. "Verified" means the original call dialled an emergency number, was routed by LoST, or carried a marker from a source allowed to mark; a
marker anyone can write gives no priority.

The recognised call:

- is not counted against `max_cps`, the unknown/trusted rate limits or the emergency rate bound. **Except when it dials an emergency number**: it is
  then counted, logged and marked like any call to that number (a real 911 call from that side cannot be told apart from it);
- is handled as a call with a strong emergency marker (with an `emergency` section): it may use the trunk's emergency reserve, is routed as marked calls are (route
  table first, then the rules), and, unanswered, rings until a side ends it;
- **does not go over a paid limit** (license, `max_calls` beyond the reserve) unless it dials an emergency number, a county FIPS code or one of
  the PSAP trunk's `transfer_codes` ([below](#transfers-and-the-call-limits)), by the owner's rule "emergency marker and emergency destination". A transfer to a fire or EMS number that is neither is therefore
  refused at a full license or trunk, as a marked call to an ordinary number is. An attended transfer's call counts as no emergency destination.

If it is not recognised (later than 60 seconds, another source address, a far end that rewrote the number), it is an ordinary new call.

### Transfers and the call limits

Owner rule of 2026-12-27: a 911 transfer goes over a license or trunk limit only when it is both a `REFER` and a FIPS code; without both, the limit
holds. The limits are the license's number of calls and `max_calls`; a `REFER` is a request inside a call and is asked about neither.

**What counts as a FIPS code.** On an emergency call that the 911 center answered, a `Refer-To` user of exactly five digits: a state or territory
code of the U.S. Census Bureau's [ANSI/FIPS list](https://www2.census.gov/geo/docs/reference/codes2020/national_state2020.txt) (01 to 56 without 03,
07, 14, 43 and 52, then 60, 66, 69, 72, 74 and 78) and a county from 001 to 999. Only the form is checked, not that the county exists. The list
defines the codes of states and counties; **no published standard was found for how a transfer code is dialled**, so a site whose ESInet uses another
form (a prefix, a star code) lists it in the trunk's `transfer_codes`.

**What this opens.** Any five-digit number of that form, not only a real transfer code: an internal extension such as 48201 looks the same. With
`refer_to: "sbc"`, a 911 center can name one on an emergency call, and the call the other side then places to it goes over the limit, one call for
each `REFER`, up to `security.limits.max_refers_per_call` for each emergency call. Nobody else gets this: it needs the `REFER` of a `psap` trunk
that answered a verified emergency call, and the `INVITE` within 60 seconds from the side that received it. Dialling the number alone does not.

| Path | New call through the SBC | Can a call limit refuse it |
|---|---|---|
| `REFER` with a FIPS code from the 911 center, performed by the peer (the default) | no | no: no call slot is needed |
| `REFER` with another target from the 911 center, performed by the peer | no | no; a call the far side places afterwards is an ordinary new call |
| the same `REFER` with `refer_to: "sbc"`, county FIPS code or a code in `transfer_codes`, emergency call | yes | no under a paid license and at `max_calls`; the free tier and a trial stay hard |
| the same, any other target, or a call that is no emergency call | yes | yes |
| the same, to 911 or one of `emergency.numbers` | yes | no, as any call to that number (a call to 911 is always routed) |
| attended transfer (`Replaces`) | yes | yes (unless it dials an emergency number) |
| `INVITE` to a FIPS code with no `REFER` | yes | yes, unless the code is itself a configured emergency number |
| `REFER` with a FIPS code from a trunk that is no 911 center | with `sbc`, yes | yes; on an emergency call the `REFER` itself is `403` |

A recognised transfer call may use a trunk's emergency reserve, which is part of `max_calls`, and is not counted against the rate limits.

### HA takeover

The emergency mark is set before the first `INVITE` is relayed, so it is copied to the peer with the dialog. Permission comes from configuration and
the copied dialog. The count of `REFER`s of one call starts again on the other node. A `REFER` in flight at the takeover is retransmitted by the
sender.

### CDR and audit

The original call's record is unchanged and ends with its `BYE`. The transfer call is a call of its own with its own record. Each `REFER` passed on
or refused is one (rate limited) log line with the `Call-ID`, the source address and, when passed, the number; counters `refer_passed` and
`refer_refused` are in the `stats` table. A record that links the two calls is not made. The `refer` setting is configuration, so its changes are in
the audit trail like every commit.

### Limits

- at most `security.limits.max_refers_per_call` `REFER`s of one call are forwarded (default 10, 1 to 100; then `403`);
- a `REFER` with a body, or longer than 8192 bytes, is refused (a PSAP's on an emergency call: see above); a `NOTIFY` body over 4096 bytes and an
  `Event` over 128 bytes are refused;
- the new call is bounded by the ordinary limits (CPS, CAC, license).

## Handle mode (design only)

The SBC would take the `REFER`, answer `202`, call the target itself through its own routing, and on answer connect the remaining party to it,
sending the `NOTIFY`s itself. Kamailio is a proxy and cannot do this: it cannot send a re-`INVITE` in a dialog it does not own (the `CSeq` of both
ends would break), and the dialog module's `dlg_refer`/`dlg_bridge` only make an endpoint call, which is pass mode again. So `handle` needs:

1. a back-to-back user agent (a Go service, `osbc-xfer`) that is in the path of **every call of a `handle` trunk from its start**, holding both legs'
   dialog state and able to re-`INVITE` either side;
2. its outbound leg sent through Kamailio as a new call from the trunk that asked, so routing, permission, limits, 911 refusal and CDR rules are the
   same code;
3. RTPEngine subscribe/publish to move the media of the remaining party to the new leg;
4. state replicated to the peer node, and a `BYE` sent only for the leg the transferring party left, never for a call still wanted: if the new
   call fails, the original call stays as it was, with a failing `NOTIFY`;
5. attended transfer then needs no `Replaces` on the wire: the service holds both calls and joins their legs.

This is a large slice and an owner decision about putting a back-to-back agent in the path.

## Answered questions (owner, 2026-12-27)

1. No attended transfer toward the ESInet is needed: the ESInet holds a call only until the PSAP answers it. A call goes back to the ESInet only by a `REFER` with a FIPS code.
2. A 911 transfer goes over a license or trunk limit only when it is both a `REFER` and a FIPS code; without both, the limit holds.
