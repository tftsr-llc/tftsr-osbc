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

- A request from the callee side: the dialog's trunk (`trunk_id`) has `pass`. The winner of a parallel rule is the trunk that answered; all trunks of
  such a rule must agree on `refer`.
- A request from the caller side: the caller's address is a source of a trunk (on that trunk's own listen address), and **every** trunk that has the
  address as a source has `pass`. A caller that is not a trunk (an `allowed_sources` or classification source) may not transfer. A hostname trunk
  with no `sources` cannot be recognised as a caller: list its `sources`. The same gap works the other way round: such a trunk that
  does **not** pass, sending from the address of a trunk that does, is taken for that trunk. The configuration warns (`refer_unknown_source`) when a
  trunk that refuses has no known address while another passes.

Nothing is stored for this: it is computed from the configuration and the dialog, so it holds after an HA takeover.

### Refer-To: toll fraud and topology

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
leading `+` (up to 32). Refused with `403`: a user name that is not a number, `method=` other than none, any address header or parameter list behind
`?` (this includes `Replaces`), any `%` escape, more than one value or line, a NUL byte anywhere in the `REFER`. The scheme may be in any case.

The address named is the SBC's address on the side that receives the `REFER` (the mask address with `topology_hiding`).

**Limit of this choice.** A far side that does not send the new call to the host of `Refer-To` (some carriers take only the number and complete the
transfer in their own network) places a call the SBC never sees. That is that network's own permission and billing; turn `pass` on only for a trunk
whose peer is allowed to have others transfer its calls. See "Open questions".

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

Not built: a `Refer-To` with `?Replaces=` is refused (`403`) and the original call stays up. The design for the next slice:

- the SBC is a proxy, so the consultation call has the same `Call-ID` and tags on both sides, and a `Replaces` value stays true across it;
- the SBC must accept `Replaces` only when it names a call **it holds** whose one party is the sender of the `REFER` (otherwise a trunk could take
  over another customer's call by guessing). That needs a small table, `Call-ID digest -> caller address and trunk`, replicated to the peer;
- the rebuilt `Refer-To` keeps the number and `Replaces`, and the new `INVITE` that carries `Replaces` must be routed to the trunk that holds the
  replaced call, not by number alone;
- the replaced call is ended by the far end's own `BYE`, never by the SBC.

### 911 and emergency calls

- A `REFER` or `NOTIFY` on an emergency call (911, a marked call, a LoST-routed call, a PSAP call back: the same mark that keeps a call from being cut at the
  length cap) is refused (`403`) even on a `pass` trunk. A blind transfer often ends the first leg before the new one is up, and the new call would
  not carry the caller's location. NG9-1-1 transfer by bridge is a different design.
- A `REFER` to a number of `emergency.numbers` or 911 is refused: a person dials 911 themselves, so that the call has their own location.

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

- at most 10 `REFER`s of one call are forwarded (then `403`);
- a `REFER` with a body, or longer than 8192 bytes, is refused; a `NOTIFY` body over 4096 bytes is refused;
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

## Open questions

1. Should `Refer-To` point at the receiving peer (carrier completes the transfer) instead of the SBC? It interoperates with more carriers but the
   transfer call can bypass the SBC's rules. Built: the SBC.
2. Should a PSAP trunk with `pass` be able to transfer an emergency call? Built: no.
3. Is attended transfer needed before release?
