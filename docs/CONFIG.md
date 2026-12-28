# Configuration reference (trunks, routes, timers)

The config engine renders `kamailio.cfg` from one JSON document. The renderer rejects anything it cannot prove safe.

## `trunks[]`

| Field | Meaning |
|---|---|
| `name` | Unique name (lower case, starts with a letter, up to 32 characters). |
| `host` | IP literal (rendered in RFC 5952 form) or hostname. Loopback, unspecified, multicast, v4-mapped, `localhost` and numeric last labels are refused. |
| `port` | Destination port. |
| `sources` | Up to 8 specific IPs (same family as the listener) the trunk's traffic may arrive from. In-dialog requests and late 2xx replies from other addresses are refused. **A hostname trunk without `sources` is pinned to the first address that answers, which is weaker; give every production trunk `sources`.** |
| `distribution`, `weight` | How calls are spread over the trunk's addresses (its own and its alternates), for a trunk **with alternates** only (otherwise refused). `distribution`: `failover` (the default: the first address that is up, the others in the order written), `round_robin` (each in turn), `weighted` (in proportion to the weights) or `random`. `weight` (the trunk's own address) and each alternate's `weight` are 1 to 100 (unset is 1) and are allowed only with `weighted`; they are relative (3 and 1 send three calls in four to the first, and they need not add up to 100). The dispatcher gives each address a share of 100 slots, rounded down, and sends calls round the slots in a shuffled order, so a run of 100 calls follows the shares to within the rounding (what rounding takes goes to one address; the cycle starts again when an address goes down or comes back); while an address is down the share of its neighbour in the list grows (round robin and random give it that address's turns as well); an address whose weight is under 1/100 of the sum would get no slot, so such a configuration is refused. An **emergency call is not shared out**: with any distribution but `failover` it goes to the first address that is up, in the order written, and the other calls follow the distribution. Whatever the distribution, an address that is down (its probe, or for TLS its certificate check, failed) is skipped, and an address that answers a call with 408 or 503, or not at all, hands that call to another one. A 486 or 4xx the trunk gives is its answer and is not retried. |
| `alternates` | Up to 7 backup addresses of the same trunk, `[{"host": "203.0.113.6", "port": 5060}, ...]`, tried in the order written after the primary (`host`, `port`). `host` of the trunk and of every alternate must be an IP literal. On a TLS trunk every address is probed over TLS (an OPTIONS every 10 s while it passes, every 2 s while it does not), with the trunk's client certificate and `tls_server_name` (required for a TLS trunk with alternates, and a host name: each address's certificate must name it); an address is in service only while its last probe showed a verified certificate that names the trunk (a new SBC starts with all of them out of service), a call is sent only to such an address (the next is looked at when one has lost its entry, and the call is refused with 503 when none is left), and the answer to the call is checked again: a certificate that no longer names the trunk takes that address out of service and its media is refused. The plain OPTIONS probe below is for UDP and TCP trunks only. Every 5 s the SBC sends each address an OPTIONS; two unanswered probes in a row mark an address down (new calls skip it), one answer brings it back. A call goes to the first address that is up; an address that answers a call with `408` or `503`, or not at all, hands the call to the next one (the same call: its slot and media session are kept, and the hang-up follows it to the address that answered). An alternate is always an accepted source of the trunk. Any answer to a probe (even a 404 or 405) shows the address is alive; only silence counts as a miss. An address that gives no reply at all within 3 s of the INVITE, or refuses with 408 or 503 before any provisional reply, hands the call on; a call that already rang, was cancelled, or was refused after a 180 is never sent to another address. An alternate is an accepted source of the trunk's traffic (and, for an emergency marker, of the trunk's emergency calls) like the trunk's own address; it must not be the SBC's own listener, and must be of the listener's address family. |
| `max_replay_body` | The largest body, in bytes, of an answer from this trunk: 8192 to 32000; 0 or absent is 32000. The answer is kept for the life of the call so that a retransmission of it carries the same media and parts. A larger first answer of a call is refused (no media, the caller's ACK ends the call) and counted as `replay_too_large`; for an emergency call as `replay_too_large_emergency`, which raises the `emergency.refused` alarm. A larger answer to a re-INVITE is relayed and not kept. |
| `max_calls`, `emergency_reserved` | `max_calls` caps the calls the SBC holds to this trunk at once (counted from the INVITE to the end of the call; 0 or absent is no cap, at most 100000). A call over the cap is refused with `503` before anything is sent to the trunk, and counted in the `stats` table (`cac_refused`, and `cac_refused_emergency` for an emergency call; read with `kamcmd htable.get stats <name>`). `emergency_reserved` (needs `max_calls` and the emergency class) is how many of those places only emergency calls may use: regular calls are refused once `max_calls` minus that many are in use, emergency calls only at `max_calls`. An emergency call is one the emergency class recognises from an eligible source (a configured number, `urn:service:sos`, or a `Priority: emergency` or `Resource-Priority` marker), so an eligible source (a PBX, say) must not pass on a user's priority headers: they would use the reserve. This is separate from the flood limits (`security.limits`), which count requests a second. The count is read, not reserved: INVITEs handled at the same instant can exceed the cap by about the number of Kamailio workers. |
| `preemption` | **Has no effect** (kept so that an older configuration loads). No call is ever ended for another: an emergency call with a strong marker **to an emergency destination** (`urn:service:sos` or an emergency number), or to a dialled emergency number from a trusted source, that finds the trunk at `max_calls` is let in above the limit (counter `cac_exceeded_emergency`, alarm `calls.emergency.overlimit`). A weak marker alone (`Priority: emergency`, the `emergency` namespace), or any marker on a call to another number, gets the plain `503` at a full trunk. **A carrier with its own channel limit can refuse the call above it**: set `max_calls` below that limit. See [EMERGENCY.md](EMERGENCY.md#a-full-trunk). |
| `max_cps`, `cps_burst` | `max_cps` limits the rate of new calls to this trunk, in calls a second (0 or absent is no limit, at most 10000); `cps_burst` is the size of the bucket, how many calls may arrive at once after a quiet time (0 or absent: the rate; it may not be less than `max_cps` and needs it, at most 100000). It is a token bucket per trunk that starts full, is refilled `max_cps` tokens for every second that goes by and holds at most the burst; a call takes one token and is refused with `503` before anything is sent to the trunk, counted as `cps_refused` in the `stats` table, when there is none. It is judged in whole seconds of the host's clock, so a run of calls across a second boundary can take up to the burst plus one second's refill. **Emergency calls are never refused by it and spend no token** (a flood of regular calls cannot shut them out); a call refused by `max_calls` spends no token; a retransmission is not judged again. It is separate from `security.limits`, which count requests from a source. |
| `redirects` | What the SBC does when the trunk answers a call with a `3xx` redirect: `block` (the default) replies `502` to the caller and never shows it the trunk's `Contact` (an address the trunk chose, which a caller could be sent to, bypassing the SBC and its routing); a `3xx` to a later request in the call (a re-INVITE, an UPDATE) goes on with its status but without `Contact`, `Diversion` and `History-Info`; `pass` relays the redirect as it is. Following a redirect inside the SBC (with routable targets only) is not built yet. A `REFER` is governed by `refer`, not by this. |
| `refer` | What the SBC does with a `REFER` (call transfer) this trunk sends inside a call: `refuse` (the default) answers `405`; `pass` forwards it to the other side with its `NOTIFY` progress, with `Refer-To` rewritten to the SBC (see `refer_to`) so that the transfer call is a new call under the routing and permission rules. **The transfer call runs under the receiving side's permissions, not the asking trunk's: `pass` lets this trunk choose numbers that the other side will then dial.** Emergency calls and emergency targets are transferred only for a `psap` trunk, `Replaces` (attended transfer) is accepted for a call the sender is a party of, and a refusal never ends the call. `handle` (the SBC places the call) is not built. See [REFER](design/refer.md). |
| `psap` | `true` marks a 911 center (needs `refer: "pass"`). On an emergency call it answered, its `REFER` is passed, with location headers, and the transfer call is spared the rate limits and may use the emergency reserve; it goes over a license or trunk limit only when it dials an emergency number, or when the transfer asked for on an emergency call named a county FIPS code or one of `transfer_codes`. See [REFER](design/refer.md#911-and-emergency-calls). |
| `refer_to` | Where `Refer-To` points in a passed `REFER`: `sbc` (the transfer call comes back and follows the SBC's rules) or `peer` (the user part as sent, at the address of the side that receives the `REFER`; none of the SBC's routing or limits apply to the transfer). Left out: `sbc`, except that a `psap` trunk's transfer of an emergency call goes to the peer, so a FIPS code reaches the ESInet the call came in on. |
| `transfer_codes` | For a `psap` trunk, targets that count as emergency destinations when the transfer call comes back through the SBC (`sbc`): digits, `*`, `#`, `+`; `X` is any digit; a trailing `.` one or more digits. A county FIPS code needs no entry on an emergency call ([which codes](design/refer.md#transfers-and-the-call-limits)). |
| `transport` | `udp`, `tcp` or `tls`. |
| `media_address` | The address of the media relay this trunk's media goes through: one of `rtpengine.media_addresses`, of the family of `local_address`; the default is the media address of the link `local_address` is on. |
| `proxy_sets` | Up to 8 names of [`proxy_sets[]`](#proxy_sets-named-lists-of-trusted-addresses) whose elements are trusted for this trunk, beside `host`, `alternates` and `sources`. |
| `send_to_proxy_sets` | `true` has calls sent to elements of the trunk's proxy sets too ([calls to elements](#calls-to-elements-of-a-proxy-set)). Default off. |
| `media_source` | From where the relay takes this trunk's audio: `any` (the default), `learned`, `signalled` or `follow`. With `any`, anyone who can reach the media ports can speak into a call, and can take over the audio of a party that is silent: write `media_networks` to prevent this. Every other choice can cost a trunk it does not fit its audio (any trusted source can dial 911, so the warning `media_source_emergency` names every trunk with `signalled` or `follow`; `media_source_caller_any` names the trunks whose incoming calls get `any` all the same): see [NETWORK.md](NETWORK.md#where-media-may-come-from). The trunks of a `parallel` rule must have the same. |
| `media_networks` | The addresses and networks (CIDR, up to 64, of the trunk's address family) this trunk's audio comes from, **all of them**: a carrier's media nodes often differ from its SIP addresses. When everybody on the same media address has a list, the firewall opens the media ports to these networks alone ([NETWORK.md](NETWORK.md#where-media-may-come-from)). Until then nothing is limited, and the note `media_ports_open` names who has none. The elements of the trunk's proxy sets that carry `rtp` or `t38` are let in too. A commit needs this or `media_from_sip_addresses`. |
| `media_from_sip_addresses` | `true` says that this trunk's audio comes from its SIP addresses: `host`, `alternates`, `sources` and proxy sets, host names looked up. Those are then let in at the media ports. A commit needs this or `media_networks` for every trunk. **An address the audio comes from and that is not there is a call with no audio**, an emergency call too. |
| `local_address` | The address of this SBC the trunk's messages are sent from: `listen.address` (the default) or one of `listen.addresses`. **The trunk's address family is that of this address**, so one SBC serves IPv4 and IPv6 trunks (`host`, `sources` and the alternates must be of that family). The whole dialog keeps its sockets: the trunk's messages leave by the socket of its local address (`set_send_socket`), the caller's by the one its INVITE came in on. |
| `tls_context` | Required for a `tls` trunk: the name of a `tls_contexts[]` entry that verifies the trunk's certificate and supplies the client certificate the SBC presents. Not allowed on other transports. |
| `tls_server_name` | The server name sent to the trunk (SNI); default the trunk's `host`; none is sent for an IP address (RFC 6066). Compared without regard to case. Names ending in `.invalid` are reserved. The trunk's certificate must name it (see TLS below). |
| `record` | `true` has every call this trunk takes recorded at the recording servers (the `siprec` section is needed), from the answer. See [SIPREC.md](SIPREC.md). |
| `media_security` | What the SBC offers this trunk for media. Left out: the offer passes as the caller sent it. `off`: plain RTP toward the trunk (an SRTP caller is decrypted). `optional`: SRTP is offered like `required`, and the trunk may answer with SRTP or with plain RTP all through (also on its own re-INVITEs); a half-way answer is refused; only on a `tls` trunk. `required`: SRTP with SDES keys, only on a `tls` trunk; a plain caller is encrypted. See SRTP below. |
| `allowed_codecs` | The audio codecs this trunk's calls may use, by their SDP names (`PCMU`, `PCMA`, `G722`, `opus`; at most 16, letters, digits, dot, dash and underscore, not `all`, no repeat in any case). The media relay takes every other audio codec out of what the trunk is offered and out of what the trunk offers, for the whole life of the call (re-INVITEs and UPDATEs too). DTMF events (`telephone-event`), comfort noise, redundancy, T.140 text and video cross as they are and are not part of the list. A call whose audio has **no** allowed codec is refused with 488 before the trunk is asked (the trunk sees no INVITE). Trunks of one routing rule must have the same list, so that a call can move between them. The list must hold at least one audio codec, and a name starts with a letter. What the trunk offers or answers (a late-offer call, an answer with an extra codec) is checked too, and an SDP that the script and the relay could read differently (a payload type written `00`, one mapped twice, an active stream of an unknown RTP kind) is refused with 488. Left out: no limit. |

## `proxy_sets[]` (named lists of trusted addresses)

A set holds addresses that a carrier or platform sends from beside the trunk's own. A trunk names the sets it trusts (`trunks[].proxy_sets`).

```json
"proxy_sets": [{"name": "carrier-a-nodes", "elements": [
  {"address": "203.0.113.16/28"},
  {"address": "198.51.100.7", "ports": ["5060"], "protocols": ["sip-udp"]},
  {"address": "sip.carrier.example", "protocols": ["sip-tcp", "sip-tls"]}
]}],
"trunks": [{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp", "proxy_sets": ["carrier-a-nodes"], "media_from_sip_addresses": true}]
```

| Field | Meaning |
|---|---|
| `name` | Lower case letter first, then lower case letters, digits, `_` or `-`, at most 32 characters. Unique. |
| `elements[].address` | An IP address, a CIDR with no host bits set, or a host name. Not every address (`/0`), not loopback, not a listen address of the SBC. An address or network is of the family of the trunk's local address. |
| `elements[].ports` | Source ports, `"5060"` or a range `"16384-32767"`, up to 8. Left out: any. |
| `elements[].protocols` | `sip-udp`, `sip-tcp`, `sip-tls`, `rtp` (RTP and RTCP), `t38`, `msrp`. Left out: all. |

**What an element is trusted for.** SIP on its transports: initial requests, requests and replies inside a call, and (an address, or a network of /24 or longer for IPv4 and /48 for IPv6) emergency markers, when the [emergency class](#emergency-the-emergency-class-a-paid-feature) is on. A host name never may mark an emergency call. A member is also known as its trunk's to transfers ([REFER](design/refer.md)), call records, the SIP trace and i3 logging. A transfer is judged by the member's address, a new packet by its port and transport too.

**A set only adds.** What `host`, `alternates` and `sources` trust is trusted as before, whatever ports or protocols an element has for the same address. Calls are sent to elements only for a trunk with `send_to_proxy_sets` ([below](#calls-to-elements-of-a-proxy-set)).

**Ports** limit SIP over UDP only. The source port of a TCP or TLS connection is picked by the sender's system and is never checked. Element ports are not enforced on media: media is never limited by source port. A request from a port that is not listed is that of an unknown source: it is refused, and too many of them ban the address for `ban_seconds` (the ban is released by a request the SBC trusts).

**Media.** An element that carries `rtp` or `t38` is let in at the media ports of a trunk that says where its audio comes from, by `media_networks` or `media_from_sip_addresses`; with the latter, elements that carry SIP are let in too. A host name is looked up and its addresses are let in ([NETWORK.md](NETWORK.md#where-media-may-come-from)). The `ports` of an element that carries `rtp` or `t38` and no SIP limit the source port its media comes from; the ports of an element that also carries SIP are not applied to media.

**MSRP.** The relay lets single addresses connect: an element that is one address and carries `msrp`. A network or a host name does not let an MSRP session in. A trunk with `msrp` has at most 16 addresses in all.

**Host names** are looked up by `osbc-dns` ([host names](#security-source-acl-and-flood-limits)), with the same 24 hour trust while no name server answers. A host name of an element never says which trunk a call is from: `from_trunks`, `emergency_by_rules` and `media_source` know a trunk by its written addresses and networks only. So on a trunk that `from_trunks` of a routing or number rule names, or that has `emergency_by_rules`, a call from an address of a host name passes those rules by, and an emergency call is routed by location (LoST) where that is set up: the warning `proxy_name_rules` says so at the commit. Two trunks whose addresses or networks overlap cannot be told apart, so a rule cannot name either in `from_trunks`.

**Changes** hold for the calls that are up too: a party at an address that is taken out is refused its later requests, as when a `sources` entry is taken out. On a trunk with `send_to_proxy_sets`, the address that answered a call stays accepted for that call.

### Calls to elements of a proxy set

With `trunks[].send_to_proxy_sets`, elements are further addresses of the trunk. They are used like [`alternates`](#trunks): listed after `host` and the written alternates, in the order of `proxy_sets` and `elements`. With `distribution` `failover` (the default) that is the order calls try them in; with `round_robin` or `random` (which need written `alternates`) ordinary calls are shared out over all the addresses, elements included, and only emergency calls take the first that is up in the listed order. Each is probed with an OPTIONS every 5 s, out of service after 2 misses, and a call moves on when an address answers 408 or 503, or nothing, without having rung. The call stays the trunk's: its limits, header rules, topology hiding, media settings, call records and transfers are those of the trunk.

**Which elements.** One address or host name (not a network) with exactly one port (not a range) and exactly one SIP protocol, that of the trunk's `transport`; it may also list `rtp`, `t38`, `msrp`. Other elements stay trusted and get no call. An element equal to `host` or an alternate is listed once. The trust of an element is unchanged: over UDP it is believed from its own port only.

**Refused at a commit:** no element that can be called; a `host` that is a host name; `distribution` `weighted`; more than 7 elements and alternates together; a `tls` trunk with no `tls_server_name` (every address's certificate must name it); the trunk in a `parallel` rule. A `distribution` other than `failover` still needs written `alternates`.

**A UDP or TCP trunk with no alternates** was not probed before, and every call was sent to `host`. With the choice its calls are treated in two ways:

- **Emergency calls** (the [emergency class](#emergency-the-emergency-class-a-paid-feature), and an emergency number dialled from a trusted source) try `host` first, whatever its probe says, as without the choice. The elements that are up are only the fallback after it: the call moves on when `host` answers 408 or 503, or says nothing at all for 3 s (not even 100), or, with `timers.no_progress_seconds` set, has not rung within that time. Any other refusal of `host` is final, as without the choice. With no element up, the call is handled exactly as without the choice.
- **Ordinary calls** follow the probes. A `host` that answers no OPTIONS is tried **last**, after the elements, so it gets calls only when no other address takes them. If an element that answers OPTIONS refuses an ordinary call (403, 404, 488, 500 or any answer other than 408 or 503), that refusal is final and `host` is not tried, even though it might have taken the call. A `host` that takes calls but does not answer OPTIONS should therefore answer them before the choice is turned on. While probes say that every element is up and calls to them fail with 408, 503 or silence, the call tries them all first, 3 s each at most for a silent one.

A TLS trunk is called only where its certificate was seen, with or without the choice.

**Host names** are looked up by `osbc-dns`, never while a call waits. Such an address takes calls only once a probe of it was answered; the Request-URI carries the name, and the call goes to the address the name has then, until it ends.

**Audio.** A destination's audio must be let in: `media_from_sip_addresses`, or its media addresses in `media_networks`, or `rtp` on the element. **An element that gets calls and whose audio is not let in is a call with no audio**; the commit warns of it (`proxy_media_closed`). The same holds for MSRP text: only an element with `msrp` may connect to the relay.

**Limits.** 64 sets, 32 elements a set, 8 sets a trunk. Counted once for every trunk that uses them: 512 elements, of which 256 may be a network, a host name, or limited to ports or protocols.

## `routes[]` (max 7000)

Each route maps a number prefix (1 to 32 digits) to a trunk. The route of a call is the longest prefix the number starts with; the number is the user part of the Request-URI, with one optional leading `+` taken off, and it must then be all digits (anything else gets `404`). Prefixes are unique.

The routes are not in the Kamailio script: they are a table file (`/etc/kamailio/dbtext/osbc_routes`, read by Kamailio's `htable` module through its text database when it starts), looked up once for each distinct prefix length in use, longest first. A call therefore costs at most that many lookups, however many routes there are, and the script is the same size for 3 routes and for 7000. (A route for each statement in the script was tried first: the script parser ran out of private memory at about 1300.) The limit of 7000 is what fits in the 1 MiB a configuration document may take with the longest names and prefixes; a change to the routes takes effect when Kamailio is restarted, as before.

## `routing[]` (ordered rules that pick a trunk, max 256)

Rules read top down before `routes[]`: the first whose conditions all hold picks the trunk. A call that no rule takes is routed by `routes[]`, where the longest prefix wins. A number neither takes gets `404`.

| Field | Effect |
|---|---|
| `name` | 1 to 32 of `a-z`, `0-9`, `_`, `-`, unique. |
| `from_trunks` | The call comes from one of these trunks (by source address). |
| `from_rules` | The call was admitted by one of these `classification[]` rules (an `allow` rule). |
| `prefix` | The number starts with these digits (1 to 32). Empty takes any number. As in `routes[]`, one leading `+` is taken off and the number must be all digits. |
| `pattern` | Instead of `prefix`: the whole number matches this (below). |
| `to` | The trunk the call goes to: a list of 1 to 4 names. With more than one, a call moves along the list (below). |
| `record` | `true` has the calls this rule routes recorded at the recording servers (the `siprec` section is needed), from the answer. See [SIPREC.md](SIPREC.md). |
| `failover_on` | The replies that move the call to the next name: codes from 400 to 599 other than 401, 407, 486 and 487. Default 408 and 503. Only with more than one name in `to`, and not with `mode` `parallel`. |
| `mode` | `serial` (the default, also when left out): the names in `to` are tried one after the other. `parallel`: every name rings at once and the first to answer takes the call (below). |

A `pattern` matches the whole number: `0`-`9` that digit, `x` any digit, `[...]` one of the digits listed singly or as ranges (`[135]`, `[2-9]`, `[0-24-9]`), and `*`, at the end only, any digits or none. `[2-9]11` is the seven N11 numbers from 211 to 911; `1555*` is the prefix 1555; `xxxx` is any four-digit number. At most 64 characters.

A rule needs a `prefix`, a `pattern`, `from_trunks` or `from_rules`. With both lists, a call from any entry of either matches. A rule that can never be reached, because earlier rules take every call it could, is refused.

**Emergency calls.** A rule takes an emergency call only if its `prefix` or `pattern` is written for an emergency number, digit for digit: it starts with 911, or with one of `emergency.numbers` (`911` and `911*` do, `91x` and `[2-9]11` do not). A call for one of those numbers, or one marked as an emergency by an eligible source (`emergency`), is otherwise routed by `routes[]`, so a rule for everything from a PBX does not take its 911 calls. To send them elsewhere, write a rule with that prefix. A marked call to an ordinary number that no route has then follows the other rules as an ordinary call does, and stays an emergency call ([EMERGENCY.md](EMERGENCY.md#where-a-marked-call-goes)); a `parallel` rule is tried in order for it. An emergency number with parameters (`911;phone-context=+1`) counts as the number. Whatever the rules say, a call to 911 (or one of `emergency.numbers`) from a trusted source is always routed: a rule limited to some trunks, or no rule at all, cannot make it fail (it goes on to every trunk, and where no rule takes it to the trunk it came from last; see [EMERGENCY.md](EMERGENCY.md), "A call to 911 is always routed"). The configuration warns when no route or rule is written for the number, and when a call to it that comes in from a trunk would be offered back to that trunk first (see [Warnings](#warnings)).

The source of a call is known by its address (not its transport), so:

- `from_trunks` takes the addresses written in the configuration (`sources`, or `host` when it is an address, and `alternates`); with several listeners, on the trunk's own listener only. An address a host name resolved to is not matched.
- A trunk can be named only if its addresses tell it apart: a host name trunk needs `sources`, and no other trunk may send from the same address on the same listener.
- A call a `classification[]` rule admits from a trunk's address comes from that rule and from that trunk: either list matches it.

With `lost`, a call routed by location goes where LoST says; no rule applies to it.

**Several destinations.** The call goes to the first name in `to`, and on to the next:

- before anything is sent, when the trunk cannot take it (`max_calls`, `max_cps`, no verified TLS certificate, no address up). Counter `route_skipped`; the call is not counted as refused.
- after the INVITE was sent, when nothing at all comes back from the trunk within 3 s, or it answers one of the `failover_on` replies without having rung (no provisional reply other than 100 before it). No answer moves a call whatever `failover_on` says; so does a destination the INVITE cannot be sent to after a move. Counter `route_failover`.

**A 100 Trying counts as an answer, unless `timers.no_progress_seconds` is set.** A trunk that sends `100` and then nothing keeps the call until `ring_seconds` runs out (a 911 call: without limit, see below), and the next name is not tried. With `no_progress_seconds` set (2..20, under `ring_seconds`; off by default), a destination that has sent nothing but `100` for that long is given up on like one that sent nothing, and the call moves on; one that has sent `180` or `183` has taken the call and keeps it for the ring time. The same limit applies to a trunk's `alternates` (the first address only: a moved call has the whole ring time at the next one) and to the default trunk of a location overflow; the last name of a rule's list is never limited. Each move starts the ring time again. A destination whose `180` crosses the SBC's CANCEL on the wire may still be treated as having rung. A trunk's own `alternates` are tried first for no answer, 408 and 503; any other `failover_on` reply goes straight to the next name. A destination whose host name has no known address is passed over before anything is sent, the first one too (counter `route_skipped`); when it is the last name of a list the call is refused with 503 (counter `dns_refused`). A name that stops resolving keeps its last known address for 7 days, so this is only a name that never resolved, or one that has been gone for a week (see [host names](#security-source-acl-and-flood-limits)). A trunk with `alternates` has addresses and no name.

A call that rang is not moved (it would ring twice), and neither is a cancelled one. The last name's refusal is the caller's (a 503 reaches the caller as 500). Where no name left can take the call, it fails with the last reply, counted `route_failover_unavailable` (`route_failover_unavailable_emergency` for an emergency call, alarm `emergency.refused`).

An emergency call at a full trunk with others after it moves on to them; at the last one it goes over the limit. A trunk reached after the INVITE was sent and found full is passed over, but the last one.

The call keeps its media session when it moves, so the names of one rule must have the same `media_security`, media address and address family. A call makes at most 12 attempts, counting every address of every trunk.

**Parallel forking (`mode`: `parallel`).** The INVITE goes to every name in `to` (2 to 4) at the same moment.

- The first trunk to answer 200 has the call: the call's trunk, its destination, its place in the call counts (`max_calls`) and every later request of the call are that trunk's. The branches that had rung are sent a CANCEL. A refusal from one trunk (486, 503, a timeout) does not end the call while another still rings; when every trunk has refused or timed out, the caller gets one final reply (a 503 reaches the caller as 500, as in a serial list), counter `fork_all_failed`.
- The caller hears the first trunk that sends media (a `183` with SDP). The provisional replies of the others cross without a body. All the trunks of a call are offered the same media session.
- A trunk that answers 200 after another has the call is sent an ACK and then a BYE at once, and the caller is told of one answer only. Counter `fork_loser_answered`.
- The caller's CANCEL cancels every branch. Counters: `fork_started` (calls sent to several trunks), `fork_won`, `fork_all_failed`, `fork_loser_answered`, `fork_late_offer`.
- Each trunk is sent the number its own `outbound` number rules make of it. The i3 record of a call sent in parallel says `parallel` as the cause of the addresses after the first.
- Capacity: a trunk with `max_calls` or `max_cps` may be named. A trunk that is full gets no branch. The call is counted only at the trunk that answered, so a limit can be passed for a moment while branches ring.

A parallel rule is refused unless its trunks are alike where a fork cannot tell them apart: no `alternates`, no `msrp`, the same `transport`, local address, TLS settings, `max_replay_body`, `redirects` and `refer`, and the same media security, media address and address family as for any list. It cannot name an emergency number, and a call marked as an emergency by an eligible source is not sent to a parallel rule: it goes by the rules that follow, and so stays in order. An INVITE without an offer (the media is described in the answer) cannot be given to several trunks, so it goes to the first name only (counter `fork_late_offer`).

Limits. A branch that has replied is sent its CANCEL at the answer. One that has not is sent it when its first provisional reply arrives, also when that reply arrives as the winner's 200 is being sent (the SBC's transaction module is patched for this, [KAMAILIO-BUILD.md](KAMAILIO-BUILD.md)), and up to 5 s after the answer. One that first rings later than that is not sent a CANCEL and rings until its own timeout. A trunk's late answer is acknowledged and ended only when it comes from one of the trunk's configured addresses (`sources`, or `host` when it is an address); for a trunk known by a host name alone it is not, and the trunk ends that call itself when its ACK does not come. A branch that never sent a provisional reply is not sent a CANCEL (RFC 3261): it ends by its own timeout, and a caller who gives up waits for those. The state of a call in parallel is not copied to the standby node; a failover of the pair during the ringing ends the call.

## `number_rules[]` (edit the number asked for, max 128)

A number rule changes the user part of the Request-URI: it removes digits from the left and from the right, then adds digits in front and behind. An `inbound` rule runs before routing reads the number, so `routing[]` and `routes[]` see the edited number, and the destinations a call moves on to are sent it too. An `outbound` rule runs when the trunk is known, just before the call is sent, so each trunk can be dialled its own way.

| Field | Meaning |
|---|---|
| `name` | Letters, digits, `.`, `_`, `-`; unique. |
| `stage` | `inbound` or `outbound`. |
| `pattern` | Required. The whole number must match (the syntax of `routing[].pattern`); `*` takes any number. |
| `from_trunks`, `from_rules` | Inbound only: limit the rule to calls from those trunks or admitted by those classification rules (the source is known as for `routing[]`). |
| `to_trunks` | Outbound only: limit the rule to calls sent to those trunks. Empty takes every trunk. |
| `remove_left`, `remove_right` | Digits removed from the start and the end (0 to 32). At least one digit has to stay, so a rule may remove only fewer digits than the shortest number its pattern takes (`*` can remove none). |
| `add_prefix`, `add_suffix` | Digits added in front and behind (up to 16 each). |

Within a stage the first rule whose conditions hold is the only one applied. A rule that earlier rules of its stage make unreachable is refused. A `+` before the number is not part of it and stays where it is (`+15551234567` with `remove_left: 1` becomes `+5551234567`). A number that is not digits is left as it is, and so is one whose edited form would be longer than 32 digits.

**The number of an emergency call is not edited.** A rule may not be written for an emergency number (a pattern that starts with 911 or with one of `emergency.numbers` is refused). In the script, the number of a call marked as an emergency, a call for an emergency number, a call routed by location, and a number that an edit would turn into an emergency number (`1911` with `remove_left: 1`) are left as they were. One exception: a call that is only *marked* as an emergency and asks for an ordinary number is edited as a last try, when no rule and no route takes the number as it was dialled ([EMERGENCY.md](EMERGENCY.md#where-a-marked-call-goes)).

A rule that could turn some number it takes into an emergency number is refused (`9xx*` with `remove_left: 1`: dialling 9911 would give 911), because the script never makes one and the call would go on, unflagged, as the number dialled. Narrow the pattern (`9[0-8]x*`; an outside-line `9` in front of any number is `[2-9]xxxxxxxxx` with `add_prefix: "9"`, not `*`) or add the number with the outside-line digit to `emergency.numbers`. A result that only begins with an emergency number (`9115551234`) is not checked: routing treats it as it does a number dialled so.

Inbound rules feed routing, so they do nothing in a configuration with no `routes[]` and no `routing[]`.

A pattern that takes a number ends the stage for it, also when the edit is not made because the result would be over 32 digits.

Example: calls from `carrier-a` that dial 11 digits starting with 1 lose the 1; the PSAP trunk is dialled with a 1 in front.

```json
"number_rules": [
  {"name": "us-in", "stage": "inbound", "from_trunks": ["carrier-a"], "pattern": "1xxxxxxxxxx", "remove_left": 1},
  {"name": "psap-out", "stage": "outbound", "to_trunks": ["psap-1"], "pattern": "xxxxxxxxxx", "add_prefix": "1"}
]
```

In a pair, `number_rules` is shared configuration: an older standby refuses a shared configuration that has it, so upgrade the standby first.

Limits: only the called number (the Request-URI) is edited, not the To, From or P-Asserted-Identity headers; no edit by regular expression or by a captured part of the number.

## `timers`

| Field | Default | Bounds | Effect |
|---|---|---|---|
| `ring_seconds` | 300 | 30..3600 | Longest an INVITE may ring before the SBC answers 408 and frees the call slot. **Not for a 911 call** (a dialled emergency number from a trusted source, or a strong emergency marker): it rings until a side ends it ([EMERGENCY.md](EMERGENCY.md#an-unanswered-911-call)). |
| `max_call_seconds` | 43200 | 3600..172800 | The age at which an answered call is reported as long: alarm `calls.long`, which names the Call-IDs. **The call is not ended** and nothing is done to it: only a BYE or a person ends a call ([MAINTENANCE.md](MAINTENANCE.md#ending-one-call)). |
| `no_progress_seconds` | 0 (off) | 0, or 2..20 and under `ring_seconds` | How long a destination that answers only `100 Trying` keeps a call that has another destination to go to (see [routing](#routing-ordered-rules-that-pick-a-trunk-max-256)). An older standby refuses a shared config that has it: upgrade the standby first. |
| `shutdown_wait_seconds` | 900 (15 min) | 0 (the default), or 60..3600 | The most a shutdown or reboot waits for the calls that are up ([MAINTENANCE.md](MAINTENANCE.md#shutdown-and-reboot)) |

**A call whose ACK never arrives is not ended by the SBC.** The side that answered sends a BYE itself (RFC 3261 13.3.1.4); if it does not, the call stays, with its places and its media, is reported as long in time, and a person ends it. An answered call whose offer or answer the relay refused (it never had audio) is still ended at once.

## `logging` (how long the journal is kept)

An optional section. Without it the journal is kept 30 days, as the image sets it.

| Field | Default | Bounds | Effect |
|---|---|---|---|
| `retention_days` | 30 | 7..3650 | Age at which journald removes an entry. A value outside the bounds is refused (`retention_days must be 7-3650`: a shorter retention would delete what an incident of the last days needs); 0 or an empty section is the default. |

`osbc-render` (and the apply of the management service) writes a number and nothing else: `/etc/osbc-journal/retention_days` (`90`). The helper that does so may write that directory and no other part of the journald configuration. It then starts `osbc-journal-retention.service`, a root unit with no capability and write access to `/etc/systemd/journald.conf.d` only, which checks the number again (digits only, 7 to 3650) and writes the drop-in `/etc/systemd/journald.conf.d/61-osbc-retention.conf` (`MaxRetentionSec=<n>day`) itself, as a whole file (written aside, then renamed), and restarts journald (journald reads its drop-ins when it starts; SIGHUP only rotates the files). The helper starts the unit at every apply that has a retention, a number or a drop-in that is still there, and the unit does nothing (no write, no restart of journald) when the drop-in holds the value already: a start that failed is tried again by the next apply. With no file (the section was removed) the unit removes the drop-in, and the 30 days of the image apply again. With a value it cannot accept it changes nothing, does not restart journald and fails with a `WARNING` in the journal: a value that cannot be trusted must neither delete the journal nor bring the default back on its own. `99-osbc-enforce.conf` (`Seal=yes`, `Storage=persistent`), the last drop-in by name, has the last word on those two settings (verified with systemd 252: `systemd-analyze cat-config` lists the drop-ins of all directories together, in the order of their names), and `osbc-journal-check` says `WARNING` in the journal after every start of journald if the effective configuration is not sealed and on disk. `osbc-render` run by hand prints `systemctl start osbc-journal-retention.service`. **Lowering the retention deletes the entries that are older than the new value when journald restarts, and the sealing of the journal cannot show that they were deleted.** The audit record of the commit, the rollback or the automatic revert that changes it carries `retention_days_before`, `retention_days_after`, `retention_lowered=true` when it was lowered, and `journal_restart=failed` when the unit did not run or failed (an apply does not fail for that: the old retention keeps running). The flag comes back with the result of that commit or rollback, so no other apply can put it in the record. Ship the journal off the machine before lowering the retention. Without the appliance image the unit does not exist: the apply is made and the audit record says `journal_restart=failed`.

## `monitoring` (where the operator's Grafana is)

An optional section for the management interface only: it changes nothing about calls, and the services are not restarted by it. It is the pair's (both nodes show the same dashboards).

| Field | Default | Effect |
|---|---|---|
| `grafana_url` | none | The address of the Grafana the Dashboards tab of the Metrics page shows ([MONITORING.md](MONITORING.md#grafana-dashboards-in-the-management-interface)). |
| `demo_history` | `false` | `true` fills the history of the Metrics page's charts with generic **example** numbers (a day of them), so that the five dashboards can be seen with data on a service that has just started. They are not measured: the page says so and marks where they end. Never on by default ([MONITORING.md](MONITORING.md#the-demo-history)). |

`grafana_url` is checked as an address that ends up in a header, because it does: the management page's Content-Security-Policy gets `frame-src <origin>` from it, and the page may frame that one origin and no other. It must be `https://`, or `http://` for `localhost`, `127.0.0.1` and `::1` only; a host name (letters, digits, dots and dashes, no underscore, no last label of digits) or an IP address (not unspecified, not multicast); an optional port 1 to 65535 (a colon with no port is refused); an optional path prefix of plain names (`/grafana`) with no `.`/`..` and no empty part; at most 255 characters made of letters, digits and `. : / [ ] _ ~ -` only. Credentials, a query, a fragment, a percent escape, a star, a space, a semicolon and a quote are refused. It is written in canonical form (host in lower case, no trailing slash). An address that does not pass is not used by the interface even if it somehow got into a stored configuration.

`demo_history` is read from the running configuration at each sample of the history (every 15 seconds), so a commit takes effect within 15 seconds and a restart is not needed. It is a setting of the configuration like the rest of the section, so only a user who may edit and commit the configuration can change it. It changes only the history behind the charts: calls, the exports (`GET /v1/metrics`, Prometheus, OTLP, Influx), the alarms and the counters never see it.

```json
"monitoring": { "grafana_url": "https://grafana.example.com:3000", "demo_history": false }
```
## `snmp` (the SNMPv3 agent)

An optional section: a monitoring system may read the state of the SBC over SNMPv3. **Absent (the default), there is no agent and no open port.** What it answers, what to poll in a pair, and the thresholds are in [MONITORING.md](MONITORING.md#snmpv3-polling). A change restarts the agent only; no call notices.

| Field | Default | Bounds | Effect |
|---|---|---|---|
| `allowed_sources` | required | 1 to 64 addresses or CIDRs, not wider than /8 (IPv4) or /32 (IPv6) | Who may ask. The firewall opens the port to these only, and the agent checks again. Entries may overlap. The management link must have an address of the same family. |
| `users[]` | required | 1 to 8 | `name` (letters, digits and `. _ @ -`, at most 32 characters), `auth` (`sha256`, the default, `sha384` or `sha512`), `auth_password_file` and `priv_password_file`. Always encrypted with AES-128. Every user may read everything the agent has. |
| `port` | 161 | 161, or 1024 to 65535 without 7911 | The UDP port. |
| `shared_address` | `false` | needs `ha.management_vip` | The active node of a pair answers on the shared management address too, with its own engine ID ([why this is off](MONITORING.md#a-pair)). |
| `contact`, `location` | none | plain ASCII, at most 128 characters | `sysContact` and `sysLocation`. `sysName` is the host name. |

It listens on the `management` link of `interfaces`, which it needs. The password files are uploaded (area `snmp`, names ending in `.secret`) to `/etc/osbc-snmp-keys`, which only root reads; the configuration has their paths, and an export has no password. A password has 12 to 256 characters, no space at the start or the end, and the two of a user must differ.

**The section is the pair's, the password files are each node's.** A node that lacks a file, or has one that cannot be used, still takes the configuration (a missing password for monitoring must not hold up a change of the call routing): that user is left out there, and the alarm `snmp.users.missing` names them. An agent that does not start never undoes a commit either: `snmp.status.unknown` and `snmp.setup.failed` say so, and the SBC goes on trying.

```json
"snmp": {"allowed_sources": ["198.51.100.20"], "location": "Data center 1",
  "users": [{"name": "nms", "auth_password_file": "/etc/osbc-snmp-keys/nms-auth.secret", "priv_password_file": "/etc/osbc-snmp-keys/nms-priv.secret"}]}
```

## `cdr` (call detail records, [CDR.md](CDR.md))

An optional section: without it records are made with the defaults.

| Field | Default | Bounds | Effect |
|---|---|---|---|
| `enabled` | true | | `false` makes no records (the script has no CDR code, the service does nothing). The records already kept stay readable until they age out. |
| `retention_days` | 90 | 1..3650 | Records older than this are removed (with their file). |
| `max_total_mb` | 512 | 16..65536 | The most the store takes on disk; the oldest closed files go first. |
| `file_mb` | 16 | 1..256, at most half of `max_total_mb` | The size at which a file is closed. |
| `fsync` | `batch` | `batch`, `always`, `none` | When records are forced to disk: after each step (up to a second of records), after each record, or never (the system decides). |

`osbc-render` writes the limits to `osbc-cdr.json` (installed as `/etc/osbc-cdr/osbc.json`), which `osbc-cdr` reads again every 30 seconds; a file that is not good is ignored whole and the defaults hold. The copy of the other node's records (a pair) takes its limits when `osbc-api` starts.

## `security` (source ACL and flood limits)

```json
"security": {
  "allowed_sources": ["198.51.100.0/24", "203.0.113.77"],
  "limits": {"unknown_invite_per_sec": 5, "trusted_invite_per_sec": 50, "global_invite_per_sec": 200,
             "ban_seconds": 60, "tcp_per_source": 64, "shared_memory_mb": 256, "max_refers_per_call": 10}
}
```

- **`media_from_sip_addresses`** (default `false`): as the trunk field, for the callers that are no trunk: their audio comes from `allowed_sources` and the sources of the allow rules. Refused while an allow rule has no `sources`. A commit is also refused while an entry of `allowed_sources`, or a source of an allow rule, is every address (`0.0.0.0/0`, `::/0`): the media filter would let everything in. A stored configuration with that runs, its media ports open, with the warning `media_ports_open`. A commit needs this or `media_networks` when such callers may call.
- **`media_source`**, **`media_networks`**: what the trunk fields of the same names are, for calls that come in from a source that is no trunk (`allowed_sources`, classification rules). A `media_source` other than `any`
  needs `sources` at every trunk with a host name, because such a trunk's calls could not be told from the others'. See [NETWORK.md](NETWORK.md#where-media-may-come-from).
- **`allow_clear_srtp_keys`** (default `false`; lab and load tests only). By default the SBC refuses SDES keys over a signalling that is not encrypted and offers plain RTP toward callers and UDP/TCP trunks on such a transport (see SRTP). With `true` neither rule applies: the keys can be read on the wire. The load generator needs it to measure SRTP over UDP.
- **Who may send an initial INVITE.** The trunks (a trunk is trusted by its IP address, or for a host name by the addresses the name resolves to, so a trunk needs no `sources` to call in; and the elements of its [proxy sets](#proxy_sets-named-lists-of-trusted-addresses)) plus `allowed_sources`: an IP address, a CIDR of any width, or a host name (resolved by a timer process, see below). **How wide the list is, is the operator's decision**: `10.0.0.0/8` is accepted, and so is `0.0.0.0/0` (or `::/0`), which means anyone. Only malformed entries are refused: a CIDR must have its host bits clear (`10.1.2.3/8` is a typo), the unspecified address is valid only as `/0`, multicast and IPv4-mapped forms are not addresses a packet comes from, and an entry must match the listener's address family. At most 64 entries (a longer list no longer fits the parser's private memory). Anyone else gets `403 Forbidden`. **With no trunk and no entry, every initial INVITE is refused**: deny all unless a proxy set or an ACL is defined. Trusted sources are never banned and skip the unknown-source caps, so a wide range gives that to every address in it, including forged ones; the UI and CLI should say so when a range is wide or `/0`. The ACL is part of this configuration like everything else: the API, CLI and UI edit `security.allowed_sources`, and `config.Validate()` is what checks it.
- **Host names.** The host names of trunks, allowed sources and capture feeds are resolved by the program `osbc-dns`, which reads their list from `/etc/kamailio/osbc-dns.json` (generated next to `kamailio.cfg`). Kamailio runs it in a timer process, never on a packet: right after the start, then every 2 s until every name has an address (30 tries), then every 30 s. It reads `/etc/hosts`, then asks the name servers of `/etc/resolv.conf` (its `search`, `timeout`, `attempts` and `use-vc` count) for the addresses of the families of the listeners. The search list is for names without a dot only: `carrier.example` is a full name, and is never looked up as `carrier.example.customer.example`. **A trunk written `trunk.site` that relied on the search list has no address: write it in full (`trunk.site.corp.example`).** When a name with a dot has no address, the list is asked once, for the message only: the system log and the alarm `trunk.dns` then give the name in full. Up to 256 names are looked up at once, each for 12 s at most, and each is put to use as soon as it is known: a dead name does not keep another waiting. At most 64 addresses per name are taken. A name that stops or starts resolving is said once in the system log (tag `osbc-dns`). A name must not look like an IP address to a resolver (no all-digit or `0x...` last label).
  - **No call waits for a name server.** Kamailio itself has no name server (`dns_servers_no=0`): a call takes the address of the name from a table. It is still sent to the *name*: the Request-URI, the `To`, the server name of TLS and the check of the certificate are the same as before. (Only when `rtpengine.socket` has a host name does Kamailio keep its name servers, because the module of the media relay looks that name up when a process starts; each server is then asked once, for a second. Give the relay an address: the check of the configuration warns of a name.)
  - **`/etc/hosts` works for sending too**: a trunk whose name is only in that file can be called, and is trusted as a source.
  - **Addresses that DNS may not give.** Loopback, link-local, multicast, broadcast and unspecified addresses and the SBC's own are left out of an answer, for sending and for trust. An answer that has nothing else (a filter that answers `0.0.0.0` for a name it blocks) counts as no answer. `/etc/hosts` may name them: it is the host's own file.
  - **Which address.** The first one of the answer in the family of the listener (with listeners of both families, IPv4 first; this can only be a capture feed). It stays in use while the name still has it, for five minutes at least; after that the order of the answers counts, so a name whose server rotates its addresses is spread over them slowly. An address the name no longer has is left at the next run. There is no failover between the addresses of one name (except shortly after a move, see below): list them as `alternates` for that.
  - **A name that moved shortly before DNS fell silent.** When the servers fall silent within an hour after a name got another address, nobody can tell a carrier that moved from a forged answer. Until DNS answers again with an address of the name, a call for the trunk, 911 included, goes to the **new address first and to the old one when that does not take it**: no answer within 3 seconds (or `no_progress_seconds`), `408`, `503`, or no connection (for a call routed by LoST also `500` and `504`, and with a list of destinations the replies in the rule's `failover_on`). **A call to 911 leaves the new address after every refusal** (any `4xx`, `5xx` or `6xx`) except `486` and `600` (busy) and `487` (cancelled): a forged address may answer `403` or `603`, and that must not end the call. A demand for a password (`401`, `407`) counts among them, because the old address may take the call without one. When the old one says nothing or refuses, the call goes to the next destination of the rule; with none to try the caller gets the demand and calls again with the password. When the old address is busy (`486`, `600`), rang before it refused, or the caller hung up, the call ends with that and not with the demand. After a refusal of the new address the old one has 3 seconds for a first sign of life; one that answers `100` has the time of any call. For any other call another refusal is an answer and ends the call. A call that rang stays where it rang, and one with early media (`183`) counts as taken: a refusal after it ends the call. A call the caller has cancelled goes nowhere. The old address comes before the other destinations of the rule. The call counts once in `max_calls`, its record has the address that took it (`dst`), and its later requests go there. A TLS trunk is called at either address only when the certificate there names it. A parallel rule rings the old addresses together, when none of its destinations took the call. The old address is used for 7 days after the last answer that had it. Calls **from** the two addresses follow the table below: the new one is trusted for 1 hour, and the old one for 1 hour after the move. The counter `dns_old_address` says how often a call went to an old address.
  - **A call stays where it is.** When the address of a name changes, the requests inside a call that is up (`re-INVITE`, `BYE`) go on to the address the call was sent to, over a restart and on the other node of a pair too; a TLS connection that is gone is opened again to that address, with the same check of the certificate. They do not fall back to the name's new address, which knows nothing of the call. The one exception is a `BYE` that the SBC makes itself (the longest duration of a call, a call that is ended by hand) to a trunk whose `Contact` has the trunk's own host name: it goes to the address the name has then.
  - **When DNS does not answer**, the last known addresses are used, for two different times:

    | | no name server answers, or `SERVFAIL` or `REFUSED` | the server has said for 5 minutes that the name does not exist or has no address | the server gives other addresses |
    |---|---|---|---|
    | calls **to** it | 7 days | 7 days | the new address at once |
    | calls **from** it, 911 included | **24 hours** | 1 hour | 1 hour for the old address |

    The times count from the last answer that had the address, and IPv4 and IPv6 are judged each for itself. The 24 hours are for an address that answers have given for an hour or more; a newer one has 1 hour, so that one forged answer followed by silence does not open the SBC for a day. "Does not exist" counts when the servers have said it for 5 minutes; until then it is as if nobody had answered. A trust that has ended begins again only with an answer that has the address. After "does not exist" or "other addresses" the hour goes on when DNS falls silent. A name that is taken out of the configuration is no longer used, but what is known of it is kept for 7 days, so that it is there when the name is put back. The addresses and the times are kept in `/var/lib/osbc-dns/addresses.json`, and in memory (`/run/kamailio/osbc-dns.json`) in case the disk cannot be written; the newer of the two counts. An entry that is damaged is taken from the other copy, or left out when that has none, and the file that had it is kept as `addresses.json.bad`: a restart of the service or of the host goes on with the time that is left, and the service has the addresses before it reads the first packet. Each node of a pair keeps its own, and so does an instance of the template unit (`/var/lib/osbc-dns/instance-NAME/` and `/run/kamailio-NAME/`, which stays when the instance is stopped). A clock that is put forwards or back changes nothing in a running host, because the time is measured by its uptime. The time the host was switched off is measured by the clock, and is measured again when the clock is put right in the first 6 hours after the start.
  - **Enter `sources` for each carrier.** The addresses under a trunk's `sources` do not depend on DNS: calls from them are taken however long an outage lasts. For another host, enter its addresses in `allowed_sources`. This matters most with a name server of your own that forwards to another: some answer "does not exist" when the server behind them is down, and that counts as an answer, so calls from the carrier are refused after 1 hour and not after 24.
  - **Alarms.** `trunk.dns` and `source.dns` when a name does not resolve (after 5 minutes; after one minute for a trunk with no known address), `dns.trust_ending` 6 hours before calls from it are refused, `dns.trust_ended` from then on, `dns.not_kept` when the addresses cannot be written to the disk, and `dns.stalled` when the resolver itself stops ([ALARMS.md](ALARMS.md)). The text gives the time at which calls from it are refused, and both addresses when the name moved shortly before. A trunk whose `sources` have only some of the addresses of its name has these alarms too: calls from the others end with the trust.
  - **A name with no known address** (one that never resolved, or has not for 7 days): a call for the trunk goes to the next destination of its rule, or gets `503` (counters `dns_refused`, `dns_refused_emergency`). A name that was not looked up yet, in the first moment after a start with no file, is not refused at once: the call goes to the next destination; with none, a caller over UDP gets no answer and repeats its INVITE after half a second, for 5 seconds at most, and one over TCP or TLS gets `503` with `Retry-After: 1`.
  - **Trust.** At most 4096 addresses are trusted this way; a run over that keeps every name's first addresses and drops each name's last, and says so. An address that was banned before its name resolved is released as soon as it is trusted.
  - **Names a peer gives for itself** (the host of its `Contact` or `Record-Route`) are never looked up. Requests inside a call go to the address the peer signals from, or to the trunk as configured; for the `BYE` the SBC makes itself, the peer's name is taken for the address it signals from, a new name in a later INVITE of that side included. Each side of a call has one name at a time: a new one takes the place of the last, unless another call has that one too. A side that is reached by the name of a proxy (`Record-Route`) keeps that one. A name of the configuration cannot be taken over this way.
- **Limits** (all optional; the defaults are the values above). Counters are per second, per source address, in fixed windows (a burst across a second boundary can briefly reach twice the limit).
  - A source that is not trusted and sends more than `unknown_invite_per_sec` initial requests in a second, or that many requests with a To tag that match no dialog or fail the dialog checks (counted before anything answers them), is **banned** for `ban_seconds` (10 to 600): its packets are dropped without an answer, which costs almost nothing. Its refused INVITEs (403) count toward the limit. A banned address is still served on a dialog it really belongs to, so the answering address of a hostname trunk cannot be cut off in the middle of a call; a banned address that only guesses a ringing call\'s Call-ID and From-tag is dropped without being counted again. At most 100 bans are created a second in all.
  - A trusted source is **never banned**. Only its INVITEs are counted (OPTIONS and CANCEL cost it nothing). Past `trusted_invite_per_sec` its INVITEs get `503` with `Retry-After: 1`, and so do INVITEs of all sources together past `global_invite_per_sec`; the global budget is spent only by INVITEs the per-source limit let through, so a source that floods cannot use up the others' share. A retransmission of an INVITE that was already admitted is not counted again, also while the media relay is still working on the first copy. Every 503 to a trusted source is logged (within the log limit below).
  - Memory bound: all unknown sources together may send 2000 initial requests a second and all trusted INVITEs together 20000 a second before the excess from unknown sources is dropped and no NEW per-source counter is created for trusted ones (a trusted source that already has one keeps its limit); counters live a few seconds. A packet never causes a name lookup, so a slow or dead resolver cannot delay calls; it only keeps new addresses from being learned.
  - `tcp_per_source` is Kamailio's `tcp_accept_iplimit`. It applies to every address, **trunks included**: the core has no exemption list. Keep it above the number of connections one gateway opens.
  - `max_refers_per_call` is how many transfer requests (`REFER`) of one call are passed on, on trunks with `refer: "pass"` ([design](design/refer.md)). 1 to 100; 0 or left out is 10. The next is refused with `403` and the call goes on.
  - `shared_memory_mb` is written to `kamailio.sysconfig` (`SHM_MEMORY=`), with the private memory of each process (`PKG_MEMORY=192`, fixed; [how large a configuration may be](#how-large-a-configuration-may-be)); install that file as `/etc/sysconfig/kamailio` so the service starts Kamailio with `-m` and `-M`. It also bounds how many calls survive a restart: 256 has room for 6,000 plain calls or about 3,000 of the largest, 640 for 6,000 of those ([KEEP-CALLS.md](KEEP-CALLS.md#memory)).
- **Log lines** an outsider can trigger on every request (a refused INVITE, a refused SDP, a ban, a 503) share a budget of 20 a second, and the refusals of trusted sources (a 503 to a PSAP) have a budget of their own; when a second left lines out, the first line of the next second says how many. Kamailio's own parser still logs one error per packet that lacks required headers; that is outside the script's control.
- **Limits of the design.** The source address of a UDP packet can be forged, also by an attacker who is not on the path: someone who spoofs a trunk's address can send INVITEs "from" it and use up its per-second limit and the global one (TLS, planned, addresses that). A ban is per address: many sources behind one NAT share it. A flood of unknown sources above the aggregate cap also silences legitimate unknown senders (for example a carrier's monitoring OPTIONS from an address not on any list).

## `classification[]` (rules that admit or refuse a source)

```json
"classification": [
  {"name": "block-lab", "action": "reject", "sources": ["198.51.100.66"]},
  {"name": "esinet", "action": "allow", "tls_peer_name": "esrp.example.gov"}
]
```

The rules are read top down for every initial request, and the first whose conditions **all** hold decides. When none does, the trunks and `security.allowed_sources` decide as described
above, and what they do not know is refused. A rule matches what the connection shows, never what the message claims.

| Field | |
|---|---|
| `name` | Required, unique, as a trunk name. |
| `action` | `allow` (the source is trusted, like an allowed source) or `reject` (it is treated as an unknown source: an INVITE gets `403` and counts towards the ban). |
| `sources` | Up to 16 IP addresses or CIDRs of a family a listener has. No host names. |
| `transport` | `udp`, `tcp` or `tls`; unset is any. |
| `local_address` | The listen address the request arrives on; unset is any. |
| `tls_peer_name` | A DNS name or IP address that the **verified** client certificate must name (a DNS name is read from the certificate's DNS entries, and from the common name only when there are none). Needs a TLS listener whose context sets `verify_client` to `optional` or `required`. Implies `transport` `tls`. |

A rule needs `sources` or `tls_peer_name`. A rule with only `tls_peer_name` admits that certificate **from any address**. At most 64 rules. Refused when saved: a rule that is never
reached because the rules before it take every request it could (ranges are compared one by one, so two halves that together cover a later range are not detected), and reject rules
that leave a trunk no way at all to reach the SBC.

An `allow` rule does **not** make a source eligible to mark emergency calls: the [emergency class](#emergency-the-emergency-class-a-paid-feature) is still honoured only from trunk
addresses and, with `trusted_from`, the allowed list. A peer known only by its certificate is admitted as a regular caller. A `tls_peer_name` rule does not bind a trunk to its
certificate either: the trunk's addresses are still trusted on any transport; add a `reject` rule with `transport` to narrow that. Requests inside an established call are matched to
the call's peers and are not classified again.

## Warnings

Some configurations are legal and still not what anybody wants. The SBC says so, in plain words with what to change, and never refuses a commit for it (the one thing a commit does need is the statement of where audio comes from, see `media_from_sip_addresses`). Where: `warnings` in the answers of the API about a configuration (also of a save and a commit), the CLI at `save`, `diff`, `commit`, `rollback`, `config import` and `show config`, the web interface at **Review and commit** before the button, and `osbc-render`. A `warning` of the running configuration also stays on the overview page and in `show status` until it is put right; a `note` does not. A warning holds the names of trunks and rules, emergency numbers and times, never an address, a path or the text of a file. The ones about emergency calls are in [EMERGENCY.md](EMERGENCY.md#the-warnings-of-a-configuration). The others:

| Code | Level | What it means, and what to do |
|---|---|---|
| `media_relay_by_name` | warning | `rtpengine.socket` has a host name, which the signalling service looks up itself: a name server that does not answer holds it. Enter the address. |
| `media_not_stated` | warning | A trunk, or the callers that are no trunk, says neither `media_networks` nor `media_from_sip_addresses`: the media ports they use stay open to every address. It runs as before; the next commit is refused until each says it. |
| `media_unfiltered` | warning | There is no `interfaces` section, so the SBC writes no firewall: the media ports (16384 to 65535, UDP) accept packets from any address, whatever the trunks say. A relay on another host is not filtered either. |
| `ha_dead_time_short` | warning | `ha.dead_ms` (or its default) less four times `ha.heartbeat_ms` is below 800. When the HA service of a node crashes, the other node can power that node off and take over, although the service is about to be back. Set `ha.dead_ms` to four times `ha.heartbeat_ms` and 1000, or more. |
| `kept_calls_memory` | warning | The license, or the limits of the trunks when every trunk has one, allow more calls than a restart of the signalling service brings back with `security.limits.shared_memory_mb`. It names the size to set ([KEEP-CALLS.md](KEEP-CALLS.md#memory)). `osbc-render` does not know the license and looks at the trunks only. |

## How large a configuration may be

Every process of the signalling service holds the whole configuration in its private memory, of which it has 192 MB. The check before a commit and in an upgrade gets 144 MB, because it ends before everything is loaded: what passes has room to start. What does not fit is refused as too large, before anything restarts. Measured with Kamailio 6.1.5 ("both limits" are `max_calls` and `max_cps`, "longest lists" are 256 routing rules with 4 destinations and 128 number rules):

| Configuration | Private memory of a process | Resident memory of the service |
|---|---|---|
| 1 trunk | 9 MB | 183 MB |
| Longest lists | 30 MB | 227 MB |
| 1,000 trunks | 54 MB | 236 MB |
| 1,000 trunks with both limits, longest lists | 117 MB | 327 MB |
| The same with location routing, a pair, recording, capture, MSRP, i3 logging, topology hiding and 8 listen addresses (176 processes) | 133 MB | 888 MB |

The resident memory is what the machine needs, with the shared memory in use counted once. It was measured on an emulated processor, which adds to it. The processes share the configuration, so it grows with the number of processes (16 for each listen address), and little with the size of the configuration. Memory that is reserved and not used costs nothing.

**1,000 trunks fit when they are plain, or have limits.** Some options of a trunk write much more of the script. When every trunk has the option, with both limits, the longest lists and everything of the last row, so many trunks pass the check:

| Option of every trunk | Trunks that fit |
|---|---|
| `emergency_by_rules` | 953 |
| 1 address in `alternates` | 431 |
| 8 `sources` | 241 |
| 1 address in `lost_uris` | 193 |
| `emergency_reserved` and `preemption` | 159 |
| 7 addresses in `alternates` | 124 |
| All of these but the `sources`, and `msrp` | 50 |

The host must allow memory to be reserved that is not there: `vm.overcommit_memory` 0 (the default) or 1. With 2 the kernel counts the 192 MB of every process as used (34 GB for 176 processes), and refuses to start them on a machine that has less.

## Installing the generated files (`osbc-render`)

```sh
osbc-render -config /etc/osbc/osbc.json -root /          # install (a development host: on an SBC a commit does this)
osbc-render -config osbc.json -root / -dry-run            # validate and list, write nothing
kamailio -M 144 -c -f /etc/kamailio/kamailio.cfg && systemctl restart kamailio   # calls up lose their signalling
```

- `-config` is a file or `-` (standard input), at most 1 MiB, one JSON object nested at most 16 deep. A field the model does not know (a typo such as `allowd_sources`), a key given twice (also in another case or spelling that `encoding/json` treats as the same name, such as `Allowed_Sources` or `allowed_ſources` with a long s: it would keep the last and silently drop the first) and a `null` document are errors, never ignored. `-root` is required, also with `-dry-run`: there is no default, so a mistyped call cannot write into `/etc` by accident.
- Nothing is written for an invalid configuration. The files go to `etc/kamailio/{kamailio.cfg,routes.cfg,osbc-egress.js,osbc-dns.json}` and `etc/sysconfig/kamailio` (mode 0644 whatever the umask, owned by whoever ran the installer: root on the SBC; a file the service user owns is replaced even when its content matches), the same paths `kamailio.cfg` loads.
- **All or nothing.** Every new file is written under a temporary name first. Only then are the installed files replaced, `kamailio.cfg` last, each old file kept (hard link) until every file is in place; if a step fails the files already replaced are put back and the directories this run made are removed. Parent directories are fsynced afterwards. Temporary files (`.osbc-tmp-*`) older than an hour, left by a killed run, are removed on the next run. If a rollback cannot put an old file back, the error names the `.osbc-prev-*` copy that is kept: move it back over the destination (a later run refuses to start while such a copy exists that is not the installed file, so it cannot overwrite the only copy; delete it if you do not want it). **After an interrupted install (killed, power loss) run `osbc-render` again before reloading Kamailio**: a run killed between renames can leave new files beside an old `kamailio.cfg`, and the next run installs a consistent set. Run one installer at a time.
- **Paths.** A destination that is a symlink is replaced, never written through. Every directory below `-root` must be a real directory (not a symlink) owned by the user running the installer that group and others cannot write (the stock kamailio package makes `/etc/kamailio` owned by the service user; the OSBC image makes it root-owned, so the service user cannot rewrite its own configuration, and `osbc-render` refuses a layout where it can); missing ones are created as 0755. `-root` itself must not be writable by anyone untrusted (a staging directory another user can write to is not safe). `osbc-dns.sh` is removed when the configuration no longer has a host name (after the new `kamailio.cfg` is in place), and a directory where it should be is an error.
- It prints `installed <file>` for each file that changed, or `no change`. It does not test or reload Kamailio: run `kamailio -c` and reload afterwards. On a host with SELinux enforcing, check the labels of the installed files (`restorecon -Rv /etc/kamailio /etc/sysconfig/kamailio`). Exit status: 0 done, 1 invalid configuration or install failure, 2 bad usage.

## `emergency` (the emergency class, a paid feature)

Present only with the `nena` license. An INVITE with an emergency marker from an address written in the configuration is exempt from the per-source and global INVITE limits and has caps of its own (`max_invite_per_sec`, default 500, and `max_invite_per_source_per_sec`, default half of it). See [EMERGENCY.md](EMERGENCY.md) for the markers, who may mark, and the tests.

## `lost` (LoST routing, a paid feature)

Routes emergency calls by the caller's location: see [LOST.md](LOST.md), which also says what is not built yet. It needs the `nena` and `lost` license features,
and the `emergency` section. Without them a configuration with this section is not applied and the running configuration is kept. Applying it restarts the
signalling service, except when only the sidecar's settings change.

```json
"lost": {
  "servers": ["https://ecrf.example.com/lost"],
  "tls_context": "ecrf",
  "default_trunk": "psap-main"
}
```

| Field | Meaning |
|---|---|
| `servers` | 1 to 4 LoST server addresses, asked in the order written. `https`, or `http` with `insecure_http`. A host, an optional port and a plain path: no user name or password, query, fragment or escapes. Not this host, not a link-local address and not a cloud metadata service; no empty, `.` or `..` path segment. At most 512 characters; none listed twice. |
| `tls_context` | The [TLS context](#listen-tls-tls_contexts) whose `ca_file` verifies the `https` servers; its certificate and key, if set, are presented to them (mutual TLS). Required with an `https` server, refused without one. |
| `insecure_http` | `true` allows `http` servers: the caller's location then travels in the clear. |
| `dereference_hosts` | Up to 8 location servers, each `host:port`, whose `https` location URIs (a Geolocation header with an `https:` URI, location by reference) the sidecar fetches when a request carries no location by value. Empty (the default): a location by reference is never fetched and the call goes to the default trunk. Not this host, not link-local, no wildcard, no path. Verified against the `ca_file` of `tls_context`, which is then needed; the client certificate is not sent to them. See [LOST.md](LOST.md#location-by-reference). |
| `service` | The service URN to ask for when a call has none (an emergency number was dialled): `urn:service:` and lower-case labels, at most 128 characters. |
| `timeout_ms` | How long one server may take to answer: 100 to 1500, default 800. With more than one server at most 1000 is used, so that the next one can still be asked within the total of 1.5 s. |
| `default_trunk` | Required: the trunk that takes every call the LoST answer does not place. |
| `max_cache_seconds` | The longest an answer is kept: 1 to 86400, default 3600. |
| `workers` | How many processes ask the sidecar: 1 to 64, default 16. At most this many calls wait for an answer at once; a further one goes to `default_trunk` without a query. See [LOST.md](LOST.md). |

Three fields of `trunks[]` belong to it, and are refused without a `lost` section:

| Field | Meaning |
|---|---|
| `lost_uris` | Up to 16 `sip:` or `sips:` URIs by which a LoST answer names this trunk: an optional user, a host, an optional port and parameters; no password, headers or escapes; at most 255 characters. No URI may appear twice, on one trunk or on two (the host and parameters compare without regard to case, the parameters in any order, the user part as written). |
| `emergency_request_uri` | What a call routed by LoST carries to this trunk: `keep` (default) leaves the service URN and adds a `Route` to the trunk; `rewrite` sends `sip:911@trunk` for `urn:service:sos` and its sub-services. With either, a dialled number stays that number and `urn:service:test.sos` stays the URN. |
| `emergency_by_rules` | `true`: a call from this trunk to a number of `emergency.numbers` follows `routing[]` and `routes[]` instead of a location lookup. Off by default. The trunk needs addresses that no other trunk sends from. See [LOST.md](LOST.md#a-trunk-whose-calls-follow-the-rules). |

## `msrp` (the MSRP relay, a paid feature)

The relay of text-to-911 and RCS sessions: see [MSRP.md](MSRP.md), which also says what is not built yet (one MSRP stream per call, plain or MSRPS; any other MSRP in an SDP is refused with 488). The relay (`osbc-msrp`) is installed and run by the apply when the section is present: its file is `/etc/osbc-msrp/osbc.json`, its port is let in on the signalling addresses of every service link. It needs the `nena` license feature and the `emergency` section, and at least one trunk with `msrp: true` for a
session to go to. Without the feature a configuration with this section is not applied and the running configuration is kept. Every field is optional.

```json
"msrp": {
  "port": 2855,
  "max_message_bytes": 65536
}
```

| Field | Meaning |
|---|---|
| `port` | The port the relay listens on at each service address: 1024 to 65535, default 2855. Not the relay's control port (127.0.0.1:8097, fixed: its socket unit and its firewall rule name it), not a SIP listener's port (5060, 5061 and the configured ones), not in the kernel's ephemeral range 10000-16383. |
| `max_sessions` | How many sessions are open at once: 1 to 100000, default 2048. |
| `max_message_bytes` | The most bytes of one message (it is sent as chunks): 1 to 67108864, default 65536. |
| `content_types` | The media types that cross: up to 16 distinct, lower case, without parameters or wildcards; others are answered 415. Default `text/plain`, `application/im-iscomposing+xml`, `message/imdn+xml`. `message/cpim` is not in the default: its inner headers carry addresses. |
| `files` | Lets files cross (RCS): `content_types` (media types of their own, none of the above, no `message/*`, `multipart/*` or `application/sdp`; together with those above at most 16) and `max_bytes` (1 to 64 MiB, the most of one file). Both are required. `bytes_per_second` (default 1 MiB) paces the files of one side of a session and `total_bytes_per_second` (default 8 MiB) those of all sessions, 64 KiB to 1 GiB, the first not above the second. Without it no file crosses. See [MSRP.md](MSRP.md#files-rcs). |

One field of `trunks[]` belongs to it, and is refused without an `msrp` section:

| Field | Meaning |
|---|---|
| `msrp` | `true` lets MSRP sessions go to this trunk through the relay. The relay lets only the trunk's addresses connect to a session, so the trunk needs 1 to 16 addresses (a host that is an address, or `sources`, with its `alternates`). A call that goes to it is not moved to another trunk when it fails. |
| `msrp_tls_context` | Makes this trunk's sessions MSRPS: the context whose `ca_file` vouches for the trunk's certificate (the trunk's own, not one the SIP side uses). The trunk then takes `msrps` offers only. Needs `msrp: true` and `msrp.tls_context`. |

`msrp.tls_context` turns MSRPS on (the relay's certificate and key, and the callers' authority) and `msrp.tls_port` is its port (default 2856): see [MSRP.md](MSRP.md#msrps).

## `siprec` (call recording, a paid feature)

The recording client: see [SIPREC.md](SIPREC.md). A recording is started by an administrator through the API, never by a SIP peer. Without the `siprec` licensed feature a configuration with this section is not applied and the running configuration is kept.

```json
"siprec": {
  "servers": ["rec1.example.com:5060", "192.0.2.50:5060"],
  "mode": "parallel",
  "parallel": 2
}
```

| Field | Meaning |
|---|---|
| `servers` | The recording servers, `host:port`, in the order they are tried: 1 to 8, no duplicates, a host name or an address that is not loopback. |
| `mode` | `active-standby` (default: the first server that answers) or `parallel`. |
| `parallel` | With mode `parallel`: how many servers record a call at once, 2 up to the number of servers. Not allowed otherwise. |
| `transport` | `udp` (the default), `tcp` or `tls`. A connection is opened for each recording and kept for its life. `tcp` and `udp` carry the calls' metadata and media address in clear. With `tls` the server is verified against the `ca_file` of `tls_context` and the name or address it is listed by (nothing of the call is sent before that), TLS 1.2 or later; the context's certificate and key, if it has them, are presented to a server that asks for one. |
| `tls_context` | With transport `tls` only, and needed there: the name of a `tls_contexts` entry whose `ca_file` holds the authority of the recording servers. The service gets its own copies of the files (`/etc/osbc-siprec`, readable by its group alone). The context must be the recording servers' own: not the listener's or a trunk's, and with no other context's `ca_file`, so that a certificate signed for a carrier cannot pass as a recording server; it may not have `crl_urls` (they are not checked by this client, so they are refused), `min_version` or `verify_client`. The CA file should hold only the recording servers' authority. A server listed by an address needs that address as an IP name in its certificate (the common name is not used). The client certificate is presented only to a server that asks for one and accepts its authority. |
| `timeout_seconds` | How long to wait for a server's answer: 1 to 30, default 8. |

The client sends from the first service address of the SBC and is reached by the management service on 127.0.0.1:8098 (fixed).

## `topology_hiding` (the addresses behind the SBC kept from the far side)

Optional, not licensed, off unless present. `mask_address` (optional) is the address the far side is given as the `Contact`: one of the addresses
the SBC listens on, `listen.address` when it is left out. The section is the pair's (the same on both nodes). There is no key and no encoding: the far side is given the
SBC's own address and nothing made from the real one, and the real values stay on the SBC (copied to the other node of a pair). A trunk with `redirects: "pass"` is
refused with the section. What it changes and what it does not, the limits, and the test: [TOPOLOGY.md](TOPOLOGY.md).

## `capture` (a copy of SIP and RTCP statistics to a HEP receiver)

Optional, not licensed, off unless present. `feeds[]` (up to 4), each with `name`, `type` (`hep`), `address`, `transport` (`udp`, `tcp`, `tls`; the first two need
`insecure_plaintext: true`), `tls_context`, `sip`, `rtcp`, `include_bodies` (default false: headers only, no SDP and no location), `hep_version`, `capture_id`,
`auth_key_file`, `interface`, `max_pps`, `allow_local`. The keys, the limits of each software and the failure behaviour are in [CAPTURE.md](CAPTURE.md).

## `i3_logging` (NENA i3 logging, a paid feature)

With the section, the SBC records each emergency call and test call at the Logging Services: its start and end, its SIP messages, where it was sent, and the
LoST query that routed it ([I3-LOGGING.md](I3-LOGGING.md)). For an emergency call it also makes the call and incident identifiers the call lacks
(`Call-Info` with `purpose=emergency-CallId` and `emergency-IncidentId`, written with `element_id` in lower case). Not logged yet: media events and the
location fetched by reference. It needs the `nena` and `lost` license features, and the `emergency` section.

```json
"i3_logging": {
  "element_id": "sbc1.example.com",
  "agency_id": "county.example.org",
  "servers": [{"url": "https://log1.example.com/i3", "name": "primary"}, {"url": "https://log2.example.com/i3"}],
  "tls_context": "logging",
  "signing": {"mode": "prefer", "key": "/etc/osbc/tls/i3.key", "cert": "/etc/osbc/tls/i3.pem"}
}
```

| Field | Meaning |
|---|---|
| `element_id` | Required: the FQDN of this element (at least two labels, at most 253 characters; not an address, no port). It goes into the emergency call and incident identifiers and every event. |
| `agency_id` | Required: 1 to 64 letters, digits, `.`, `-` or `_`, starting and ending with a letter or digit. |
| `servers` | 1 to 4 Logging Services, tried in the order written: `url` (as for `lost.servers`: `https`, or `http` with `insecure_http`; no credentials, query, fragment or escapes; not this host, not link-local, not a cloud metadata service; at most 512 characters; none twice) and an optional `name` (1 to 64 characters, unique). NENA expects a client to support two: **one server needs `single_server_ok`.** |
| `tls_context` | The [TLS context](#listen-tls-tls_contexts) whose `ca_file` verifies the `https` servers and whose certificate and key are presented to them: NENA requires mutual TLS, so the context needs both. Required with an `https` server, refused without one. |
| `insecure_http` | `true` allows `http` servers: the events, which carry call data, then travel in the clear. |
| `single_server_ok` | `true` accepts a single Logging Service. |
| `signing` | `mode`: `prefer` (default: sign when `key` is set), `require` (`key` and `cert` needed, an unsigned event is never sent) or `none` (no `key` or `cert`). `key` and `cert` go together and are files directly in `/etc/osbc/tls` (`.key` for the key, `.pem` or `.crt` for the certificate); paths only, never key material. |
| `spool_max_mb` | The most disk the events waiting for a server may take: 64 to 65536, default 2048. |
| `max_age_hours` | How long an event waits before it is dropped: 1 to 720, default 168. |

Fetching a location by reference (not configurable yet) will need this section: a `lost` section that does it and has no `i3_logging` is refused.

## `listen` TLS, `tls_contexts[]`

| Field | Meaning |
|---|---|
| `listen.tls_port`, `listen.tls_context` | The TLS listener and the context whose certificate it presents (both or neither). A TLS trunk needs the listener: Kamailio opens its outgoing connections from that socket. |
| `tls_contexts[].name` | Unique name (same rule as trunk names, up to 16 contexts). |

**The listen ports (`listen.udp_port`, `listen.tcp_port`, `listen.tls_port`) and the management link's `https_port` and `ssh_port` may not be inside the kernel's ephemeral port range, 10000 to 16383.** The kernel hands those ports to outgoing connections, so a configuration that uses one is refused with an error that names the port and the range. The range is the one the appliance's sysctl file sets, and the defaults (5060, 5061, 8443, 22) are outside it.
| `certificate_file`, `private_key_file` | The identity the SBC presents: PEM files directly in `/etc/osbc/tls`, with the extensions `.pem`, `.crt` (certificate) and `.key` (the private key, and only that). Both or neither. Paths only: key material is never part of the configuration, an export or an API response, and an unknown field is refused when the document is read. `osbc-render` refuses to install while the key file is missing, a symlink, owned by another user, accessible to others (mode `0640` or `0600` is fine), writable by its group, or group-readable by a group other than root's or `kamailio`, or while a directory on the way (`/etc`, `/etc/osbc`, `/etc/osbc/tls`) is a symlink, owned by another user or writable by group or others. |
| `ca_file` | The authorities that sign the peers' certificates (a trunk's, or the listener's clients'). A context used by a TLS trunk needs one: there is no fallback to the system's CA bundle. |
| `min_version` | `1.2` (default) or `1.3`. Older protocol versions are never offered. |
| `crl_urls` | Where the SBC fetches the certificate revocation lists of `ca_file`'s authorities (http or https, no credentials or query; every authority of `ca_file` needs one, and when peers send their intermediate certificates every intermediate must be in `ca_file` too, because each needs a list; at most 16). Only these are fetched, never an address a certificate names. Lists are refreshed every 6 hours, checked against the authorities and kept in `/var/lib/osbc-crl` (root and the signalling service only). While a good list is kept the signalling service refuses a revoked certificate, of a trunk it calls and of a client of the TLS listener (for a context of MSRPS the MSRP relay does, see [MSRP.md](MSRP.md)); without one the context is **not** checked and a major alarm says so. |
| `ocsp_url` | The OCSP responder (http or https, no credentials, query or fragment) that the SBC asks about the certificates in `ocsp_cert_files`. Goes with `ocsp_cert_files` and needs `ca_file`: the answers must be signed by an authority of it (or by a responder it delegated to). Only this address is asked, never one a certificate names. Every 6 hours, and again at once when the last try failed. Only a TLS trunk's context takes it: the SIP listener's, the MSRP relay's and SIPREC's contexts refuse it. |
| `ocsp_cert_files` | The peers' certificates to check (PEM files directly in `/etc/osbc/tls`, `.pem` or `.crt`, the peer's certificate first; at most 16; none may be the CA file or the context's own certificate). A trunk whose connection shows one of them is refused when the responder says it is revoked, and also when the last answer has ended and no new one has come (fail closed while an answer is kept); with no answer ever kept the peer is accepted and a major alarm (`tls.ocsp.missing`) says so (fail open). A certificate that is not listed is not checked by OCSP (revocation lists, `crl_urls`, still apply): the listed files are not the only certificates accepted, so a peer whose listed certificate is revoked could present another certificate of the context's authorities that names the trunk. What the SBC has seen of each certificate is kept by root (`/var/lib/osbc-ocsp-sources/memory.json`): an older answer put back is ignored, a revoked certificate stays refused until the file names another certificate, and a certificate that had an answer and has none is refused as one whose answer has ended is. Only a TLS trunk's context takes it. A connection that is up when its certificate is revoked stays until it closes; the next probe or call is refused. See [ALARMS.md](ALARMS.md#ocsp-answers). |
| `verify_client` | The listener's client-certificate policy: `off` (default), `optional` (a presented certificate must verify) or `required` (mutual TLS). Needs `ca_file`, and only on the context the listener uses. |

Put the files in `/etc/osbc/tls` (the image creates it, mode 0750, owner root, group `kamailio`). Every connection that falls through to a fallback profile has to present a verified certificate.

**A certificate and its key must match, or the signalling service does not start.** Kamailio's check (`kamailio -c`) does not read the files and accepts any pair. A reload of the profile refuses a pair that does not match and keeps the one it has. A start with such a pair ends at once, so no call is taken, over any transport (measured with Kamailio 6.1.5). The SBC keeps such a pair from being used:

- An apply compares every pair of the new profile before it restarts or reloads the service. A pair that does not match, or a missing file, refuses the change; the previous files are put back and the service keeps running. `osbc-upgrade` compares the pairs in the same way before it quiesces the node, because an upgrade and its way back both restart the service.
- An upload through the web interface or the API that would leave a pair in use not matching is kept aside until the other file has come too ([GUI.md](GUI.md#built-files-and-the-fence-form)).
- A file in which no certificate or key begins (it is empty, or cut) is refused like a missing one. Otherwise only a certificate and a key that were both read and differ are refused. A file that the SBC cannot read (a damaged block, a form of key it does not know) is **not judged**: the change goes on and the journal of `osbc-apply` has a warning (for an upgrade, the line `tls-pair-not-judged`). No alarm is raised for it.
- Files copied onto the host by hand are not held back. The alarm `tls.cert.pair` (critical) says within a minute or so that a pair in use does not match: put it right before anything restarts the service.

Known limits:

- A power loss exactly between the two renames that put an uploaded pair in place leaves one new and one old file. The alarm `tls.cert.pair` says so once the management service runs; upload both files again.
- A file with a blank line inside the base64 text of a block passes here, and OpenSSL, which reads it for the signalling service, refuses it. The service does not start with such a file, and nothing says so before. Check a file that was edited by hand with `openssl x509 -noout -in FILE` or `openssl pkey -noout -in FILE`.

To renew, upload the new certificate and key under new names, name them in the configuration and commit: the commit checks the pair and restarts the service. Files that are replaced under the same names are read at the next restart of the service, and not before: a commit that changes nothing else restarts nothing.

**The trunk certificate's name is checked.** Kamailio 6.1.5 verifies only the chain, so the generated script does the rest: every 2 s it sends each TLS trunk an OPTIONS over a connection set up like a call's (same profile and SNI), reads the certificate that connection verified, and lists the trunk as callable for 30 s only if a DNS name in it equals the trunk's name (the `tls_server_name`, else the `host`) or is the wildcard that replaces its first label (`*.carrier.example` names `sip.carrier.example`, not `a.sip.carrier.example`), compared without regard to case. The subject's common name counts only when the certificate has no DNS name at all. An IP trunk is matched on the certificate's IP addresses. Until the trunk is listed a call to it is refused with a 503, so the INVITE (caller number, location, media addresses) is never sent to a server that cannot prove it is that trunk; a trunk that never answers OPTIONS (any SIP answer will do, even a 4xx) is never called, and the first seconds after a start are refused too. The first INVITE's answer is checked again, so a connection replaced between the probe and the call ends the listing and the answer's media is refused. The probe cannot see which connection a later INVITE leaves on (a connection closed or reset after the probe is replaced by an unchecked one; only the answer check, after the INVITE, sees that), so the CA file still binds a trunk to its peer: give each trunk's context a `ca_file` that holds only that peer's authority (never a public bundle), and trunks of different peers may not share one (the validator refuses it). Every call the gate refuses is counted in the `stats` table (`tls_gate_refused`, and `tls_gate_refused_emergency` for one that carried an emergency marker), readable with `kamcmd htable.get stats <name>`.

## `listen` (SIP listeners, several addresses)

`listen.address` is the primary SIP address and `listen.addresses` (up to 7 more, same ports) are more: another service link, or the other address family. SIP listens on every one of
them, over each transport that has a port. With `interfaces`, **every one must be an address of a service link that carries signaling** ([NETWORK.md](NETWORK.md)); the firewall of a link
opens the SIP ports on the addresses that are the link's, and `tls.cfg` has a server profile for each TLS listener. A trunk chooses the address it sends from with `local_address`; an allowed source
needs a listener of its family. **Media realms.** When one family has several media addresses (and the relay is on this host) each media address is a named interface (a realm) of the relay (`m0`, `m1`, ... in the order written, in `rtpengine.conf`),
and a call's media goes from the realm of one side to the realm of the other: the caller's side is the realm of the address its INVITE came in on (the media address of the same family on the same link: with `interfaces`
every SIP address has one on its link, or there is only one to choose from), the trunk's side that of its `media_address` or of its local address, and a `media_address` also has to reach the trunk (its link has a gateway
of the family or the trunk is on its network). The relay is told the direction with every offer and answer, so the SDP each side receives names the media address of its own link, and **a call whose realms are not both known is
not relayed** (the relay would use its first interface and the address check, which accepts every media address of the relay, would let it through). With a remote relay, or one media address of each family, there are no
names and no directions (a remote relay is configured where it runs, and `media_address` is refused). Naming the interfaces rewrites `rtpengine.conf` and so restarts the relay: it follows the media addresses only, never
the listen addresses. The check of the SDP does not tell the realms apart (it accepts any of the relay's addresses): a relay that ignored a direction would not be caught by it.

A configuration with one listen address is rendered as it always was.

What the rules are, written down from the security review:
- **A trunk is believed only on the address of its own link.** Its sources (also the ones that may mark an emergency call) are trusted, for a first INVITE and for requests and replies inside a call, only when they arrive
  on the trunk's `local_address`, and the caller's requests inside a call only on the address its INVITE came in on: a spoofed source on another link is nobody. **The allowed sources (`security.allowed_sources`) are not bound to a link**:
  they are accepted on every listener, so keep that list to addresses that can only be reached through the links they belong to.
- With listeners of both families a trunk's `host` is an IP address (a name may resolve to the other family), and `rtpengine.media_addresses` has an address of every family. The relay writes its address in the family of the
  side an SDP goes to (`address-family`): the trunk's local address, or the address the caller's INVITE came in on.
- A trunk with an IP address is on the network of the link its local address is on, or that link has a gateway of the trunk's family (the SBC routes what it sends from a link's addresses by that link's own gateway: see
  [NETWORK.md](NETWORK.md)). With several listen addresses a trunk with a host name needs `sources`. A trunk may not be the SBC's own listener, and a link-local address is not a listen address.
- The probes of a trunk (the OPTIONS of a trunk with alternates, the TLS pre-flight) leave from its local address. A socket that is not a listener is not used silently: the message is refused.
- A TLS listener has the same server profile (the same certificate) on every address; a client that checks the address in the certificate needs it named. A call between two links is record-routed twice (double Record-Route), so each
  peer learns the other side's address of the SBC. Every UDP listener has its own workers (`children`), so several addresses cost memory in proportion.

## `interfaces[]` (network links and their roles)

Optional. Without it `listen.address` and `rtpengine.media_addresses` are used as given. With it, every link has a kind (`ethernet`, `vlan`, `bond`) and, when it has
an address, a role (`management`, `service`, `ha`), and the listener and the media addresses must be addresses of service links that may carry them. The fields,
the rules, the firewall rendered from the roles and what is still to come (the host's network) are in [NETWORK.md](NETWORK.md). **The management link must name `allowed_sources`** (who may reach the API and SSH on it) with its `https_port` and `ssh_port`; with `interfaces`, the SBC writes `/etc/osbc-firewall/osbc.nft` and loads it with the configuration, and without `interfaces` it leaves the host's firewall alone. With `interfaces` the SBC also configures the host's network from them (NetworkManager), and **a commit that changes `interfaces` must carry `confirm_seconds`** ([API.md](API.md)): the confirmation also confirms the network, and a change nobody confirms is undone. The section is host-bound in an export.

## `ha` (a pair of SBCs, a paid feature)

One active node and one standby on one site; the peers reach the pair on virtual addresses the active node holds. Each node has its own `ha` section (it is host-bound: an import leaves it alone unless asked). It needs `interfaces`, and the `ha` feature in the license (the render refuses it without, never drops it).

| Field | Meaning |
|---|---|
| `node_id` | 1 or 2. The lower id wins a tie. |
| `link.local`, `link.peer` | this node's address on the HA link (a link with role `ha`) and the peer's, in the same network. After a change of an address of `link` or `second` neither node powers the other off or takes over by itself until they have heard each other on the new addresses (`ha.pair.unformed`): change one path at a time, on both nodes ([OPERATIONS.md](OPERATIONS.md#change-the-addresses-the-pair-talks-over)). |
| `second.local`, `second.peer` | the second heartbeat path, on the management link. |
| `vips[]` | the virtual addresses with the prefix length of the service link they are on (1 to 8); not an address of any link of the node, not the network or broadcast address. In a pair the signalling (`listen`, every address of it), the relay (`rtpengine.media_addresses`) and each trunk's `local_address` and `media_address` use only them (a node's own address is refused, so that the active node can hand the same configuration to the standby), on the service link that holds them (the host binds them before the node holds them: `ip_nonlocal_bind`); what is sent from one goes by the table of its link.
| `management_vip` | optional: one address of the **management** link's network, with its prefix length ("10.0.0.20/24"), that the active node holds, so that the GUI, the API and SSH reach the active node on one address whichever node that is. Not an address of any link of either node, not the network, broadcast or router address, not one of `vips`, the peer's addresses, the BMC or the gateway; the same on both nodes (it is replicated with the pair's shared part). The active node adds it to the management link and announces it (gratuitous ARP, or an unsolicited neighbour advertisement for IPv6) as it does the `vips`; a switchover, a failover and a quiesce move it with them, the standby never holds it, and it is released when the service stops. The management link's `allowed_sources` apply to it unchanged, and the firewall accepts the API and SSH ports to it as to the link's own addresses. `osbc-api` also listens on it (the port of `-listen`) while the running configuration has it, with the same certificate: **the certificate of the API must name this address** (an IP address in its subject alternative names), or clients that verify it refuse the connection; the service raises the alarm `tls.cert.name` when it does not ([how to get one that does](OPERATIONS.md#the-certificate-of-the-web-interface-and-the-api)). A change of it restarts the HA service (a hand-over on the active node), like any change of the HA runtime. |
| `gateway` | the address each node probes to know it reaches the network upstream: in a service link's network, not a node's or a virtual address. |
| `fence` | optional, and **added last**, after the two nodes were seen to hear each other ([OPERATIONS.md](OPERATIONS.md#a-pair-forming-it-and-taking-over-by-hand)): before that a node powers nobody off (`ha.pair.unformed`). `method` `ipmi`, `redfish` or `proxmox` (see [Fencing through Redfish](#fencing-through-redfish) for the Redfish fields: `port`, `system_id`, `system_uuid`, `ca_file`, and [Fencing a Proxmox VM](#fencing-a-proxmox-vm) for `node`, `vmid` and the others of the Proxmox method; the fields of another method are refused with `ipmi`, and `system_guid` and `cipher_suite` with `redfish` and `proxmox`). For `ipmi`: `address` of the peer's BMC (in the management network), `user`, `credentials_file` (a file directly in `/etc/osbc-ha/`), `system_guid` (required: the system GUID of the peer's BMC, in lower case, from `ipmitool mc guid`; the fence refuses a BMC that reports another, so a typo or a spare server's BMC is never taken for the peer's; not a secret), and optionally `cipher_suite` (`3` or `17`; left out or `0` is 17, SHA256 and AES; `3` is SHA1 and AES, to be used only for a BMC that cannot do 17 and answers "invalid authentication algorithm", such as many older BMCs and the OpenIPMI `ipmi_sim` virtual BMC; it is weaker, and a BMC that only offers it often has cipher suite 0 (no authentication) switched on: turn that off; refused with `redfish` and `proxmox`). **What unlocks the BMC is only in that file** (the password alone, a regular file owned by root with mode 0600 in a root-only directory; the fence slice refuses a file or a directory that is not, and gives the password to the tool by an open file descriptor, never on a command line): the configuration has no field for a password (a document that carries one is refused as an unknown field), so the exported configuration and the audit log never hold one. |
| `on_fence_failure` | `hold` (a standby that cannot fence the peer does not take over and alarms; a fence that failed is **tried again** while the peer stays silent, 30 seconds after the last try ended on the node with the lower id and 40 on the other, and the standby takes over once the peer is confirmed off. Right before each power off the standby looks once more whether it hears the peer, and a repeated try listens for the dead time first (twice that on the higher id, 15 and 20 seconds at most), so that a network that heals does not cost a healthy node. A node that is on and does not send heartbeats is still powered off, so **before you work on the other node, quiesce the standby** (a quiesced standby fences nobody). Once the peer is silent the pair is not healthy and a quiesce is refused: then stop the HA service on the standby (`ha leave` in its console, `systemctl stop osbc-ha` on a host without it), and start it again when the work is done (`ha join`); a fence that runs at that moment still ends) or `promote` (it takes over anyway, with the risk of two active nodes. **That is also so when the fence was tried and the controller says that the other node is still on**: a power off that has no effect is a fence that failed, and `promote` does not ask why it failed). With either value a node whose peer was **never heard on both paths with the addresses these have now** (a new pair, a changed address) does not take over by itself: it raises `ha.pair.unformed` and waits for a person. Required: there is no default. A pair with no `fence` and `hold` never fails over by itself. With `hold`, when nothing confirms that the other node is off, a person powers it off and takes over by hand on the standby (Maintenance, Take over by hand, or `ha takeover` in its console); `hold` stays as it is. Use a long random BMC password, a user name that is not the default, the BMC on the isolated management network, and no IPMI cipher suite 0: with IPMI 2.0 the address and a valid user name are enough to fetch a hash of the password. |
| `heartbeat_ms`, `dead_ms` | the heartbeat interval (100 to 5000, 500 by default) and how long a path may be silent (at least five heartbeats and 100 ms, six by default, at most 60000). A node whose HA service crashed is back within 0.8 s: its peer does not power it off for that when `dead_ms` less four times `heartbeat_ms` is 800 or more, as with the defaults. With shorter times a crash may end in a power off of that node, and the other one takes over: the warning `ha_dead_time_short` says so ([Warnings](#warnings)). Take 1000 or more, as the defaults leave: a busy machine starts slower. A `dead_ms` that is left out counts as six heartbeats, so a `heartbeat_ms` below 400 needs a `dead_ms`. A big change is made in steps: a commit is refused when either dead time is below twice the sum of the old and the new interval plus 100 ms ([HA-REPLICATION.md](HA-REPLICATION.md)). |

### Fencing through Redfish

`method: redfish` powers the peer off through the standard Redfish API: a server's BMC (iDRAC, iLO, and others) or a Redfish emulator in front of a virtual machine. It has the same safety as `ipmi`: the peer's identity is checked before anything is done, and the fence succeeds only when the power state read back is `Off`. `on_fence_failure`, the alarms (`ha.fence.failed`, `ha.fence.hold`, `ha.failover`) and the audit and log lines are the same as for `ipmi`.

| Field | Meaning |
|---|---|
| `address` | the Redfish endpoint of the peer, in the management network (same rules as the BMC address of `ipmi`: not this node, not a router, not a network or broadcast address, not the peer's own address). |
| `port` | the HTTPS port, 443 when left out. Plain HTTP is never used. |
| `user` | the Redfish user: 1 to 64 letters, digits, `.`, `_`, `-`, `@`, starting with a letter or digit (no colon). It needs the right to power the system off. |
| `credentials_file` | a file directly in `/etc/osbc-ha/`, owned by the service, mode 0600, holding the password alone on one line with no spaces (1 to 127 bytes). The configuration has no field for a password. The password is sent as HTTP Basic over TLS and is never logged. |
| `system_id` | the id of the peer's ComputerSystem, the last part of `/redfish/v1/Systems/<id>` (letters, digits, `.`, `_`, `-`). |
| `system_uuid` | required, lower case: the `UUID` property of `/redfish/v1/Systems/<id>`. If the endpoint reports another UUID the fence does nothing (no reset is sent) and fails. The UUID is read again with every poll. It is not a secret. |
| `ca_file` | optional: a PEM file directly in `/etc/osbc-ha/` (owned by the service, not writable by others) with the CA that signed the endpoint's certificate (or the certificate itself). Without it the system's trusted roots are used. |

What the fence does, in order: `GET /redfish/v1/Systems/<id>` and compare `UUID`; `POST /redfish/v1/Systems/<id>/Actions/ComputerSystem.Reset` with exactly `{"ResetType":"ForceOff"}`; then read the system once a second, up to 30 times (a server can take many seconds to go off), until `PowerState` is `Off`. The whole fence has 45 seconds, each request 10. While a fence runs the status page can show the role of the node as unknown (it is written once, before the fence, and is believed for 20 seconds). A refused or failed reset is not final by itself: the power state decides, as with IPMI (a peer that was already off is a success).

The connection is always verified: TLS 1.2 or later, the certificate must be trusted (the `ca_file` or the system roots) **and name the address** of the endpoint (an IP address in its subject alternative names), and there is no option to skip that. Use a `ca_file` that signs only the peer's endpoint (or the endpoint's own certificate): the first request carries the password before the UUID is confirmed, so a CA that signs many BMCs would let a wrong one at that address receive it (it would still not be fenced). Redirects are refused, the proxy variables of the environment are ignored, an answer is read up to 64 KiB, and the text of an error holds a status code and its standard name, never the body of an answer.

In the web interface the fence form shows only the fields of the method chosen, and the files are uploaded with a button: `credentials_file` becomes `/etc/osbc-ha/<name>.cred` (mode 0600) and `ca_file` `/etc/osbc-ha/<name>.pem` (a PEM certificate, checked). "Read this node's system UUID" gives the SMBIOS UUID of the node you are on (`/sys/class/dmi/id/product_uuid`; on a virtual machine the one the hypervisor gave it, which an emulator or the Proxmox API reports as the system's UUID): enter it as `system_uuid` in the configuration of the OTHER node. For `ipmi` the same place offers the BMC GUID of this node, and "Read the GUID from the BMC address", which reads the PEER's GUID over the network (IPMI lanplus, with the address, user, cipher suite and uploaded credentials file of the form; see [GUI.md](GUI.md)): use it when this node cannot read its own BMC through the local interface, as on a virtual machine with a virtual BMC on the LAN. The `.secret` files of `capture.feeds[].auth_key_file` are uploaded the same way, to `/etc/osbc-capture/` (see [GUI.md](GUI.md)).

#### Setting it up for a Proxmox VM through a Redfish emulator

Proxmox has no Redfish service of its own, so a small emulator sits between the SBC and the Proxmox API and presents each VM as a ComputerSystem. This is only a way to get a Redfish endpoint; any emulator that serves `/redfish/v1/Systems/<id>` with `UUID` and `PowerState`, and accepts `ComputerSystem.Reset` with `ForceOff`, works.

1. Run the emulator on a host in the management network, not on either SBC. Give it a Proxmox API token that may only power the peer's VM (`VM.PowerMgmt` on that VM) and a Redfish user and password of its own for the SBCs. Serve it on HTTPS with a certificate that names the emulator's IP address, signed by a CA you control.
2. Find the id and UUID: `curl --cacert ca.pem -u fence https://<emulator>/redfish/v1/Systems` lists the systems; then `curl --cacert ca.pem -u fence https://<emulator>/redfish/v1/Systems/<id>` and note `UUID` (lower case it). For a Proxmox VM this is normally the SMBIOS UUID of the VM (`qm config <vmid>` shows it as `smbios1: uuid=...`). Use the UUID the endpoint reports, since that is what the fence compares.
3. On each node, in the web interface: upload the password alone as `/etc/osbc-ha/redfish.cred` and the CA certificate as `/etc/osbc-ha/redfish-ca.pem` (the buttons beside the fields of the fence). On the node that fences the other, `system_id` and `system_uuid` are those of the other node's VM: each node's configuration names its peer.
4. Set the section, on each node, with the peer's values:

```json
"fence": {"method": "redfish", "address": "10.0.0.60", "user": "fence", "credentials_file": "/etc/osbc-ha/redfish.cred",
          "system_id": "101", "system_uuid": "4c4c4544-0042-5710-8052-b4c04f4d3332", "ca_file": "/etc/osbc-ha/redfish-ca.pem"}
```

For iDRAC the `system_id` is usually `System.Embedded.1`, for iLO `1`; the BMC's certificate must name its IP address (replace the factory certificate if it does not).

#### Live scenarios to run

Run these on the lab pair with the fence pointing at the peer's VM (not on a production pair), with `on_fence_failure: hold` unless the scenario says otherwise:

1. **Fence success.** Stop the heartbeats of the active node (power it off at the hypervisor, or isolate it). Expect on the standby: the journal of `osbc-ha` shows the fence, the VM's power state in Proxmox goes to stopped, the standby takes the virtual addresses, and `ha.failover` is raised with the fence result "done". Check that the standby took over only after the peer was `Off`.
2. **Wrong UUID refused.** Change `system_uuid` on the standby to another valid UUID and cut the active node's heartbeats. Expect: no reset is sent (the emulator's log has a GET and no POST), the fence fails with "is not the peer's", `ha.fence.failed` and, with `hold`, `ha.fence.hold` are raised, and the standby does not take over. Put the UUID back afterwards.
3. **Unreachable endpoint.** Stop the emulator (or block its address from the standby) and cut the active node's heartbeats. Expect: the fence fails within about 45 seconds, `ha.fence.failed` is raised, and `on_fence_failure` decides: `hold` leaves the standby waiting with `ha.fence.hold`, and it takes over by itself within about a minute once the address answers again; `promote` takes over anyway with `ha.failover` saying the fence failed. Run it once with each policy.
4. Optional: a wrong password (expect "401 Unauthorized" in the failure, no reset) and a certificate that does not name the address (expect a failure in the TLS handshake, nothing sent).

### Fencing a Proxmox VM

`method: proxmox` is for a pair whose nodes are Proxmox VE virtual machines: the SBC itself powers its peer VM off through the Proxmox VE API, with no emulator in between. It has the same safety as the other methods: the peer's identity is checked before anything is done, and the fence succeeds only when the VM is read back as `stopped`. `on_fence_failure`, the alarms (`ha.fence.failed`, `ha.fence.hold`, `ha.failover`) and the audit and log lines are the same as for `ipmi`.

| Field | Meaning |
|---|---|
| `address` | the Proxmox VE API host (any node of the cluster), in the management network (same rules as the BMC address of `ipmi`). |
| `port` | the HTTPS port, 8006 when left out. Plain HTTP is never used. |
| `node` | the name of the Proxmox node the peer's VM runs on, as the Proxmox web interface lists it (1 to 63 letters, digits and dashes). |
| `vmid` | the id of the peer's VM (100 to 999999999). |
| `user` | the API token id as Proxmox writes it: `user@realm!tokenname`, for example `fence@pve!osbc`. |
| `credentials_file` | a file directly in `/etc/osbc-ha/`, owned by the service, mode 0600, holding **only the token secret** (the UUID Proxmox shows once when the token is created) on one line. The configuration has no field for a secret. It is sent only in the `Authorization` header and is never logged or put in an error. |
| `system_uuid` | required, lower case: the SMBIOS UUID of the peer's VM, the `uuid=` part of the `smbios1:` line of its Proxmox configuration (`qm config <vmid>` on the Proxmox host). If the VM at that node and id reports another UUID, or none, the fence does nothing (no stop is sent) and fails: a wrong or re-used VM id can never stop another machine. The UUID is read again with every poll. It is not a secret. The two VMs must not have the same UUID (a clone can): a commit that names the node's own UUID is refused. |
| `ca_file` | optional: a PEM file directly in `/etc/osbc-ha/` (owned by the service, not writable by others). **The default certificate of Proxmox is self-signed, so upload its CA, or the node's certificate itself (`/etc/pve/pve-root-ca.pem` or `/etc/pve/local/pve-ssl.pem` on the Proxmox host), as `ca_file`**; without it only the system's trusted roots are used. The certificate must name the `address` (an IP address in its subject alternative names: the default Proxmox certificate does only if the address was known when it was made, otherwise install one that does). There is no option to skip the verification. |

What the fence does, in order: `GET /api2/json/nodes/<node>/qemu/<vmid>/config` and compare the UUID of `smbios1`; `POST /api2/json/nodes/<node>/qemu/<vmid>/status/stop` (a hard stop, the equivalent of pulling the power; Proxmox answers with a task id, `UPID:...`); then, once a second up to 30 times, the config is read again (identity) and `GET .../status/current` until `status` is `stopped`. The whole fence has 45 seconds, each request 10. A refused or failed stop is not final by itself: the status decides, as with IPMI and Redfish (a peer that was already stopped is a success). The connection is TLS 1.2 or later, redirects are refused, the proxy variables of the environment are ignored, an answer is read up to 64 KiB and parsed into small fixed structures, and the text of an error holds a status code and its standard name, never the body of an answer.

The identity is read from the running configuration (`current=1`), not from a pending change. Two limits come with the API: a VM id re-used between the identity read and the stop (milliseconds) cannot be told apart, which is why the token must reach the peer's VM only and nothing else, and for a VM managed by Proxmox HA the stop becomes an HA request carried out by Proxmox, which may take longer than the 45 seconds when its node is down (the fence then fails and `on_fence_failure` decides). The credentials file must end in a plain line feed.

#### Setting it up

1. On a Proxmox host, as root, make a role, a user and a token that can do nothing else (privilege separation on, so the token has only the permissions given to it, not those of the user). The names are examples; replace `101` by the peer's VM id. Run these yourself:

```
pveum role add OsbcFence --privs "VM.PowerMgmt VM.Audit"
pveum user add fence@pve --comment "SBC fence"
pveum user token add fence@pve osbc --privsep 1
pveum acl modify /vms/101 --tokens 'fence@pve!osbc' --roles OsbcFence
```

   The third command prints the token secret once: put it alone in the credentials file. `VM.PowerMgmt` is the right to stop the VM and `VM.Audit` the right to read its configuration and status, both on `/vms/101` only. Give each node of the pair a token that reaches only its peer's VM (the VM id differs on each side), and nothing on `/` or on any other VM. Check it: `pveum user token permissions fence@pve osbc --path /vms/101`.
2. Find the VM's SMBIOS UUID: `qm config 101 | grep smbios1` shows `smbios1: uuid=...`. A VM made without a fixed one gets one when it is created; copy it in lower case as `system_uuid`.
3. On each node, in the web interface: upload the secret alone as `/etc/osbc-ha/pve.cred` and the CA certificate as `/etc/osbc-ha/pve-ca.pem` (the buttons beside the fields of the fence). Each node's configuration names its peer: `node`, `vmid` and `system_uuid` are those of the other node's VM.
4. Set the section, on each node, with the peer's values:

```json
"fence": {"method": "proxmox", "address": "10.0.0.18", "user": "fence@pve!osbc", "credentials_file": "/etc/osbc-ha/pve.cred",
          "node": "pve1", "vmid": 101, "system_uuid": "4c4c4544-0042-5710-8052-b4c04f4d3332", "ca_file": "/etc/osbc-ha/pve-ca.pem"}
```

#### Live scenarios to run

Run these on the lab pair with the fence pointing at the peer's VM (not on a production pair), with `on_fence_failure: hold` unless the scenario says otherwise:

1. **Fence success.** Stop the heartbeats of the active node (isolate it, or cut its heartbeat paths at the hypervisor). Expect on the standby: the journal of `osbc-ha` shows the fence, the VM's status in Proxmox goes to `stopped` (a `qmstop` task in the task log), the standby takes the virtual addresses, and `ha.failover` is raised with the fence result "done". Check that the standby took over only after the VM was `stopped`.
2. **Wrong UUID refused.** Change `system_uuid` on the standby to another valid UUID and cut the active node's heartbeats. Expect: no stop is sent (the Proxmox task log has no `qmstop`), the fence fails with "is not the peer's", `ha.fence.failed` and, with `hold`, `ha.fence.hold` are raised, and the standby does not take over. Put the UUID back afterwards. The same happens when `vmid` names another VM.
3. **Unreachable API.** Block the Proxmox address from the standby (or stop `pveproxy`) and cut the active node's heartbeats. Expect: the fence fails within about 45 seconds, `ha.fence.failed` is raised, and `on_fence_failure` decides: `hold` leaves the standby waiting with `ha.fence.hold`, and it takes over by itself within about a minute once the address answers again; `promote` takes over anyway with `ha.failover` saying the fence failed. Run it once with each policy.
4. Optional: a wrong token secret (expect "401 Unauthorized", no stop), a token without `VM.PowerMgmt` (expect "403 Forbidden" on the stop and the fence failing unless the VM reads `stopped`), and a certificate that does not name the address (expect a failure in the TLS handshake, nothing sent).

The decision of each node is `internal/ha` (`Decide`, [ROADMAP.md](ROADMAP.md) M4.2). This section is validated only: nothing acts on it yet (the heartbeat, the address and the fence are the later slices of M4).

## SRTP (`media_security`)

SDES puts the keys in the SDP, so `required` and `optional` are valid only on a `tls` trunk. The SBC offers `RTP/SAVP` with one suite (`AES_CM_128_HMAC_SHA1_80`) and no DTLS. RTPEngine accepts a plain answer to such an offer, so the script judges the trunk's answer, and the trunk's own re-INVITEs and UPDATEs, line by line: every active stream must be `RTP/SAVP`, carry a key, name only that suite and no parameter that switches protection off. An answer that falls short gets the caller no media and the call is ended (the SBC sends BYE on both sides when the caller acknowledges the answer). With `optional` an answer is also accepted when every active stream is plain `RTP/AVP` and no key or fingerprint line is in it (SRTP is used when the trunk answers with it, plain RTP otherwise: a trunk, or anything on the path, can take the protection away, so use `required` where that matters); SRTP that is switched off, has no key or another suite is refused as before. The caller's own leg is not covered: SDES keys sent by a caller over UDP or TCP are readable on the wire.

**The caller leg.** Keys are never sent or accepted over a transport that is not encrypted. An SDP from the caller's side (the first INVITE, a later request, the ACK of a late-offer call, or what the caller answers to the trunk) that carries a key line (`a=crypto`, `a=key-mgmt`, a `k=` line) over UDP, TCP or SCTP is refused (488; an answer or ACK ends the call), so a caller that wants SRTP uses the TLS listener. Toward a caller that is not on TLS the SBC offers and answers plain RTP only, so a late offer from an SRTP trunk reaches such a caller without keys. A trunk on UDP or TCP with `media_security` left out is offered plain RTP too (the relay would write keys of its own). Over TLS an SRTP caller works with any `media_security`.

## RTP

`/etc/rtpengine/rtpengine.conf` is generated: the packaged file with the addresses of `rtpengine.media_addresses` on its `interface` line. When applying a configuration changes it, the media relay is restarted, with Kamailio, which stops before it and starts whatever becomes of the relay. **A restart of the relay cuts the audio of every call in progress**, and nothing ends those calls (a Kamailio restart alone harms no call that is up: [KEEP-CALLS.md](KEEP-CALLS.md)), so change media addresses in a maintenance window. The relay is also restarted when it is found not running (also when nothing else changed); if it will not start while its file is unchanged, the failure is logged and the change goes on, so that the signalling can still be fixed while the media is broken (an apply that changes nothing, which exists only to bring the relay up, reports the failure as an error instead). With a remote relay the file is left as it is (and it must be a regular file: a link or a directory there stops every apply, as for the other installed files). The file and the restart happen only for a local relay (`rtpengine.socket` on the loopback: `127.x.x.x` or `localhost`); a relay on another host is configured where it runs, and its `interface` lines must hold `media_addresses`. All addresses are written on one `interface` line separated by `;` (the daemon keeps only the last of several lines), and the `listen-ng` port comes from `rtpengine.socket`. On a node of a pair the file also has the `redis` lines of the session database and a generated `/etc/valkey/valkey.conf` holds that database's settings (see [HA-REPLICATION.md](HA-REPLICATION.md)). On a node of a pair the file holds the password of the session database, so it is mode 0640 with the group `ngcp-rtpengine`, and the apply refuses to render a pair when the key it is derived from cannot be read (`osbc-ha session-password`). Local edits of the file do not last. A change that leaves the file alone restarts Kamailio only. If a service does not start on the new files, the previous files are put back and both services are restarted on them, each tried whatever the other does.

**The relay's ports are UDP 16384 to 65535** (49152 ports, four a call: 12288 concurrent calls on one media address). An ended call gives its ports back at once (`delete-delay = 0`), and a port that comes back is used again after all the others. Open that range in every firewall outside the SBC. The image reserves it from the kernel's ephemeral ports and moves those to 10000 to 16383, below the relay's ports and clear of the fixed listeners (SIP 5060 and 5061, HA sync 7912, API 8443, valkey 6379).

**Upgrading from a release with a narrower range** (30000 to 39999, 16384 to 32767, or 16384 to 57343). The first configuration applied after the upgrade rewrites `rtpengine.conf` and so **restarts the relay: the audio of every call in progress is cut**, so apply it in a maintenance window, and open UDP 16384 to 65535 in any firewall outside the SBC **before** it: until then calls may have no audio. If the SIP **UDP** listen port is between 16384 and 65535 on an address that is also a media address, move it **before** upgrading: the new release refuses every change to such a configuration. On an HA pair, upgrade and apply both nodes in one maintenance window (`port-max = 65535` in each `rtpengine.conf`): a takeover by a node still on the old release loses the audio of calls on ports above 57343. A SIP UDP listen port may not be inside the range on an address that is also a media address, and the relay's own ng port (22222 by default) is on the loopback, where the media range is not used unless a media address is a loopback one.

**The relay releases no session by time.** `timeout` and `silent-timeout` are rendered as ten years and there is no `final-timeout`: a quiet call, on hold or with a silent open line, keeps its media however long it lasts. On a pair `redis-expires` is ten years too, so that the standby does not forget the session of a long call. A relay on another host keeps its own settings: set the same there (the packaged file does). A session is released when the relay is told to (the BYE, the end of the dialog, a person ending the call) or by the reaper, for a session without a dialog that it can prove is over. **A session that nothing released keeps its ports** (a restart of the signalling service lost the dialog of a call in progress, or a failure route could not run for want of shared memory): with the 49152 ports of the default range (16384 to 65535), about 12000 such sessions fill it, and then every new call is refused with 503. **The reaper (`osbc-reaper`, every minute) releases such a session** once it has no dialog and has had no signalling and no media for an hour (five minutes while 90% of the ports are bound), **and only when its call is proven to be ended**: the session was made after the signalling service was started, and on a node of a pair after the node became the active one, so that the service would hold its dialog if the call were up. No call is dropped but by a person or a BYE, so a session that is older than either (what a restart of the signalling service leaves, or a call that was taken over and has no dialog here) stays until the relay is restarted, and `media.sessions.unproven` says so; the alarms `media.ports.high` (70%) and `media.ports.critical` (90%) say when the range fills ([ALARMS.md](ALARMS.md)). An administrator can list such sessions (`media sessions`) and release one (`media release CALL-ID`, which cuts its audio if it is in use; [MAINTENANCE.md](MAINTENANCE.md#releasing-a-media-session-without-a-call)).

### The relay session reaper (`osbc-reaper`)

A restart of the signalling service cuts the calls that were being set up, and one that is killed can lose others ([KEEP-CALLS.md](KEEP-CALLS.md)); the BYE of such a call then finds no dialog, so the relay is never told to release its session: it holds
its ports for good: the relay releases no session by time (above). `osbc-reaper` (a unit of its own, every minute, a user of its own with no group, only the loopback reachable) asks the relay,
over **its TCP control port** (`listen-tcp-ng`, the same address and port as `listen-ng`: over UDP the list of a busy relay is larger than a datagram and the relay does not answer), for its
sessions (`list` and `query`) and releases a session that

- **has no dialog**: the call IDs `osbc-sigstatus` publishes every 30 s from `kamcmd dlg.briefing` (the brief listing, none of the dialog variables that carry SDP), checked against the
  count of dialogs the signalling service says it has, before and after (a listing cut short is not published); a listing older than 90 s, or none, or no current status, means nothing is released;
- **and has had no signalling and no media packet for an hour**. A session without a dialog may be a call that was in progress at the restart, with its audio still running: it is left alone for
  as long as packets flow. **At 90% of the relay's ports the idle time is five minutes**: a refusal of a new call, an emergency call too, is worse than the loss of a call nobody has spoken on for five minutes.

**The session of an emergency call is never released**: the signalling service gives it the relay label `osbc-emergency` (a marked call of the emergency class, and a dialled 911 that only the guarantee admitted, which is every 911 call of an SBC without the `emergency` section), and the reaper skips a session that has it. A session without the label is not proven not to be of a 911 call. **Nothing releases such a session when its dialog is lost** (the relay's
timeouts are ten years): it holds its ports until the relay is restarted or a person releases it (`media release`, [MAINTENANCE.md](MAINTENANCE.md#releasing-a-media-session-without-a-call)), and shows as `media.ports.high` when enough of them gather. A session that gives no creation time is left alone (a relay that names its fields differently must not make every session look idle),
the session is asked about again just before it is released, and at most 500 are released in one run. When the relay still has what the run before released, the reaper says so and ends with exit status 3; after three minutes the alarm `media.sessions.stuck` is raised. On a node whose sessions are not its own (a standby, or a node that has just taken over) it releases nothing ([HA-REPLICATION.md](HA-REPLICATION.md#who-owns-the-media-sessions)). The listing of the dialogs of a busy SBC is large, so the control socket's reply size is raised (`binrpc_max_body_size`, `binrpc_struct_max_body_size`); a Call-ID is at most 1024 bytes, which the listing reads. **`media.reaper.stalled` alarms when the dialogs have not been listed for five minutes** (then nothing is released and the ports fill).

The use of the ports is the share of the relay's range bound on the address that has the most (the relay keeps a pool for each address), counted from the kernel's tables of bound UDP ports; it is not
reported for a relay on another host, which is not reaped either. The idle times are the unit's options (`-idle`, `-idle-critical`, at least five minutes). The alarms `media.ports.high` (70%)
and `media.ports.critical` (90%, with the first still raised) end 5 points lower.

## Known limitations

- A body whose Content-Type is missing, unparseable (for example a comma inside a quoted parameter) or lists several types is treated as SDP and sent through the media relay; if RTPEngine cannot process it the message is refused rather than relayed.
- Any body that might carry an SDP goes through the media relay, whatever the spelling of its Content-Type or part headers. A body with several SDP parts is refused (488; in a reply the SDP is replaced by a media-less one), as is a Content-Encoding other than identity or a type RTPEngine cannot parse (503). The media relay itself reads an SDP only as the body or as a part of a top-level `multipart/mixed`. For an SDP anywhere else in a multipart (`multipart/alternative`, `multipart/related`, a multipart inside a multipart, up to three levels and 16 parts) the SBC reads the structure itself, hands the relay the SDP part alone, and puts the rewritten SDP back between the bytes that were before and after it with the original Content-Type: every other byte of the body (the other parts, their headers, the boundaries, a preamble) crosses as it was sent, in requests and in answers. It does this only when it is sure: one SDP part, plain part headers (no `Content-Transfer-Encoding` other than 7bit, 8bit or binary, no `Content-Encoding`), a `boundary` of the characters RFC 2046 allows, a closing delimiter. The bytes outside the SDP part are not given to the relay, so they may carry no address and no ICE candidate at all, in any form (a line shaped like an SDP line with an address, a candidate by short form, decimal or host name): such a message is refused before the relay is touched (488). A second or compact Content-Type header on the message, a compact `c:` header on a part (read as Content-Type) twice, a Content-Type of more than 1 KB or with more than 16 parameters, and part headers of more than 4 KB are left to the checks that refuse them. Anything else is refused as it was (503 or 488), and the whole body that is sent is still checked address by address. **Limits:** a `multipart/related` nested inside another multipart carries `type="application/sdp"` in its Content-Type, which puts the words `application/sdp` in the body twice, and the existing rule against several SDPs refuses it (488); the top-level `multipart/related` is fine, because its Content-Type is in the SIP header. A joined body over the trunk's `max_replay_body` is refused when it is a call's first answer.
- Bodies are screened on their hex form for the signs of an SDP (`IN IP4`/`IN IP6`, a `v=0` line even after a CR, space or tab, a NUL byte). A body with two `v=0` lines, a base64 or quoted-printable part, or a non-identity Content-Encoding is refused (488). Free text in an emergency-data part that contains a standalone `v=0` line twice would be refused too. Whatever those screens decide, every SDP is verified after RTPEngine rewrote it: it may name only the addresses in `rtpengine.media_addresses` (which are the `interface=` lines of `rtpengine.conf`: the renderer writes that file from them, so the relay and the check cannot disagree) and `0.0.0.0`/`::`. Any other `IN IP4/IP6` (including a host name), an address-shaped value (a dotted quad of 1 to 3 digit octets, or an IPv6 literal) on an `a=`, `c=`, `o=` or `k=` line (`a=path`, `a=altc`, `a=x-...`; `a=fingerprint`, `a=rtcp` and ICE candidates are exempt), a NUL, and any MSRP stream are refused (488, or a media-less SDP in a reply). The rules that do not depend on the rewrite (MSRP, address-bearing attributes) run on the incoming body before the media relay is touched, so a refused re-INVITE does not move the relay's endpoint; only what the rewrite itself reveals (a leftover `IN IP4/IP6`, such as a hidden second part) is refused afterwards, and a re-INVITE refused that late leaves the relay holding that offer. The same checks also run on every body the screens judged not to be SDP (PIDF-LO, EmergencyCallData, INFO, BYE and OPTIONS bodies, and the bodies of replies of any class, 1xx to 9xx). No media relay rewrites such a body and nothing strips its ICE candidates, so one that contains an ICE candidate in a structural form (an `a=candidate:` or `a=remote-candidates:` line, anything shaped like the candidate grammar (`candidate:<foundation> <component> <transport> <priority> <address> <port> typ ...`) wherever it stands, a `"candidate":` key, a `<candidate>` element, a `candidate="..."` attribute, with any of the white space the script already recognises around the punctuation; the bare word in a civic address is fine) is refused (488 for a request; a reply's body is replaced). A BYE whose non-SDP body is refused goes on with the body replaced by a blank line, so the hang-up still reaches the other leg (a BYE that carries SDP, a body without a Content-Type, or a gzip body is still refused outright, 415 or 488, and the call then ends by its timers); an ACK is dropped and the trunk retransmits its 200 until it times out. A CANCEL that matches an INVITE transaction is relayed whatever body it carries, because tm never forwards that body (one sent inside a confirmed dialog matches none and is screened like any other request). **Accepted limits:** a candidate hidden by an encoding the script does not decode (JSON `\u` escapes, XML character references such as `&#97;`, quoted-printable soft breaks without a Content-Transfer-Encoding header; every `%xx`, `+` and the JSON escapes `\n`, `\r`, `\f`, `\t` are decoded, but only once: a double-encoded candidate (`%2563andidate`) is not recognised) is not recognised; a non-SDP body that mentions the word `candidate` more than 200 times is refused; a candidate whose fields are spread over more than about 500 bytes is not recognised outside an `a=candidate:` line. Ordinary text that looks like one of the structural forms is refused too (a JSON `"candidates":` key, a `<candidates/>` element, `"candidate": ...` in quoted prose, `Candidate = "..."`). The script reduces every run of white space to one character before it matches, so no pattern can backtrack on a padded body. The address checks read SDP-shaped lines (`x=...`), so an address in free text, JSON or XML of a non-SDP body (without a candidate) is relayed; only the sender owns that address, and application data is not media anchoring. **MSRP is refused unless the MSRP relay takes it** (the `msrp` section, a trunk with `msrp: true`, one plain MSRP stream, see [MSRP.md](MSRP.md)): RTPEngine passes MSRP through with the sender's address, so the media relay is never given it. An offer RTPEngine cannot parse (for example an FQDN in `c=`) leaves a port-less call object in RTPEngine until its timeout, because it can only be deleted by Call-ID, which would also delete a live call that reuses the Call-ID.
- A NUL byte anywhere in a body, a body with a line starting `v=0`, a base64 or quoted-printable part, or a repeated Content-Encoding header all mark the body as SDP; an INVITE with a binary attachment is therefore refused (503) and an INFO with one gets 415.
- A legitimate emergency call whose Content-Type is unparseable (for example a comma inside a quoted boundary) is refused with 503 rather than risk relaying raw media addresses. Look for `treated as SDP` warnings in the Kamailio log.
- TCP: at most 4096 connections and 64 per source address (the per-address limit also applies to configured trunks, so an upstream that opens one idle connection per call can be refused after 64); idle connections live as long as the call cap, so a flood from many addresses can still exhaust the table (source ACLs are a separate work package).

- A late 2xx from a forked branch is dropped; only the answer the SBC already relayed is replayed.
- Malformed messages the Kamailio parser rejects are dropped silently and logged as raw bytes.
- Hostname trunks without `sources` are weaker (see above).
- The test harness runs Kamailio as root; the packaged service runs as the `kamailio` user (see `osbc-render` above). TLS/mTLS, dialog persistence and HA state sync are separate work packages. Topology hiding is the optional `topology_hiding` section below.

## The egress checker (`osbc-egress.js`)

The address checks on SDP bodies run in a small JavaScript file the renderer generates next to `kamailio.cfg`
(`osbc-egress.js`, installed at `/etc/kamailio/osbc-egress.js`, loaded through `app_jsdt`, which ships in the base
Kamailio package). Deploy it together with the config. It is generated, not edited: it embeds
`rtpengine.media_addresses`.

Why a script: the same rules written as Kamailio transformations (`re.subst`, `s.encode.hexa`) silently stop
working on bodies of 8 KB and more, because a failed transformation assigns `0` and every later regex then runs
on `"0"`. Real NG911 INVITEs reach that size. The script reads the body whole and examines it line by line.

It examines the body as bytes (read from its hex form), so a Latin-1 session name or any other non-UTF-8 byte
neither fails the call nor shifts an offset. It fails closed: `$var(egress)` is set to 1 before the script runs and
cleared only when every check passed, so a script error, a function that is missing, a NUL byte and any body of
32000 bytes or more are refused. Framing is checked too: bytes beyond Content-Length are refused unless they are
only CR/LF (a datagram ending in a blank line), a reply with two Content-Length headers, or one Kamailio cannot
parse, is dropped, and a UDP message that omits Content-Length (legal, RFC 3261 20.14) gets one stated before the
relay sees it (and loses it again after the check, so a TCP leg carries exactly one, correct, Content-Length, whether the message was relayed, refused or had its body replaced). The body is read twice, because parsers disagree about what ends a
line: once split at LF only (a lone CR, VT, FF, NEL or U+2028/2029 inside a line counts as white space there, so it
cannot hide what follows it) and once split at every one of those; either reading may refuse. After `IN IP4/IP6`
the whole token must be one relay address (a host name that merely contains one is refused).

An address in an `a=ssrc ... cname:` value (RFC 3550 recommends `user@host`, legacy phones put an address there)
is replaced by `x` before the relay sees the body, so such a call is accepted and does not leak.
Every pattern in the script is linear in the length of a line (a regex that backtracks over a long run of address
characters held a worker for seconds per INVITE); keep it so when editing. A lone Latin-1 NEL (0x85) or NBSP (0xa0)
counts as a line break and as a field separator (as do the UTF-8 forms of NBSP, NEL, U+2000-200B, U+3000, the BOM and the like between `IN`, `IP4` and the address).

Operational notes. A script with a syntax error stops Kamailio from starting (a full outage, not a refused call):
always run `kamailio -c` and a test call after deploying it. The path is absolute (`/etc/kamailio/osbc-egress.js`)
while `routes.cfg` is included relative to the config, so a config deployed to another directory would load
whatever script sits at that path: deploy the config and the script together and keep them in step. Known gaps:
host names in `o=` user names and other free-text identifiers pass through, as do non-dotted IPv4 spellings
(`3325256711`, `0xc6.0x33.0x64.7`) inside free text; `s=` lines may contain a dotted quad (a version number is
legal there).

## Exporting and importing a configuration

`config export` (CLI) and `GET /v1/config/export` (API) write the configuration, or chosen sections of it, as a versioned document; `config import`
and `POST /v1/config/import` load one into the candidate ([API.md](API.md#export-and-import), [CLI.md](CLI.md)). The document is the configuration inside an
envelope (`format`, `version`, `exported_at`, `sections`, `host_bound`, `config`); `osbc-render` and the configuration store keep reading the bare
configuration. The current document version is 1. A document of an older version is migrated on import (a golden document of every released version, made from a configuration that uses every
section, must keep importing); a document of a newer version is refused. Every section a document lists has an entry, an empty one written out. The configuration never contains key material (only paths under `/etc/osbc/tls`), so a
document holds no secret; the private keys, API tokens and the license file are not part of it and are moved by hand until an encrypted bundle exists.
The sections `listen` and `rtpengine` are host-bound and are not taken by an import unless asked.

**Logging.** The media relay logs warnings and errors only (`log-level = 4` in the packaged `rtpengine.conf`): at the default level it wrote a line for every call event, thousands a second at 6,000 calls, and the journal discarded most of them. The appliance keeps its journal on disk (`/usr/lib/systemd/journald.conf.d/50-osbc-appliance.conf`): at most 1 GB, always leaving 2 GB of the disk free, kept 30 days (`logging.retention_days` changes that, see above), and a burst of 20,000 messages per 30 seconds per service (journald raises this with the free disk space) before any is dropped. Administrators read it with `show logs` in the console (`docs/CONSOLE.md`). The journal of an appliance upgraded from an earlier image stays in memory until the next boot after the new image is installed. A relay's own call lines are no longer in the journal: the signalling log and the dialog list (`osbc-sigstatus`) are the record of a call. A drive of its own for the journal (longer retention) and the sealing of the journal are described in `packaging/appliance/README.md`: `osbc-logdisk`, `osbc-journal-seal`.
