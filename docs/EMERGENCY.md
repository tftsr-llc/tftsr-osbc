# Emergency class (paid feature `nena`)

The first slice of the 911 work. It is a licensed feature: it needs the `nena` entitlement ([LICENSING.md](LICENSING.md)). Without it the renderer refuses an `emergency` section (`render.ErrNotLicensed`; it is never dropped silently), and an emergency marker on a call is just a header: the call is handled like any other and counts against every limit.

## A call to 911 is always routed

**The rule.** An internal source that dials an emergency number gets the call sent outbound, whatever the rest of the configuration says. Think of a hotel PBX: a guest picks up a phone and dials `911`; the call goes to any available trunk and reaches the operator. A routing rule for 911 that is limited to some trunks, a gap in the routes, a flood limit or a full trunk must not be able to make that fail by omission. The guarantee is a safety net, not a design: write a route for 911 (the configuration warns when there is none) so that the choice of trunk is yours.

**This is plain proxy behaviour, not the paid class.** It needs no `emergency` section and no `nena` entitlement, and the free renderer carries it. The licensing rules above are unchanged: markers, the emergency caps, the reserve and preemption stay licensed.

**What "internal" is.** The guarantee reads the same trust the SBC already has. A source is internal when it is *trusted*: a trunk's address (its `host` or `sources`, also one a host name resolved to) or an address of `security.allowed_sources`. A source that is neither still gets `403` before anything is read, as for every call. There is no wider-than-/24 rule here (that one limits who may *mark* a call in the paid class, and is unchanged). The SBC has no per-trunk direction, so any trunk is both a source and a destination.

**What "dials an emergency number" is.** The Request-URI user is `911` or one of `emergency.numbers`, matched on the text exactly as the emergency class matches a dialled number (`sip:911@host`, `sip:911;phone-context=+1@host`, `tel:911`; not `9111`, not `+911`, not `sip:911` with 911 as a host). Such a call is routed as one to the number alone, also `+911;phone-context=+1`: the parameters are cut off for the rules and routes only, and the trunk gets the user part as the caller sent it (the number alone from a `tel:` URI or a `sip:` URI with `;user=phone`, whose parameters Kamailio leaves out). A `tel:` URI names no host, so it is taken for an emergency number only; any other one, `tel:+911` too, gets `403`. An escaped `%3B` is not a `;`: it belongs to the name of a user, who is not 911. A marker alone (`Priority: emergency`, `Resource-Priority`, `urn:service:sos`) does not turn a call into one for the guarantee: that is the paid class's job, and a LoST-routed call follows LoST's own rules.

**What is guaranteed, and how.**

1. *Routing.* For each emergency number the renderer adds routing rules (never written back to the configuration): a rule that names the number keeps its own `from_trunks` and `from_rules`, and gets an exact copy before it whose list goes on, after the rule's own destinations, over the other trunks; and a last rule with no limit sends the number to every trunk. So a rule limited to some trunks, a number no rule or route takes, and a rule that could only fail it, all end up delivering the call. Rules for other numbers are untouched.
2. *Order.* The trunks `routes[]` names for the number (the longest prefix first), then those a routing rule written for the number names (in the order of the rules), then every other trunk in the order written. At most 8 trunks are tried (`config.MaxEmergencyChain`); a trunk that cannot share the first trunk's media session (different `allowed_codecs`, media security, media address or address family) is left out of that call's list, because a call that moves on keeps its media session. The configuration warns about each such trunk. The trunk the call came from is the last one where nothing written takes the call (next point).
3. *The source comes last.* A call that no routing rule takes is offered to the trunk it came from only after every other trunk of its list. The rest of the list stays as it is, so no other trunk is lost by it. The exceptions:
   - What the operator writes is followed as written. A trunk that `routes[]` names for the number keeps its place, also for its own calls. A rule that takes the call keeps its own order, and so does the list the SBC adds after the rule's destinations.
   - A trunk is known by its address. One that has a host name and no `sources`, or that sends from the same address as another trunk, cannot be told apart, and the order stays as it was.
   - If no other trunk can share the media of the source, the call goes to the other trunks and not back to the source at all (before, it went to the source alone).
   - `lost.default_trunk` takes the calls routed by location that get no answer, also those that came from it: the operator chose it.
4. *Failover.* The call moves on to the next trunk on `408`, `500`, `502`, `503`, `504` and when a trunk does not answer within the no-progress time or cannot be sent to (a name with no known address), by the existing failover of routing rules (`failover_on` of the rule that took the call, when it says so). A trunk that is known to be down is skipped while another is left; only TLS trunks and trunks with `alternates` are probed, so for any other trunk that is down each call first waits until it has not answered (about 3 s). A TLS trunk with no verified certificate, a trunk with no address up, a trunk over its rate limit are passed over the same way. A trunk is never a refusal while there is another to try.
5. *Limits.* A call to an emergency number from a trusted source spends neither the per-source nor the global INVITE counter (`security.limits`), and a trunk's `max_cps` does not judge it. At a trunk's `max_calls` it goes on to the next trunk; on the last one it **exceeds the cap** (counted as `cac_exceeded_emergency`), as preemption does for a licensed call; with `preemption` on a trunk, the licensed call still ends a regular call first. Such a call is never ended to make room for another.
6. *Its own bound.* The exemption has a bound so that a stolen trunk address cannot flood the SBC with calls to 911: the same as the paid class's (`emergency.max_invite_per_sec`, default 500, and the per-source half of it), counted apart. Above it the INVITE gets `503` with `Retry-After: 1` and a critical log line (`emergency_guarantee_refused`, which raises the emergency refusal alarm).

**What is not covered (the exact limits).**

- The bound of the guarantee is loose by design (500 a second for the node and 250 for one source, as the paid class's defaults; with the `emergency` section its `max_invite_per_sec` values apply): a hostile trusted source can use it, and the per-source counter is keyed by the packet's source address, so inside a wide allowed range a spoofer is held by the node-wide bound only. The calls it admits skip `max_cps` and may exceed `max_calls`. Keep allowed ranges narrow. The paid class's own counters are separate, so the two together can admit twice the cap.

- A source that is not trusted (`403`), and any call that fails the checks every INVITE must pass: a malformed request, a Call-ID of a call that is up (`482`), an SDP the SBC refuses (`488`), a media relay that fails (`503 Media Unavailable`).
- The license's call limit (`license_refused`) and a quiesced SBC (`maintenance`) still refuse it: an operator decision, not a gap. A TLS trunk's gate and an SBC with no address up for any trunk end in `503` when nothing is left to try.
- When every trunk fails, the caller gets the last trunk's answer: the SBC cannot make a trunk answer.
- A trunk that is the call's own source is not left out of the list: it is the last resort (point 3), and a route or a rule that names it is followed. Name the trunks that carry 911 outbound (a route). Where 911 calls come **in** (an ESInet or a selective router), write a rule for them: `prefix` 911, `from_trunks` the trunk they come from, `to` the call handling system. A rule for everything from that trunk does not take them. Without a rule written for the number, they go to a route for 911, which may lead back to the ESInet, or else to the first other trunk, which may be a carrier. The configuration warns of both (next section).
- A call that a `parallel` rule or an inbound number rule changes: a parallel rule cannot name an emergency number, and number rules cannot edit one (both are refused by the configuration check).
- A configuration with no trunk and a source that may send (an allowed source or a classification rule) is **refused** by the configuration check: nothing could carry the call. A configuration with no trunk and nobody admitted takes no call and passes (the empty document of a node not yet set up).

### The warnings of a configuration

They are shown when a configuration is saved, before it is committed and in the answer of the commit, in the web interface, the CLI and the API, and by `osbc-render`. They never refuse anything. A **warning** asks for a change, and those of the running configuration stay on the overview until the change is made. A **note** is a fact that is as it should be at many sites, and is shown only where a configuration is reviewed. A configuration with fewer than two trunks has none: there is no choice to make.

| `code` | Level | When | What to do |
|---|---|---|---|
| `emergency_no_route` | warning | No route and no rule is written for 911 (or a number of `emergency.numbers`). The trunks are then tried in the order they are written, and a call that came in from the first of them goes to the next one first (back to the first, when that trunk cannot be told by its address). Not told where `lost` routes the call of every source by location. | Write a route for the number, and a rule for the trunk that sends such calls in. |
| `emergency_back_to_source` | warning | A call to the number that comes in from one trunk is offered back to that trunk first, because a rule says so; or, with the `emergency` section, because a route for the number names the trunk (or the trunk cannot be told by its address) while a rule sends its other calls elsewhere. | The rule to add or to change is in the text. |
| `emergency_back_to_source` | note | The same without the `emergency` section, when no rule is written for the trunk's emergency calls (a business whose carrier takes its 911 calls looks the same, and its carrier never sends it one); and, with that section, for a trunk whose calls no rule mentions, such as the call handling system when 911 is dialled there. | Nothing, if the trunk never sends such calls; else the rule in the text. |
| `emergency_back_to_source` | warning or note | `lost.default_trunk` is the trunk the call came from: the call goes back to it when the location query gives no answer. A warning when a rule sends the trunk's other calls elsewhere, else a note. | Name another trunk there. No rule takes a call that is routed by location, except one to a number from a trunk with `emergency_by_rules`. |
| `emergency_not_by_rule` | warning; a note without the `emergency` section | A rule sends the calls of a trunk to one place, but does not take its calls to 911 (it is not written for the number), and those go to another trunk first. | The rule to add is in the text. |
| `emergency_no_fallback` | note | A call that its first trunk does not take cannot move on to some trunk: its codecs, media security, media address or address family differ, or 8 trunks come before it. | Nothing, if it should not go there. |

A rule with `from_rules` counts for a trunk only as far as the classification rules do: each address of the trunk is followed to the first rule that holds it, and a rule with a `transport`, `local_address` or `tls_peer_name` may pass the call on, so what happens then is looked at too. One address whose calls go back is enough for a warning.

**What they do not see.**

- Without the `emergency` section, a trunk that no rule sends elsewhere: a call to 911 from it may go back to it, and nothing is said, because every business with a carrier and a PBX has a trunk like that.
- A call from an address that a trunk's host name resolved to: `from_trunks` does not match it. List the trunk's `sources`.
- A call from a trunk's address that arrives on another listener than the trunk's own.
- What a trunk does with a call that comes back to it, and a trunk that is down.

### Tested live

**Live scenarios that test it** (run them on the lab, they are not part of `go test`): (a) a call to `sip:911@sbc` from a trunk or allowed source with no routing rule and no route for 911 reaches a trunk; (b) with a rule `prefix 911, from_trunks [x]` a call from another trunk still reaches a trunk; (c) with the first trunk of the list down (OPTIONS unanswered, or `503` answered, or not answering), the call is offered to the next trunk; (d) with the trunk at `max_calls` the call goes to the next trunk, and, with no other trunk, exceeds the cap (`cac_exceeded_emergency` counted); (e) with `security.limits` at 1 a second, 20 calls to 911 are all let through, and 20 regular calls are not; (f) a call from an unknown address still gets `403`.

**Run on 2026-12-22, all passed**, on the lab pair (its active node), over UDP, with three fake trunks and callers of our own. Each limit has a control: a regular call that the same limit refuses. (a) from an allowed source and from a trunk; a number with no route got `404`. (b) from the trunk of the rule, from another trunk and from an allowed source. (c) a first trunk that answered `503` (the call moved on at once), one that did not answer (after 3 s), and one that its `OPTIONS` had marked down (skipped at once, and used again when it answered; of the UDP and TCP trunks, only one with `alternates` is probed). (d) with `max_calls` 1 on three trunks, calls one to three took one each and the fourth exceeded the cap on the last (`cac_exceeded_emergency` 1); a regular call got `503`. (e) 20 of 20 calls to 911 were answered, 1 of 20 regular calls. (f) `403`, and no trunk saw the call. Not run live: TCP and TLS, a real PSAP or carrier, and a failover of the pair during these calls.

## What it does

An initial INVITE that carries an emergency marker **and comes from an eligible address** is an *emergency call*:

- It is exempt from the per-source INVITE limit (`security.limits.trusted_invite_per_sec`) and the global limit (`global_invite_per_sec`), and spends neither counter, so a surge of emergency calls cannot starve normal calls and normal calls cannot starve emergency ones.
- It has caps of its own. `emergency.max_invite_per_sec` (default 500, 1 to 10000) bounds all emergency INVITEs together: the physical limit that keeps the exemption from being abused with a stolen trunk address. `emergency.max_invite_per_source_per_sec` (default half the cap, at least 1, never above the cap) bounds one source address, so a single eligible source cannot use up the cap of every other trunk. The per-source limit is counted first and is keyed by the configured entry that matched: an address, or an allowed range as a whole (so inside a range all addresses share one sub-limit, and a spoofer cannot create a counter per address). Above either, the INVITE gets `503` with `Retry-After: 1` and a critical log line. Everything that passes the flood stage counts, including a call that is refused later (an unrouted number, a request that fails the sanity checks): `emergency_admitted` means "passed the flood stage", not "was answered".
- It is never banned (trusted sources never are) and is logged at INFO when admitted. 
- The log has a budget of 20 lines a second for each of: admitted calls, ignored markers, and refusals (source limit and cap), so none can hide another. Refusals are logged at CRITICAL.
- Its dialog is flagged (`$dlg_var(emergency) = "1"`) so that preemption (below) and later work (CDR, recording, alarms) can see it.
- It is counted in the `stats` table (`emergency_admitted`, `emergency_refused_cap`), shown with the metrics (the table itself is not open to an operator). `emergency_admitted` counts calls that passed the emergency caps, not calls that connected: one that a TLS trunk's gate then refuses is also counted in `tls_gate_refused_emergency`.

It changes nothing else: the egress checks, the media policing, the ACL and the dialog checks apply to emergency calls exactly as to any other, and a marker never opens anything for a source that is not eligible.

### Where a marked call goes

A call that is **marked** as an emergency by an eligible source and asks for an ordinary number (a callback, a transfer to a ten-digit number) goes, in this order:

1. by a routing rule that is written for an emergency number, if its prefix or pattern takes the number;
2. by `routes[]`, the longest prefix;
3. by the other routing rules, read top down as for an ordinary call to that number;
4. when nothing fits, a **last try**: the inbound [number rules](CONFIG.md#number_rules-edit-the-number-asked-for-max-128) edit the number once, as they do for an ordinary call, and steps 1 to 3 are gone through once more with the edited number;
5. to nobody: `404`. An ordinary call from the same trunk to the same number, one that is not marked, would not get through either.

It stays an emergency call on the whole way: its own INVITE limits, the reserve and preemption, and everything else in this document. A `parallel` rule does not ring its trunks at once for such a call: they are tried one after another, in the order of `to`, and the call moves on at the replies of the 911 guarantee (`408`, `500`, `502`, `503`, `504`) or when a trunk does not answer. A call to 911 or to a number of `emergency.numbers` never comes to step 3 or 4.

**Number rules.** A marked call that a rule or a route takes with the number as dialled keeps that number to the end: neither the inbound nor the outbound rules edit it. A call that only the last try got through goes out as an ordinary call does: the outbound rules of its trunk apply, also when it moves on to another trunk. The number rules never make an emergency number: the configuration check refuses a rule that could, and the script leaves such a number as it was dialled, so the call ends as an ordinary one to that number does.

**What the marker lets through.** A trunk that may mark emergency calls can mark any call. A marked call skips the per-source and the global INVITE limit (`security.limits`) and the `max_cps` of the trunk it goes to, may use the places kept by `emergency_reserved`, and with an `esnet` value in `Resource-Priority` it can end a regular call at a trunk with `preemption`. As marked calls follow the general rules, this now holds at every trunk those rules lead to, not only at the trunks of `routes[]`. What bounds it is `emergency.max_invite_per_source_per_sec`: by default **250 calls a second from one source**, and 500 a second in all. Set both to what the site can really have. Watch the counter `emergency_admitted` (`osbc_signalling_events_total{kind="emergency_admitted"}` in [MONITORING.md](MONITORING.md), or `kamcmd htable.get stats emergency_admitted`), and put an alert on a rate that is not normal for the site: the SBC raises no alarm of its own for calls it let through.

## Markers (initial INVITE only; any one is enough; case-insensitive)

1. The Request-URI is `urn:service:sos` or `urn:service:sos.<sub>` (RFC 5031), with nothing before it, and a `;` parameter or the end after it. `urn:service:sosx`, `xurn:service:sos` and `sip:urn:service:sos@host` are not markers.
2. A `Resource-Priority` header (up to three header lines are read) whose whole value is a comma list of `namespace.priority` values (RFC 4412) with the namespace `esnet` or `emergency`, for example `esnet.1` or `wps.1, esnet.2`. A value with parameters or quotes is not a valid list and is not a marker.
3. `Priority: emergency` (RFC 3261, surrounding space allowed; up to three header lines are read).
4. The Request-URI is a `sip:`, `sips:` or `tel:` URI whose user part is one of `emergency.numbers` (for example `911`), alone or followed by user parameters (`sip:911;phone-context=+1@host`, `tel:911`). The match is exact: `9111`, `+911` and `sip:911` (a host name) are not markers. The match is on the text of the Request-URI, never through Kamailio's parsed user variable, so a Request-URI it cannot parse cannot make it log an error per number.

A marker in a display name, a `Subject` header, a header parameter or the body is not a marker.

**Strong or weak (for preemption, see below):** markers 1 (service URN), 4 (a configured number) and marker 2 with the namespace `esnet` are strong; marker 3 (`Priority: emergency`) and marker 2 with the namespace `emergency` are weak.

## Who may mark

Only addresses **written in the configuration**: a trunk's `sources`, or the IP address of a trunk whose `host` is an IP literal. With `trusted_from` set to `"trunks_and_allowed"`, also the allowed IP addresses and CIDRs, but **an allowed range wider than /24 (IPv4) or /48 (IPv6) is refused in that mode** (a wide range would hand the exemption to anyone in it; list the trunk instead). Wide ranges remain fine for the ordinary ACL. **An address a host name resolved to is never eligible**, so a poisoned DNS answer cannot buy the exemption; give the trunk that sends emergency traffic its `sources`. The configuration is refused if the emergency section has no eligible address. A marker from any other address is ignored (the call is handled like any other) and logged once a second at most.

## Configuration

```json
"emergency": {
  "numbers": ["911"],
  "max_invite_per_sec": 500,
  "max_invite_per_source_per_sec": 250,
  "trusted_from": "trunks"
}
```

All fields are optional; the section being present turns the class on. `numbers`: up to 16 entries of 1 to 16 digits. Validation errors wrap `config.ErrInvalid`.

## Rendering and tests

`render.KamailioFor(config, entitlements)` renders it; `render.Kamailio(config)` is the unlicensed renderer. With no `emergency` section the output is byte-identical to before. `route[EMERGENCY]` runs in `route[FLOOD]` for an INVITE from a trusted source, after the retransmission checks and before the per-source counter, so a retransmitted INVITE is never counted twice.

Integration tests (real image): every marker form is exempt and every look-alike is limited; 20 emergency INVITEs do not use up the regular limit; the emergency cap is enforced with Retry-After while regular calls still work; every marker from an allowed (non-trunk) source is ignored by default, and honoured with `trunks_and_allowed` (including through an allowed CIDR); one source cannot use up the cap of another; the cap is shared by all sources; the counters are readable; an unknown source still gets 403; and three mutations (cap removed, source check removed, exemption removed) each make a test fail.

## For the caller (the config engine)

Rendering has no clock. Render with `license.Evaluate(...).Entitlements`, never a cached or raw decoded license, and re-render when the state moves from `grace` to `expired`: a rendered configuration with the emergency class keeps running until it is re-rendered. Once the license has expired, any re-render of a configuration that has an `emergency` section fails with `ErrNotLicensed`; the caller needs an explicit policy for that (for example keep the running configuration, raise the critical alarm, and refuse only the edit), because failing the whole render would also stop ordinary call delivery. `cmd/osbc-render` does not take a license yet (it renders as the free tier), so an emergency configuration cannot be deployed with it until it does.

## What crosses the SBC unchanged (the NENA preservation guarantee)

An NG911 border element must not edit what the ESInet and the PSAP say to each other. The SBC is a stateful proxy: it does not terminate the call and
write a new message, it forwards the one it received. This is the guarantee, what it does not cover, and how each line is tested. It holds in every
license tier (it is plain proxy behaviour, [LICENSING.md](LICENSING.md)); the free tier makes no 911 promise on top of it.

**The guarantee.** In both directions (caller to trunk and trunk to caller), in the first INVITE, a re-INVITE, an INFO, the BYE, and in provisional and
final replies, the headers in the first table cross with the same lines they had (the name as written, the value byte for byte, folded lines folded, several
lines of one name in the same order), and the bodies in the second table cross byte for byte except for the content of the SDP part, which is rewritten to
anchor the media on the relay. The script has no statement that edits any header in the first table (a static test fails the build if one appears).

| Header | Direction | Preserved | Why and how it is tested |
|---|---|---|---|
| `Call-Info` (several lines, a list in one line, a folded line, a lower-case name; purposes `EmergencyCallData.ProviderInfo/ServiceInfo/DeviceInfo/SubscriberInfo/Comment`, `emergency-CallId/IncidentId/ECRF/ProviderInfo/ServiceInfo/DeviceInfo/SubscriberInfo`, and a 4 KB line of 40 values) | both | yes | Never edited by the script. Live: INVITE, re-INVITE, INFO, 180, 200, final replies, BYE. |
| `Geolocation`, `Geolocation-Routing` | both | yes | Same. A `cid:` URI and an HTTPS URI with `routing-allowed` in one header. |
| `Geolocation-Error` | trunk to caller (refusals) | yes | 424, 486, 480, 603 with two `Geolocation-Error` lines, `Warning`, `Retry-After`, `Call-Info`, `History-Info`: the caller gets them as sent. |
| `P-Asserted-Identity` | both | yes | The SBC adds, removes and checks no identity header; the trust boundary is the source ACL and the trunk's `sources`, not a header filter. |
| `History-Info` | both | yes, with one exception | **Removed on purpose** from a 3xx answer that a trunk with `redirects: block` sent (with `Contact` and `Diversion`; the caller gets a 502 and is not told where to go instead). Pinned by a test so that it cannot widen. |
| `Resource-Priority`, `Priority` | both | yes | Read to detect an emergency marker; never edited. |
| `Subject`, `Reason`, `Accept`, `Supported`, `Info-Package` | both | yes | Never edited. |
| `Content-Type` of the message | both | the value, yes | The multipart Content-Type (boundary and all) is put back as it was sent after the SDP part is rewritten. Its position among the other headers is not part of the guarantee. |
| `Content-Length` | both | **no, recomputed** | It must describe the body that leaves the SBC (the rewritten SDP has another length), and a missing one is added over UDP. |
| `Via`, `Record-Route`, `Route`, `Max-Forwards` | both | **no, the SBC's own** | A proxy adds its Via and Record-Route, consumes its Route and decrements Max-Forwards. With topology hiding on, the lines of the sender's side are left out and put back for the sender (see below). |
| `Contact` | both | yes, **as sent** (masked when the topology is hidden) | Not rewritten by default: the far side sees the real Contact of the peer. With `topology_hiding` it is the SBC's own address and nothing else ([TOPOLOGY.md](TOPOLOGY.md)); it was never one of the headers of the guarantee. |

| Body | Direction | Preserved | Why and how it is tested |
|---|---|---|---|
| `multipart/mixed` with SDP, `application/pidf+xml`, `application/EmergencyCallData.ProviderInfo+xml`, `...DeviceInfo+xml`, `...SubscriberInfo+xml`, `...Comment+xml` | both | yes, every byte outside the SDP part | Part headers (`Content-ID`, `Content-Disposition`, `Content-Type`), part order, content (LF-only line ends, non-ASCII text, XML text that looks like an SDP line but does not start a line, a 20 KB PIDF-LO), the boundary (also quoted, with a space, `=` and `:`), preamble and epilogue. SDP first or last. In an INVITE, a re-INVITE and a 200. |
| the same, with the SDP in a nested multipart (`alternative`, `related`, `mixed` in `mixed`) | both | yes | M1, [ROADMAP.md](ROADMAP.md); see the nested-multipart tests. |
| a body that is not SDP at all (`multipart/mixed` of PIDF-LO and EmergencyCallData, or a PIDF-LO alone) in an INFO | both | yes, the whole body | Live: the INFO from the caller and from the trunk (a location update) arrive equal byte for byte. |
| the SDP part | both | **no, rewritten** | That is the point of the media relay: the SDP names the relay, not the peer. |

**What is refused on purpose (not preserved, and why).**
- **The contents of the parts beside the SDP part are not screened** (owner decision 2026-12-16). Location, emergency call data and text parts cross byte for
  byte, IP addresses, host names, ICE candidates and `msrp:` URIs in them included, in requests and answers. **Internal addresses written in these parts reach
  the far side.** Only trunks and allowed sources get this far: anyone else's INVITE is answered 403. No traffic is opened to an address named in a part.
  This applies only when the message is a multipart with exactly one SDP part that the SBC can locate for sure. A part in which another reader could see a
  multipart delimiter (after a lone carriage return, say) is screened like the rest of the body.
  **A part with an SDP media or connection line** (`m=`, `c=IN IP4/IP6`, or `a=rtcp` naming an address) is screened too, and an address in it refuses the call: a far side
  that splits the body differently could take that part for the SDP, and its media would go round the relay.
- A line of the shape of an SDP line that names an address, or an ICE candidate, in the **preamble, the epilogue or between the parts** of such a body: the
  INVITE is refused with 488, because nothing rewrites it and it is not a part anyone asked to send. A BYE with such a body goes on without the body. The SDP
  part itself is checked after the media relay as before: every address in it must be the relay's.
- A part of a multipart body whose header says its content is encoded (`Content-Transfer-Encoding` other than 7bit, 8bit or binary, also with the value folded onto
  the next line or between the name and the colon, with a comment or quotes around the value, repeated, or a `Content-Encoding` other than identity): it cannot be
  told from a second SDP, so the INVITE is refused with 488 rather than passed. The whole body is searched for such a header line, so it makes no difference
  how many parts there are or how deep the part is nested.
- Known limit of the preamble and epilogue screen beside an SDP the relay reads itself: an address written as a decimal number (`x=167772161`) or in the
  two-group short form (`x=10.1`), and a host name outside a candidate, are not refused.
- A body of 32000 bytes or more, or an SDP in a method that is not an offer or an answer (INFO, BYE, OPTIONS: 415), or SDP the checks cannot read with
  certainty (an encoded part, two SDP parts, more than three levels of multipart, more than 16 parts): refused, the call or the request is not relayed.
- A call with more than 10 media sections, or whose description would become too large in the media relay, is refused; an **emergency** call is carried with its first
  sections, the first active audio always among them, and the others are declined ([SDP-LIMITS.md](SDP-LIMITS.md)).

**Limits of the guarantee (stated, not hidden).**
- A trunk's 200 that is sent again (the first copy was lost) is replayed from a copy the SBC keeps in shared memory for the life of the call. The trunk's
  `max_replay_body` sets how large an answer's body may be (default 32000 bytes, also the largest body accepted at all; 8192 at the least). A larger answer
  to a call's first INVITE is **refused**: the caller gets no media, its ACK ends the call, and `replay_too_large` is counted (`replay_too_large_emergency`,
  and the `emergency.refused` alarm, for an emergency call). The size is that of the body as relayed, after the media relay rewrote it. A larger answer to a
  re-INVITE is relayed and not kept, so that its retransmission carries no media. Lowering it saves shared memory and refuses calls whose
  answer is larger, emergency calls included, so lower it only for a trunk whose answers are known to be small.
- `SUBSCRIBE` and `MESSAGE` are refused (405): location rebid by SUBSCRIBE and the i3 event packages are not carried yet (separate roadmap items). `REFER` and its
  `NOTIFY` are refused (405) unless a trunk has `refer: "pass"`, and even then an emergency call is transferred, or an emergency number named, only by a `psap: true` trunk that answered the call
  ([REFER](design/refer.md)).
- A PSAP trunk (`refer: "pass"`, `psap: true`) transfers a 911 call with a FIPS code to the ESInet it arrived from: the code crosses as sent, the SBC does
  not route it, and the call stays up until a `BYE` ([example](design/refer.md#where-refer-to-points-refer_to)).
- The SBC does not parse or validate the PIDF-LO or the EmergencyCallData documents, and does not check that a `cid:` in `Geolocation` or `Call-Info` names a part that exists.
- Live scenarios run over UDP; TCP and TLS use the same script and the same body checks, with the framing of the transport. Failover of a call to a second trunk
  address resends the same request (not covered by a live header comparison yet).

**Topology hiding is not part of this guarantee, and it leaves it as it is.** With the `topology_hiding` section the SBC replaces the `Contact` by its own address and leaves out the `Via` and `Record-Route` lines of the sender's side, and
nothing else ([TOPOLOGY.md](TOPOLOGY.md); owner decision of 2026-12-10: internal addresses only, not a full route-set
encoding). Every header and part of the first two tables crosses as before, in both directions: the NENA scenarios (every header, every multipart shape, the
answer sent a second time) run with the topology hidden and hold, with the `Contact` the one header they leave out of the comparison. The `Call-ID` is not
masked.

**How it is tested.** `internal/render/nena_test.go` (static: the script edits no guarded header, the History-Info exception cannot widen, the scanner
sees each form of edit) and `internal/render/nena_integration_test.go` with the probe scenarios in `test/siprobe/nena.go` (live: `nena-plain`, `nena-marked` and `nena-final-*`
compare every header line and every body; `nena-shape:*` covers the multipart shapes; mutations that drop, rewrite or alter a header, alter a part, or take the
epilogue handling out each make a test fail). Run with `make integration`.

## Not in this slice

DSCP marking, SIPREC, the alarms and CDR fields (separate items, see [ROADMAP.md](ROADMAP.md)). A `urn:service:sos` Request-URI is routed only with a `lost` section (see [LOST.md](LOST.md)); without one it is refused, as the Request-URI is not the SBC's own address.

## Preemption (per trunk, off by default)

A trunk with `"preemption": true` (it needs `max_calls` and the emergency class; [CONFIG.md](CONFIG.md)) lets an emergency call that finds the trunk at `max_calls` end a regular call to make room. Without it the emergency call is refused at the cap with the plain 503, as before.

- **Who may trigger it (strong and weak markers).** Only a **strong** marker lets an emergency call end another call: the service URN (`urn:service:sos`, with or without a sub-service), `Resource-Priority` with the namespace `esnet`, or a dialled emergency number from `emergency.numbers`. The **weak** markers are `Priority: emergency` and the `Resource-Priority` namespace `emergency`: a call known only by them keeps its emergency routing, its exemptions and the reserved capacity, but never ends another call. At the cap it is refused as without preemption (the plain `503 Service Unavailable`, counted in `cac_refused_emergency`; not the "Emergency Call Failed" answer, which is for a call that was allowed to preempt and found nothing). A call with a weak and a strong marker preempts (all `Resource-Priority` lines are read, up to three). The source rules above (who may mark) are unchanged.
- **Who may be ended:** regular calls to that trunk, in two tiers. The **ordinary tier** is every regular call; the newest call that rings goes first, then the newest answered one. The **last-resort tier** holds a call that bears a strong marker but comes from a source that may not mark (an allowed source, say): it gets no emergency treatment and no reserved capacity, but it is ended only when no ordinary call is left (ringing first, then answered, newest first), so a forged marker only delays an emergency call's preemption of other calls, and never blocks it. An emergency call from an eligible source is never registered in either tier, and the kill checks the dialog's own emergency flag once more. Ending a last-resort call is counted in `preempt_lastresort` (as well as in `preempt_early` or, for an answered call, `preempt_established`; counted once the CANCEL has succeeded, or once the BYE of an answered call is queued) and logged at WARNING, at most once a minute for a trunk, with the trunk's name and nothing taken from the request. Because a marker costs nothing to forge, keep `max_calls` below the carrier's channel limit and do not count on the last-resort tier for room.
- **When:** only when the emergency call is about to be relayed, the last step before the Record-Route and the relay. An INVITE that is refused earlier (a quiesced SBC, the license's call limit, a Call-ID of a call that is up (482), a TLS gate, a dialog that could not be made, the SDP and body checks (488), the media relay failing (503 Media Unavailable), a bad realm or a send socket that cannot be set: the gate is not run for a call the relay will refuse) ends no call, and a retransmission of the INVITE is absorbed by the call slot, so one INVITE ends at most one call. If nothing can be ended, the call's media session is freed, the 503 is sent, and the slot is freed last (a retransmission in between is still absorbed). Only a failure of the relay itself (`t_relay`) can still follow a call that was ended.
- **Order:** a call that rings before an answered one, and the newest first inside each. A ringing call is cancelled toward the trunk (CANCEL; the trunk's 487 reaches the caller). An answered call gets a BYE on both legs carrying `Reason: preemption ;cause=3 ;text="Generic Preemption"` (RFC 4411 section 5: the protocol is `preemption`, cause 3 is the generic one; cause 2 means a reserved resource was preempted, which a call limit is not). The text names nothing of the SBC. The CANCEL carries no Reason (the transaction module builds it and the script has no hook on it).
- **The emergency call goes on at once.** It never waits for the place: the count may exceed `max_calls` until the victim's dialog has ended. The BYE of an answered call is sent by a timer that runs ten times a second, so it is at most 100 ms behind the INVITE. **Set `max_calls` below the number of channels the carrier allows** on the trunk: the emergency call is relayed at once, and the carrier answers it with 503 if its own limit is already reached while the victim's BYE is on its way (a regular call would then have been ended and the emergency call still fail). Several emergency calls arriving together may end more regular calls than they need (each looks at a count that the earlier victims have not yet left).
- **Nothing to end** (only emergency calls, or none of the calls can be reached): the call's slot is freed and it gets `503 Emergency Call Failed` with `Retry-After: 1`, counted in `cac_refused_emergency` and `preempt_failed`, logged at CRITICAL (with the usual log budget).
- **Counters** (`stats` table): `preempt_unregistered` (a regular call left out of the list, see Limits), `preempt_early` (a ringing call cancelled), `preempt_established` (counted when the BYE of an answered call has been sent; a victim whose dialog could not be found is logged and not counted), `preempt_failed`. Alarms and CDR fields are separate items.
- **Limits:** the list is kept in shared memory per trunk (an entry expires with its call slot; a call whose Call-ID is over 255 bytes is not in the list). Choosing a victim reads the whole list of the trunk. Under HA the list and the dialogs are copied by DMQ, so the standby can preempt after a failover; the call counter that orders the list is not copied, so a node with no counter starts it from the highest number in the copied list, and a node whose counter is behind (a failback to a node that kept running) skips every number already in use (64 tries, then the call is left out of the list and logged). Both are tested by changing the counter on one node, not on a pair. Over TCP and TLS the script is the same; the live test runs over UDP.

## Trunks with several addresses

A trunk with alternates may spread calls over its addresses (`distribution`: round robin, weighted, random; [CONFIG.md](CONFIG.md)). An emergency call is never spread: it goes to the first address that is up, in the order written, whatever the distribution is, so a PSAP's preferred path keeps its emergency traffic. If that address refuses the call with 408 or 503, or does not answer, the call goes on to the next address that is up.

## Silent and open-line calls

A silent call, an answered call with no voice and no background noise, is not a dead call. NENA-STA-020.2-2026 (9-1-1 call processing) has the
call taker interrogate every silent call (TTY/TDD first, then text or real-time text where the agency has them) and leaves what follows to the
PSAP's own policy. The SBC therefore **never releases an emergency call because the media went quiet**. The signalling ends it (a BYE from
either side) or, at the last, the cap on its length (`timers.max_call_seconds`, 12 h by default).

**At the cap an emergency call is cut, like any other call, and its two ends are not told.** The SBC drops the dialog and the media session: the
audio stops, no BYE is sent, and a later request of either side is refused. A regular call gets a BYE on both legs. A call
to an emergency number, a call with an emergency marker and a PSAP's call back get none, because whether the SBC may end such a call at all is a
decision that is still open. Until then set `max_call_seconds` well above the longest incident (up to 48 h); the log has a warning for each such call.
On a pair only the active node acts at the cap. If no node is active at that moment, the call goes on, and the node that takes over acts at once.

The media relay cannot be given a timeout for one call, and it removes a call only when none of its streams has had a packet for its `timeout`
(its `silent-timeout` for streams on hold or inactive). Silence on both sides, a muted call taker with a caller whose phone sends nothing, or a
hold, is what the relay's own default of 60 s cut. The SBC renders both timeouts as the longest call it allows plus five minutes, so the relay
never drops the session of a call that is still up, and a hard `final-timeout` above anything a call can do bounds a session nothing released. A relay
on another host is configured where it runs: set the same values there (the packaged file keeps one hour).

Not built yet: an alarm after a period without media on an emergency call (a broken path, not a silent caller), and an optional inactivity
release for calls that are not emergency calls ([ROADMAP.md](ROADMAP.md)).
