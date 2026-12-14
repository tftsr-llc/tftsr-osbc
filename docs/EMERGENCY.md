# Emergency class (paid feature `nena`)

The first slice of the 911 work. It is a licensed feature: it needs the `nena` entitlement ([LICENSING.md](LICENSING.md)). Without it the renderer refuses an `emergency` section (`render.ErrNotLicensed`; it is never dropped silently), and an emergency marker on a call is just a header: the call is handled like any other and counts against every limit.

## What it does

An initial INVITE that carries an emergency marker **and comes from an eligible address** is an *emergency call*:

- It is exempt from the per-source INVITE limit (`security.limits.trusted_invite_per_sec`) and the global limit (`global_invite_per_sec`), and spends neither counter, so a surge of emergency calls cannot starve normal calls and normal calls cannot starve emergency ones.
- It has caps of its own. `emergency.max_invite_per_sec` (default 500, 1 to 10000) bounds all emergency INVITEs together: the physical limit that keeps the exemption from being abused with a stolen trunk address. `emergency.max_invite_per_source_per_sec` (default half the cap, at least 1, never above the cap) bounds one source address, so a single eligible source cannot use up the cap of every other trunk. The per-source limit is counted first and is keyed by the configured entry that matched: an address, or an allowed range as a whole (so inside a range all addresses share one sub-limit, and a spoofer cannot create a counter per address). Above either, the INVITE gets `503` with `Retry-After: 1` and a critical log line. Everything that passes the flood stage counts, including a call that is refused later (an unrouted number, a request that fails the sanity checks): `emergency_admitted` means "passed the flood stage", not "was answered".
- It is never banned (trusted sources never are) and is logged at INFO when admitted. 
- The log has a budget of 20 lines a second for each of: admitted calls, ignored markers, and refusals (source limit and cap), so none can hide another. Refusals are logged at CRITICAL.
- Its dialog is flagged (`$dlg_var(emergency) = "1"`) so that preemption (below) and later work (CDR, recording, alarms) can see it.
- It is counted in the `stats` table (`emergency_admitted`, `emergency_refused_cap`), readable with `kamcmd htable.get stats <name>`. `emergency_admitted` counts calls that passed the emergency caps, not calls that connected: one that a TLS trunk's gate then refuses is also counted in `tls_gate_refused_emergency`.

It changes nothing else: the egress checks, the media policing, the ACL and the dialog checks apply to emergency calls exactly as to any other, and a marker never opens anything for a source that is not eligible.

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
| `Via`, `Record-Route`, `Route`, `Max-Forwards` | both | **no, the SBC's own** | A proxy adds its Via and Record-Route, consumes its Route and decrements Max-Forwards. This is what topology hiding would change (see below). |
| `Contact` | both | yes, **as sent** | Not rewritten: the far side sees the real Contact of the peer. (Part of the topology-hiding decision.) |

| Body | Direction | Preserved | Why and how it is tested |
|---|---|---|---|
| `multipart/mixed` with SDP, `application/pidf+xml`, `application/EmergencyCallData.ProviderInfo+xml`, `...DeviceInfo+xml`, `...SubscriberInfo+xml`, `...Comment+xml` | both | yes, every byte outside the SDP part | Part headers (`Content-ID`, `Content-Disposition`, `Content-Type`), part order, content (LF-only line ends, non-ASCII text, XML text that looks like an SDP line but does not start a line, a 20 KB PIDF-LO), the boundary (also quoted, with a space, `=` and `:`), preamble and epilogue. SDP first or last. In an INVITE, a re-INVITE and a 200. |
| the same, with the SDP in a nested multipart (`alternative`, `related`, `mixed` in `mixed`) | both | yes | M1, [ROADMAP.md](ROADMAP.md); see the nested-multipart tests. |
| a body that is not SDP at all (`multipart/mixed` of PIDF-LO and EmergencyCallData, or a PIDF-LO alone) in an INFO | both | yes, the whole body | Live: the INFO from the caller and from the trunk (a location update) arrive equal byte for byte. |
| the SDP part | both | **no, rewritten** | That is the point of the media relay: the SDP names the relay, not the peer. |

**What is refused on purpose (not preserved, and why).**
- A line of the shape of an SDP line that names an address, or an ICE candidate, *outside* the SDP part of a body (a PIDF-LO part or an epilogue with a
  line `c=IN IP4 192.0.2.77`, say): the INVITE is refused with 488, because nothing rewrites it and it would leak the peer's address past the relay. Ordinary
  location text (civic addresses, `sip:` URIs with an IP address, a `c=IN IP4 ...` that does not start a line) is not affected. A BYE with such a body goes on without the body.
  This holds for every shape of multipart, including a top-level `multipart/mixed` with no epilogue, which the relay reads itself: the parts beside the SDP part
  and the preamble are screened the same way (a `text/plain` part with `a=candidate:... pbx1.corp.internal ...` or an mDNS name is refused with 488, nothing reaches the
  trunk). The body that is about to be sent is checked again after the relay on its own: an ICE candidate left anywhere in it is refused, whatever the first screen did.
  A PIDF-LO or EmergencyCallData part with no such line still crosses byte for byte, and so does free text that only looks like an SDP line (`T=12:30:05 caller
  on floor 2.5`): beside an SDP the relay reads itself, only a candidate, an `IN IP4/IP6` line or a token that is an address is refused.
- A part of a multipart body whose header says its content is encoded (`Content-Transfer-Encoding` other than 7bit, 8bit or binary, also with the value folded onto
  the next line or between the name and the colon, with a comment or quotes around the value, repeated, or a `Content-Encoding` other than identity): nobody can read it
  for an address or a candidate, so the INVITE is refused with 488 rather than passed. The whole body is searched for such a header line, so it makes no difference
  how many parts there are or how deep the part is nested.
- **Planned, not done (owner decision 2026-12-10):** the screening of sibling lines moves from this blocklist of address forms to a fail-closed allowlist. The limits below describe the blocklist that runs today.
- Known limit: beside an SDP the relay reads itself, a sibling line that names an address as a decimal number (`x=167772161`) or in the two-group short form (`x=10.1`)
  is not refused, because it cannot be told from a phone number or from "floor 2.5". The dotted form, the three-group short form, the hexadecimal form
  (`0x0a000001`, `0xa000001`, `0xa.0.5`), the three-group form with a last group up to 65535, with any number of leading zeros (octal, as `inet_aton` reads
  them: `0012.0.5`), with or without a dot after it, IPv6, `IN IP4/IP6` lines and candidates are refused. Groups above 255 (before the last of three), and groups
  that are not numbers (`09`), are not an address, so a dotted phone number (`319.555.0101`) and a date (`12.09.2026`) cross.
  Hexadecimal numbers of any length over 6 digits, and an empty hexadecimal group (`10.0x.0.1`, which BSD and macOS read as 10.0.0.1), are refused.
- Known limits of the same rule, beside an SDP the relay reads itself: a host name in a plain sibling line (`pbx1.corp.internal`, `host.local`, `nas.lan`,
  `localhost`) is not refused (it is, inside a candidate); a four-group address with leading zeros that only older Java runtimes (before 8u331, 11.0.15, 17.0.3) read
  as decimal (`0192.168.1.1`, `0169.254.1.1`, `10.0.0.0009`) is not refused, as other readers take it as octal. The three-group rule accepts false positives on
  `x=` style sibling lines: `Version 2.4.138`, `Room 1.2.3`, `Mile marker 127.0.5` and dates like `01.02.03` are refused.
- A body of 32000 bytes or more, or an SDP in a method that is not an offer or an answer (INFO, BYE, OPTIONS: 415), or SDP the checks cannot read with
  certainty (an encoded part, two SDP parts, more than three levels of multipart, more than 16 parts): refused, the call or the request is not relayed.

**Limits of the guarantee (stated, not hidden).**
- A trunk's 200 that is sent again (the first copy was lost) is replayed from a copy the SBC keeps in shared memory for the life of the call. The trunk's
  `max_replay_body` sets how large an answer's body may be (default 32000 bytes, also the largest body accepted at all; 8192 at the least). A larger answer
  to a call's first INVITE is **refused**: the caller gets no media, its ACK ends the call, and `replay_too_large` is counted (`replay_too_large_emergency`,
  and the `emergency.refused` alarm, for an emergency call). The size is that of the body as relayed, after the media relay rewrote it. A larger answer to a
  re-INVITE is relayed and not kept, so that its retransmission carries no media. Lowering it saves shared memory and refuses calls whose
  answer is larger, emergency calls included, so lower it only for a trunk whose answers are known to be small.
- `SUBSCRIBE`, `NOTIFY`, `REFER` and `MESSAGE` are refused (405): location rebid by SUBSCRIBE and the i3 event packages are not carried yet (separate roadmap items).
- The SBC does not parse or validate the PIDF-LO or the EmergencyCallData documents, and does not check that a `cid:` in `Geolocation` or `Call-Info` names a part that exists.
- Live scenarios run over UDP; TCP and TLS use the same script and the same body checks, with the framing of the transport. Failover of a call to a second trunk
  address resends the same request (not covered by a live header comparison yet).

**Topology hiding is not part of this guarantee, and is an owner decision.** The SBC does not hide the addresses of one side from the other in `Via`,
`Record-Route` and `Contact` (the roadmap item and [AUDIOCODES-GAP-ANALYSIS.md](AUDIOCODES-GAP-ANALYSIS.md) section 5 give the cost: `topos` changes
the addressing model of the whole test probe; `topoh` needs a per-install key). Whichever is chosen must keep the first two tables as they are: header
passthrough wins over rewriting. Owner decision (2026-12-10): when topology hiding is built it hides internal addresses only (a rewrite of `Via`, `Record-Route` and `Contact`), not a full route-set encoding. It is planned and not implemented; until it is, nothing here changes.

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

The media relay cannot be given a timeout for one call, and it removes a call only when none of its streams has had a packet for its `timeout`
(its `silent-timeout` for streams on hold or inactive). Silence on both sides, a muted call taker with a caller whose phone sends nothing, or a
hold, is what the relay's own default of 60 s cut. The SBC renders both timeouts as the longest call it allows plus five minutes, so the relay
never drops the session of a call that is still up, and a hard `final-timeout` above anything a call can do bounds a session nothing released. A relay
on another host is configured where it runs: set the same values there (the packaged file keeps one hour).

Not built yet: an alarm after a period without media on an emergency call (a broken path, not a silent caller), and an optional inactivity
release for calls that are not emergency calls ([ROADMAP.md](ROADMAP.md)).
