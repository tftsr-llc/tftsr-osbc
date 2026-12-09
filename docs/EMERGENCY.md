# Emergency class (paid feature `nena`)

The first slice of the 911 work. It is a licensed feature: it needs the `nena` entitlement ([LICENSING.md](LICENSING.md)). Without it the renderer refuses an `emergency` section (`render.ErrNotLicensed`; it is never dropped silently), and an emergency marker on a call is just a header: the call is handled like any other and counts against every limit.

## What it does

An initial INVITE that carries an emergency marker **and comes from an eligible address** is an *emergency call*:

- It is exempt from the per-source INVITE limit (`security.limits.trusted_invite_per_sec`) and the global limit (`global_invite_per_sec`), and spends neither counter, so a surge of emergency calls cannot starve normal calls and normal calls cannot starve emergency ones.
- It has caps of its own. `emergency.max_invite_per_sec` (default 500, 1 to 10000) bounds all emergency INVITEs together: the physical limit that keeps the exemption from being abused with a stolen trunk address. `emergency.max_invite_per_source_per_sec` (default half the cap, at least 1, never above the cap) bounds one source address, so a single eligible source cannot use up the cap of every other trunk. The per-source limit is counted first and is keyed by the configured entry that matched: an address, or an allowed range as a whole (so inside a range all addresses share one sub-limit, and a spoofer cannot create a counter per address). Above either, the INVITE gets `503` with `Retry-After: 1` and a critical log line. Everything that passes the flood stage counts, including a call that is refused later (an unrouted number, a request that fails the sanity checks): `emergency_admitted` means "passed the flood stage", not "was answered".
- It is never banned (trusted sources never are) and is logged at INFO when admitted. 
- The log has a budget of 20 lines a second for each of: admitted calls, ignored markers, and refusals (source limit and cap), so none can hide another. Refusals are logged at CRITICAL.
- Its dialog is flagged (`$dlg_var(emergency) = "1"`) so later work (preemption, CDR, recording, alarms) can see it.
- It is counted in the `stats` table (`emergency_admitted`, `emergency_refused_cap`), readable with `kamcmd htable.get stats <name>`. `emergency_admitted` counts calls that passed the emergency caps, not calls that connected: one that a TLS trunk's gate then refuses is also counted in `tls_gate_refused_emergency`.

It changes nothing else: the egress checks, the media policing, the ACL and the dialog checks apply to emergency calls exactly as to any other, and a marker never opens anything for a source that is not eligible.

## Markers (initial INVITE only; any one is enough; case-insensitive)

1. The Request-URI is `urn:service:sos` or `urn:service:sos.<sub>` (RFC 5031), with nothing before it, and a `;` parameter or the end after it. `urn:service:sosx`, `xurn:service:sos` and `sip:urn:service:sos@host` are not markers.
2. A `Resource-Priority` header (up to three header lines are read) whose whole value is a comma list of `namespace.priority` values (RFC 4412) with the namespace `esnet` or `emergency`, for example `esnet.1` or `wps.1, esnet.2`. A value with parameters or quotes is not a valid list and is not a marker.
3. `Priority: emergency` (RFC 3261, surrounding space allowed; up to three header lines are read).
4. The Request-URI is a `sip:`, `sips:` or `tel:` URI whose user part is one of `emergency.numbers` (for example `911`), alone or followed by user parameters (`sip:911;phone-context=+1@host`, `tel:911`). The match is exact: `9111`, `+911` and `sip:911` (a host name) are not markers. The match is on the text of the Request-URI, never through Kamailio's parsed user variable, so a Request-URI it cannot parse cannot make it log an error per number.

A marker in a display name, a `Subject` header, a header parameter or the body is not a marker.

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
- A trunk's 200 that is sent again (the first copy was lost) is replayed from a copy the SBC keeps in shared memory, up to **8192 bytes** of body per call.
  Over that, the second copy carries a media-less SDP and none of the parts. The first 200 and the caller's ACK are what matter; this only shows when the
  first 200 never arrived. Pinned by a test; raising the limit costs shared memory per call (an owner decision if the NG911 answers grow).
- `SUBSCRIBE`, `NOTIFY`, `REFER` and `MESSAGE` are refused (405): location rebid by SUBSCRIBE and the i3 event packages are not carried yet (separate roadmap items).
- The SBC does not parse or validate the PIDF-LO or the EmergencyCallData documents, and does not check that a `cid:` in `Geolocation` or `Call-Info` names a part that exists.
- Live scenarios run over UDP; TCP and TLS use the same script and the same body checks, with the framing of the transport. Failover of a call to a second trunk
  address resends the same request (not covered by a live header comparison yet).

**Topology hiding is not part of this guarantee, and is an owner decision.** The SBC does not hide the addresses of one side from the other in `Via`,
`Record-Route` and `Contact` (the roadmap item and [AUDIOCODES-GAP-ANALYSIS.md](AUDIOCODES-GAP-ANALYSIS.md) section 5 give the cost: `topos` changes
the addressing model of the whole test probe; `topoh` needs a per-install key). Whichever is chosen must keep the first two tables as they are: header
passthrough wins over rewriting. Until the decision is made nothing here changes.

**How it is tested.** `internal/render/nena_test.go` (static: the script edits no guarded header, the History-Info exception cannot widen, the scanner
sees each form of edit) and `internal/render/nena_integration_test.go` with the probe scenarios in `test/siprobe/nena.go` (live: `nena-plain`, `nena-marked` and `nena-final-*`
compare every header line and every body; `nena-shape:*` covers the multipart shapes; mutations that drop, rewrite or alter a header, alter a part, or take the
epilogue handling out each make a test fail). Run with `make integration`.

## Not in this slice

Preemption, reserved CAC capacity, DSCP marking, LoST routing, SIPREC, the alarms and CDR fields (separate items, see [ROADMAP.md](ROADMAP.md)). A `urn:service:sos` Request-URI is detected as a marker, but the call's routing still needs a route for it (the relay refuses a Request-URI that is not the SBC's own address); that belongs to the routing work.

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
