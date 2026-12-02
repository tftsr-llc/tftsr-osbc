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
