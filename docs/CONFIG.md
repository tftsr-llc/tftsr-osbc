# Configuration reference (trunks, routes, timers)

The config engine renders `kamailio.cfg` from one JSON document. The renderer rejects anything it cannot prove safe.

## `trunks[]`

| Field | Meaning |
|---|---|
| `name` | Unique name (lower case, starts with a letter, up to 32 characters). |
| `host` | IP literal (rendered in RFC 5952 form) or hostname. Loopback, unspecified, multicast, v4-mapped, `localhost` and numeric last labels are refused. |
| `port` | Destination port. |
| `sources` | Up to 8 specific IPs (same family as the listener) the trunk's traffic may arrive from. In-dialog requests and late 2xx replies from other addresses are refused. **A hostname trunk without `sources` is pinned to the first address that answers, which is weaker; give every production trunk `sources`.** |
| `alternates` | Up to 7 backup addresses of the same trunk, `[{"host": "203.0.113.6", "port": 5060}, ...]`, tried in the order written after the primary (`host`, `port`). UDP or TCP only (a TLS trunk's certificate has to be checked per address, not built yet); `host` of the trunk and of every alternate must be an IP literal. Every 5 s the SBC sends each address an OPTIONS; two unanswered probes in a row mark an address down (new calls skip it), one answer brings it back. A call goes to the first address that is up; an address that answers a call with `408` or `503`, or not at all, hands the call to the next one (the same call: its slot and media session are kept, and the hang-up follows it to the address that answered). An alternate is always an accepted source of the trunk. Any answer to a probe (even a 404 or 405) shows the address is alive; only silence counts as a miss. An address that gives no reply at all within 3 s of the INVITE, or refuses with 408 or 503 before any provisional reply, hands the call on; a call that already rang, was cancelled, or was refused after a 180 is never sent to another address. An alternate is an accepted source of the trunk's traffic (and, for an emergency marker, of the trunk's emergency calls) like the trunk's own address; it must not be the SBC's own listener, and must be of the listener's address family. |
| `transport` | `udp`, `tcp` or `tls`. |
| `tls_context` | Required for a `tls` trunk: the name of a `tls_contexts[]` entry that verifies the trunk's certificate and supplies the client certificate the SBC presents. Not allowed on other transports. |
| `tls_server_name` | The server name sent to the trunk (SNI); default the trunk's `host`; none is sent for an IP address (RFC 6066). Compared without regard to case. Names ending in `.invalid` are reserved. The trunk's certificate must name it (see TLS below). |
| `media_security` | What the SBC offers this trunk for media. Left out: the offer passes as the caller sent it. `off`: plain RTP toward the trunk (an SRTP caller is decrypted). `required`: SRTP with SDES keys, only on a `tls` trunk; a plain caller is encrypted. See SRTP below. |

## `routes[]` (max 1000)

Each route maps a destination pattern to a trunk. Patterns are validated and escaped by the renderer.

## `timers`

| Field | Default | Bounds | Effect |
|---|---|---|---|
| `ring_seconds` | 300 | 30..3600 | Longest an INVITE may ring before the SBC answers 408 and frees the call slot. |
| `max_call_seconds` | 43200 | 3600..172800 | Hard cap on an answered call. TCP connections outlive it. |

The dialog timer starts at the 200 OK, not the ACK; a call whose ACK never arrives is ended after about 70 to 160 s (Kamailio sweeps every 90 s).

## `security` (source ACL and flood limits)

```json
"security": {
  "allowed_sources": ["198.51.100.0/24", "203.0.113.77"],
  "limits": {"unknown_invite_per_sec": 5, "trusted_invite_per_sec": 50, "global_invite_per_sec": 200,
             "ban_seconds": 60, "tcp_per_source": 64, "shared_memory_mb": 256}
}
```

- **Who may send an initial INVITE.** The trunks (a trunk is trusted by its IP address, or for a host name by the addresses the name resolves to, so a trunk needs no `sources` to call in) plus `allowed_sources`: an IP address, a CIDR of any width, or a host name (resolved by a timer process, see below). **How wide the list is, is the operator's decision**: `10.0.0.0/8` is accepted, and so is `0.0.0.0/0` (or `::/0`), which means anyone. Only malformed entries are refused: a CIDR must have its host bits clear (`10.1.2.3/8` is a typo), the unspecified address is valid only as `/0`, multicast and IPv4-mapped forms are not addresses a packet comes from, and an entry must match the listener's address family. At most 64 entries (a longer list no longer fits the parser's private memory). Anyone else gets `403 Forbidden`. **With no trunk and no entry, every initial INVITE is refused**: deny all unless a proxy set or an ACL is defined. Trusted sources are never banned and skip the unknown-source caps, so a wide range gives that to every address in it, including forged ones; the UI and CLI should say so when a range is wide or `/0`. The ACL is part of this configuration like everything else: the API, CLI and UI edit `security.allowed_sources`, and `config.Validate()` is what checks it.
- **Host names.** A trunk or allowed-source host name is resolved by `osbc-dns.sh`, a file generated next to `kamailio.cfg` (install it as `/etc/kamailio/osbc-dns.sh`; it needs `sh`, `getent`, `grep`, `cut`, `head`, `sort`, `awk`, `cat`, `xargs`, `timeout`, `logger` and `kamcmd`, all of which the image has: its build fails if one is missing, see `render.DNSScriptTools`). Kamailio runs it in a timer process, never on a packet: the first time a few seconds after start (retried every 2 s until at least one address was stored), then every 30 s. `getent` reads `/etc/hosts` and DNS and returns every address of every family; names are looked up 16 at a time, at most 64 addresses per name are taken and 4096 per run are stored (a run over the cap keeps every name\'s first addresses and drops each name\'s last, and says so), unspecified addresses are dropped, each lookup is cut off after 5 s (then killed), and a name that gave no address is named on Kamailio\'s standard error and in the system log (tag `osbc-dns`). If nothing resolves at start the 2 s retry stops after 30 tries and the 30 s refresh carries on (a name that first appears later waits for it, and a run with many dead names can take several minutes). **A name listed only in `/etc/hosts` is trusted here but Kamailio\'s own resolver (used to relay the call) does not read that file**, so put a trunk\'s name in DNS, or give the trunk an IP address. Stored addresses are renewed on each run and kept for an hour after the last one, so a DNS outage does not untrust a carrier, and an address removed from DNS (or a hostile zone's addresses) stays trusted for up to an hour. An address that was banned before its name resolved is released as soon as it is trusted. A name must not look like an IP address to a resolver (no all-digit or `0x...` last label).
- **Limits** (all optional; the defaults are the values above). Counters are per second, per source address, in fixed windows (a burst across a second boundary can briefly reach twice the limit).
  - A source that is not trusted and sends more than `unknown_invite_per_sec` initial requests in a second, or that many requests with a To tag that match no dialog or fail the dialog checks (counted before anything answers them), is **banned** for `ban_seconds` (10 to 600): its packets are dropped without an answer, which costs almost nothing. Its refused INVITEs (403) count toward the limit. A banned address is still served on a dialog it really belongs to, so the answering address of a hostname trunk cannot be cut off in the middle of a call; a banned address that only guesses a ringing call\'s Call-ID and From-tag is dropped without being counted again. At most 100 bans are created a second in all.
  - A trusted source is **never banned**. Only its INVITEs are counted (OPTIONS and CANCEL cost it nothing). Past `trusted_invite_per_sec` its INVITEs get `503` with `Retry-After: 1`, and so do INVITEs of all sources together past `global_invite_per_sec`; the global budget is spent only by INVITEs the per-source limit let through, so a source that floods cannot use up the others' share. A retransmission of an INVITE that was already admitted is not counted again, also while the media relay is still working on the first copy. Every 503 to a trusted source is logged (within the log limit below).
  - Memory bound: all unknown sources together may send 2000 initial requests a second and all trusted INVITEs together 20000 a second before the excess from unknown sources is dropped and no NEW per-source counter is created for trusted ones (a trusted source that already has one keeps its limit); counters live a few seconds. A packet never causes a name lookup, so a slow or dead resolver cannot delay calls; it only keeps new addresses from being learned.
  - `tcp_per_source` is Kamailio's `tcp_accept_iplimit`. It applies to every address, **trunks included**: the core has no exemption list. Keep it above the number of connections one gateway opens.
  - `shared_memory_mb` is written to `kamailio.sysconfig` (`SHM_MEMORY=`); install that file as `/etc/sysconfig/kamailio` so the service starts Kamailio with `-m`.
- **Log lines** an outsider can trigger on every request (a refused INVITE, a refused SDP, a ban, a 503) share a budget of 20 a second, and the refusals of trusted sources (a 503 to a PSAP) have a budget of their own; when a second left lines out, the first line of the next second says how many. Kamailio's own parser still logs one error per packet that lacks required headers; that is outside the script's control.
- **Limits of the design.** The source address of a UDP packet can be forged, also by an attacker who is not on the path: someone who spoofs a trunk's address can send INVITEs "from" it and use up its per-second limit and the global one (TLS, planned, addresses that). A ban is per address: many sources behind one NAT share it. A flood of unknown sources above the aggregate cap also silences legitimate unknown senders (for example a carrier's monitoring OPTIONS from an address not on any list).

## Installing the generated files (`osbc-render`)

```sh
osbc-render -config /etc/osbc/osbc.json -root /          # install
osbc-render -config osbc.json -root / -dry-run            # validate and list, write nothing
kamailio -c -f /etc/kamailio/kamailio.cfg && systemctl reload kamailio
```

- `-config` is a file or `-` (standard input), at most 1 MiB, one JSON object nested at most 16 deep. A field the model does not know (a typo such as `allowd_sources`), a key given twice (also in another case or spelling that `encoding/json` treats as the same name, such as `Allowed_Sources` or `allowed_ſources` with a long s: it would keep the last and silently drop the first) and a `null` document are errors, never ignored. `-root` is required, also with `-dry-run`: there is no default, so a mistyped call cannot write into `/etc` by accident.
- Nothing is written for an invalid configuration. The files go to `etc/kamailio/{kamailio.cfg,routes.cfg,osbc-egress.js,osbc-dns.sh}` and `etc/sysconfig/kamailio` (mode 0644 whatever the umask, owned by whoever ran the installer: root on the SBC; a file the service user owns is replaced even when its content matches), the same paths `kamailio.cfg` loads.
- **All or nothing.** Every new file is written under a temporary name first. Only then are the installed files replaced, `kamailio.cfg` last, each old file kept (hard link) until every file is in place; if a step fails the files already replaced are put back and the directories this run made are removed. Parent directories are fsynced afterwards. Temporary files (`.osbc-tmp-*`) older than an hour, left by a killed run, are removed on the next run. If a rollback cannot put an old file back, the error names the `.osbc-prev-*` copy that is kept: move it back over the destination (a later run refuses to start while such a copy exists that is not the installed file, so it cannot overwrite the only copy; delete it if you do not want it). **After an interrupted install (killed, power loss) run `osbc-render` again before reloading Kamailio**: a run killed between renames can leave new files beside an old `kamailio.cfg`, and the next run installs a consistent set. Run one installer at a time.
- **Paths.** A destination that is a symlink is replaced, never written through. Every directory below `-root` must be a real directory (not a symlink) owned by the user running the installer that group and others cannot write (the stock kamailio package makes `/etc/kamailio` owned by the service user; the OSBC image makes it root-owned, so the service user cannot rewrite its own configuration, and `osbc-render` refuses a layout where it can); missing ones are created as 0755. `-root` itself must not be writable by anyone untrusted (a staging directory another user can write to is not safe). `osbc-dns.sh` is removed when the configuration no longer has a host name (after the new `kamailio.cfg` is in place), and a directory where it should be is an error.
- It prints `installed <file>` for each file that changed, or `no change`. It does not test or reload Kamailio: run `kamailio -c` and reload afterwards. On a host with SELinux enforcing, check the labels of the installed files (`restorecon -Rv /etc/kamailio /etc/sysconfig/kamailio`). Exit status: 0 done, 1 invalid configuration or install failure, 2 bad usage.

## `emergency` (the emergency class, a paid feature)

Present only with the `nena` license. An INVITE with an emergency marker from an address written in the configuration is exempt from the per-source and global INVITE limits and has caps of its own (`max_invite_per_sec`, default 500, and `max_invite_per_source_per_sec`, default half of it). See [EMERGENCY.md](EMERGENCY.md) for the markers, who may mark, and the tests.

## `listen` TLS, `tls_contexts[]`

| Field | Meaning |
|---|---|
| `listen.tls_port`, `listen.tls_context` | The TLS listener and the context whose certificate it presents (both or neither). A TLS trunk needs the listener: Kamailio opens its outgoing connections from that socket. |
| `tls_contexts[].name` | Unique name (same rule as trunk names, up to 16 contexts). |
| `certificate_file`, `private_key_file` | The identity the SBC presents: PEM files directly in `/etc/osbc/tls`, with the extensions `.pem`, `.crt` (certificate) and `.key` (the private key, and only that). Both or neither. Paths only: key material is never part of the configuration, an export or an API response, and an unknown field is refused when the document is read. `osbc-render` refuses to install while the key file is missing, a symlink, owned by another user, accessible to others (mode `0640` or `0600` is fine), writable by its group, or group-readable by a group other than root's or `kamailio`, or while a directory on the way (`/etc`, `/etc/osbc`, `/etc/osbc/tls`) is a symlink, owned by another user or writable by group or others. |
| `ca_file` | The authorities that sign the peers' certificates (a trunk's, or the listener's clients'). A context used by a TLS trunk needs one: there is no fallback to the system's CA bundle. |
| `min_version` | `1.2` (default) or `1.3`. Older protocol versions are never offered. |
| `verify_client` | The listener's client-certificate policy: `off` (default), `optional` (a presented certificate must verify) or `required` (mutual TLS). Needs `ca_file`, and only on the context the listener uses. |

Put the files in `/etc/osbc/tls` (the image creates it, mode 0750, owner root, group `kamailio`). Every connection that falls through to a fallback profile has to present a verified certificate.

**The trunk certificate's name is checked.** Kamailio 6.1.5 verifies only the chain, so the generated script does the rest: every 2 s it sends each TLS trunk an OPTIONS over a connection set up like a call's (same profile and SNI), reads the certificate that connection verified, and lists the trunk as callable for 30 s only if a DNS name in it equals the trunk's name (the `tls_server_name`, else the `host`) or is the wildcard that replaces its first label (`*.carrier.example` names `sip.carrier.example`, not `a.sip.carrier.example`), compared without regard to case. The subject's common name counts only when the certificate has no DNS name at all. An IP trunk is matched on the certificate's IP addresses. Until the trunk is listed a call to it is refused with a 503, so the INVITE (caller number, location, media addresses) is never sent to a server that cannot prove it is that trunk; a trunk that never answers OPTIONS (any SIP answer will do, even a 4xx) is never called, and the first seconds after a start are refused too. The first INVITE's answer is checked again, so a connection replaced between the probe and the call ends the listing and the answer's media is refused. The probe cannot see which connection a later INVITE leaves on (a connection closed or reset after the probe is replaced by an unchecked one; only the answer check, after the INVITE, sees that), so the CA file still binds a trunk to its peer: give each trunk's context a `ca_file` that holds only that peer's authority (never a public bundle), and trunks of different peers may not share one (the validator refuses it). Every call the gate refuses is counted in the `stats` table (`tls_gate_refused`, and `tls_gate_refused_emergency` for one that carried an emergency marker), readable with `kamcmd htable.get stats <name>`.

## SRTP (`media_security`)

SDES puts the keys in the SDP, so `required` is valid only on a `tls` trunk. The SBC offers `RTP/SAVP` with one suite (`AES_CM_128_HMAC_SHA1_80`) and no DTLS. RTPEngine accepts a plain answer to such an offer, so the script judges the trunk's answer, and the trunk's own re-INVITEs and UPDATEs, line by line: every active stream must be `RTP/SAVP`, carry a key, name only that suite and no parameter that switches protection off. An answer that falls short gets the caller no media (the call is answered without media; see `docs/ROADMAP.md` for the plan to refuse it outright). The caller's own leg is not covered: SDES keys sent by a caller over UDP or TCP are readable on the wire.

## RTP

RTPEngine tears a call leg down after `timeout`/`silent-timeout` = 3600 s without media (`packaging/rtpengine/rtpengine.conf`). A lost BYE therefore holds its ports for up to an hour.

## Known limitations

- A body whose Content-Type is missing, unparseable (for example a comma inside a quoted parameter) or lists several types is treated as SDP and sent through the media relay; if RTPEngine cannot process it the message is refused rather than relayed.
- Any body that might carry an SDP goes through the media relay, whatever the spelling of its Content-Type or part headers. A body with several SDP parts is refused (488; in a reply the SDP is replaced by a media-less one), as is a Content-Encoding other than identity or a type RTPEngine cannot parse (503). Nested multiparts are not specially supported.
- Bodies are screened on their hex form for the signs of an SDP (`IN IP4`/`IN IP6`, a `v=0` line even after a CR, space or tab, a NUL byte). A body with two `v=0` lines, a base64 or quoted-printable part, or a non-identity Content-Encoding is refused (488). Free text in an emergency-data part that contains a standalone `v=0` line twice would be refused too. Whatever those screens decide, every SDP is verified after RTPEngine rewrote it: it may name only the addresses in `rtpengine.media_addresses` (which must match the `interface=` lines of `rtpengine.conf`) and `0.0.0.0`/`::`. Any other `IN IP4/IP6` (including a host name), an address-shaped value (a dotted quad of 1 to 3 digit octets, or an IPv6 literal) on an `a=`, `c=`, `o=` or `k=` line (`a=path`, `a=altc`, `a=x-...`; `a=fingerprint`, `a=rtcp` and ICE candidates are exempt), a NUL, and any MSRP stream are refused (488, or a media-less SDP in a reply). The rules that do not depend on the rewrite (MSRP, address-bearing attributes) run on the incoming body before the media relay is touched, so a refused re-INVITE does not move the relay's endpoint; only what the rewrite itself reveals (a leftover `IN IP4/IP6`, such as a hidden second part) is refused afterwards, and a re-INVITE refused that late leaves the relay holding that offer. The same checks also run on every body the screens judged not to be SDP (PIDF-LO, EmergencyCallData, INFO, BYE and OPTIONS bodies, and the bodies of replies of any class, 1xx to 9xx). No media relay rewrites such a body and nothing strips its ICE candidates, so one that contains an ICE candidate in a structural form (an `a=candidate:` or `a=remote-candidates:` line, anything shaped like the candidate grammar (`candidate:<foundation> <component> <transport> <priority> <address> <port> typ ...`) wherever it stands, a `"candidate":` key, a `<candidate>` element, a `candidate="..."` attribute, with any of the white space the script already recognises around the punctuation; the bare word in a civic address is fine) is refused (488 for a request; a reply's body is replaced). A BYE whose non-SDP body is refused goes on with the body replaced by a blank line, so the hang-up still reaches the other leg (a BYE that carries SDP, a body without a Content-Type, or a gzip body is still refused outright, 415 or 488, and the call then ends by its timers); an ACK is dropped and the trunk retransmits its 200 until it times out. A CANCEL that matches an INVITE transaction is relayed whatever body it carries, because tm never forwards that body (one sent inside a confirmed dialog matches none and is screened like any other request). **Accepted limits:** a candidate hidden by an encoding the script does not decode (JSON `\u` escapes, XML character references such as `&#97;`, quoted-printable soft breaks without a Content-Transfer-Encoding header; every `%xx`, `+` and the JSON escapes `\n`, `\r`, `\f`, `\t` are decoded, but only once: a double-encoded candidate (`%2563andidate`) is not recognised) is not recognised; a non-SDP body that mentions the word `candidate` more than 200 times is refused; a candidate whose fields are spread over more than about 500 bytes is not recognised outside an `a=candidate:` line. Ordinary text that looks like one of the structural forms is refused too (a JSON `"candidates":` key, a `<candidates/>` element, `"candidate": ...` in quoted prose, `Candidate = "..."`). The script reduces every run of white space to one character before it matches, so no pattern can backtrack on a padded body. The address checks read SDP-shaped lines (`x=...`), so an address in free text, JSON or XML of a non-SDP body (without a candidate) is relayed; only the sender owns that address, and application data is not media anchoring. **Text-to-911 over MSRP is therefore refused until an MSRP relay is added**: RTPEngine passes MSRP through with the sender's address, so there is no safe way to relay it today. An offer RTPEngine cannot parse (for example an FQDN in `c=`) leaves a port-less call object in RTPEngine until its timeout, because it can only be deleted by Call-ID, which would also delete a live call that reuses the Call-ID.
- A NUL byte anywhere in a body, a body with a line starting `v=0`, a base64 or quoted-printable part, or a repeated Content-Encoding header all mark the body as SDP; an INVITE with a binary attachment is therefore refused (503) and an INFO with one gets 415.
- A legitimate emergency call whose Content-Type is unparseable (for example a comma inside a quoted boundary) is refused with 503 rather than risk relaying raw media addresses. Look for `treated as SDP` warnings in the Kamailio log.
- TCP: at most 4096 connections and 64 per source address (the per-address limit also applies to configured trunks, so an upstream that opens one idle connection per call can be refused after 64); idle connections live as long as the call cap, so a flood from many addresses can still exhaust the table (source ACLs are a separate work package).

- A late 2xx from a forked branch is dropped; only the answer the SBC already relayed is replayed.
- Malformed messages the Kamailio parser rejects are dropped silently and logged as raw bytes.
- Hostname trunks without `sources` are weaker (see above).
- The test harness runs Kamailio as root; the packaged service runs as the `kamailio` user (see `osbc-render` above). Topology hiding, TLS/mTLS, dialog persistence and HA state sync are separate work packages.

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
