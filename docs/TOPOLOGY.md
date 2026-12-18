# Topology hiding

The SBC can keep the addresses of the network behind it from the far side of a call: a caller that sits behind a proxy of its own never shows the
address of that proxy or of its own phone to the trunk, and the trunk never shows the addresses of the proxies in front of it to the caller. It is
off until the `topology_hiding` section is in the configuration (owner decision of 2026-12-10: it hides **internal addresses only**, by rewriting
three headers; it is not a back-to-back user agent and does not encode the route set).

```json
"topology_hiding": {}
```

```json
"topology_hiding": { "mask_address": "192.0.2.12" }
```

## What it changes, and what it does not

| Header | On the way out | What the far side sees |
|---|---|---|
| `Via` (the lines the sender and its proxies wrote) | masked | the SBC's own `Via`, then lines with the SBC's address and an encoded `branch` |
| `Record-Route` (the lines of the sender's side) | masked | the SBC's own line, then a line with the SBC's address and an encoded `line=` parameter |
| `Contact` | masked | `sip:<SBC address>;line=<encoded>` |

The real values are in the encoded parameters. When the answer or the next request of the dialog comes back, the SBC reads them back, so each side
gets **its own** `Via` and `Record-Route` lines back in the answers, and a request of the dialog (the ACK, a re-INVITE, an INFO, the BYE) reaches the
other side with the real Request-URI. Nothing is kept in memory for this, so a call that moves to the other node of a pair goes on.

## How strong it is: obfuscation, not encryption

Read this before you rely on it. The module (`topoh`) encodes the addresses with a fixed substitution of the characters of base 64, which the key only
shuffles: the same address gives the same text in every message and every call, and nothing authenticates it. That keeps a person who reads a trace from
seeing an address, and keeps the addresses out of the ordinary logs and captures of the far side. It does **not** hold against someone who collects the
masked values of a few calls and works on them: the start of every value is known text (`SIP/2.0/UDP `, `sip:`, `z9hG4bK`), which gives much of the
substitution away, and the rest follows from the fact that an address is digits and dots. Two more things the far side can see without decoding anything:
the same phone has the same masked `Contact` on every call (the calls of one device can be linked), and the number of masked `Via` lines shows how many
hops are behind the SBC.

Stronger hiding needs the SBC to keep the real headers and send an opaque token (Kamailio's `topos`, which stores them, in the shared database of a pair).
That is a different design (state per call, and the addressing model of the probes); it is not built, and it is an owner decision whether it ever is. What
is built is the owner's decision of 2026-12-10, a rewrite of three headers.

What is **not** changed, on purpose:

- every header and part of the NENA preservation guarantee (`Call-Info`, `Geolocation`, `Geolocation-Routing`, `P-Asserted-Identity`, `History-Info`,
  `Resource-Priority`, `Priority`, every part of a multipart body): they cross byte for byte as before ([EMERGENCY.md](EMERGENCY.md)). `Contact` was
  never in that list.
- the `Call-ID`. The script, the media relay, the logs, the i3 logging service and the recordings find a call by it. A `Call-ID` that holds an internal
  address (`abc@10.1.2.3`) shows it: the phone chose it, and the SBC does not change it.
- the `From`, `To`, `P-Asserted-Identity` and the Request-URI of the first request: the numbers and the domains of the call are the call.
- the media: the relay already writes its own address in the SDP.

A `Record-Route` on a request **inside** a dialog is dropped by the SBC when it relays it: the module masks the lines of the request that makes the
dialog, and such a line changes no route set (RFC 3261, 12.2), so it would only show a proxy's address.

## The mask address

The masked headers carry one address: `mask_address`, which has to be one of the addresses the SBC listens on (`listen.address` or one of
`listen.addresses`) and is the first of them when it is left out. A request of the dialog does not go to it. It goes to the SBC's own `Record-Route`
line, which carries the address of the link the call came in on. With listeners on several links the `Contact` of every call still names the one
mask address; a far side that sends a request of the dialog straight to the `Contact` and ignores its route set would use it, and one on another link
may not reach it. Choose the address that every far side can reach, or do not hide the topology of a call that goes between networks that cannot.

## The key

The encoding is shuffled by a key, which is never in the main script and never in the configuration (it keeps the shuffle from being the same on every SBC;
it does not make the encoding secret, see above):

- **A single SBC** makes a random key of 256 bits the first time it is needed and keeps it in `/var/lib/osbc-apply/topology.key` (mode 0600, the
  directory 0700, root's), so that a restart or a new configuration does not strand a call in progress. A file that is damaged, or is a link, is replaced
  by a new key and the journal says so.
- **A pair** derives the key from the password of the session database that both nodes have from the key of the pair (an HMAC with a label of its
  own: the key is not that password and not a key in use elsewhere). Both nodes read each other's headers and nothing is kept on disk. Replacing the
  key of the pair changes it, and the calls in progress at that moment cannot be read back.
- The key is in `/etc/kamailio/topology-secret.cfg` (mode 0640, group `kamailio`), which the main script includes.

A configuration that hides the topology is **never** rendered without a good key: a privacy feature that switched itself off would leave the
addresses on the wire. The apply is refused and says so.

## Limits to know

- One mask address, as above. An IPv6 address is written in brackets in the script (the module reads its own setting as a URI and refuses it without them,
  and `kamailio -c` does not notice).
- A trunk that passes redirects on (`redirects: "pass"`) is refused with the section: the `Contact` of a redirect is masked, and a new call to it is not a
  request of a dialog, so nothing reads it back. Redirects stay blocked, as they are by default.
- A `Contact` that is more than one (a second line, or a list in one line) in an answer or in a request of a dialog is cut to the first address before it is
  masked, since the module masks only the first. (The first INVITE with more than one is refused with 400, as without the section.)
- A masked value that does not decode (one made up, or in a request of a call that was set up under another key) is sent on to nobody: the live test
  sends such a Request-URI and such a route line, and neither the trunk nor an address named beside them receives anything, while the call's own BYE
  over its real route set still ends it. A call that is up when the key changes is therefore not able to go on with its later requests. The key
  changes only when the session password of a pair changes or `topology.key` of a single node is removed. (A real change of key was not run live.)
- The `Call-ID` is not masked (above).
- What the module does not touch stays as it is: addresses in other headers (`Warning`, `Server` and `User-Agent`, `P-Charging-Vector`, `Diversion`,
  `History-Info`, `Error-Info`) and in the bodies other than the SDP. `History-Info` and the rest of the NENA headers are not changed on purpose.
- A `Via` of a **reply** that the SBC itself makes (a refusal of a request it does not relay) is the sender's own, as always.
- Turning the section on or off restarts the signalling service like any change of the script: calls in progress are dropped.

## How it is tested

The call in `test/siprobe/topology.go` has a caller behind a proxy of its own (a second `Via`, a `Record-Route`, a `Contact` with internal addresses)
and a trunk behind a proxy of its own. It checks, against the real Kamailio and relay, that the trunk sees none of the caller's network and the caller
none of the trunk's, that the caller gets its own `Via` lines and its own `Record-Route` back, and that the ACK, a re-INVITE and the trunk's BYE reach
the other side with the real Request-URI. The same call without the section shows the addresses, so the checks are not blind. The NENA scenarios (every
header and multipart shape, the retransmitted 200) run with the topology hidden and hold, and a verification run (`OSBC_IT_TOPOLOGY=1`) hides the
topology in every test of the suite.
