# Topology hiding

The SBC can keep the addresses of the network behind it from the far side of a call: a caller that sits behind a proxy of its own never shows the
address of that proxy or of its own phone to the trunk, and the trunk never shows the addresses of the proxies in front of it to the caller. It is
off until the `topology_hiding` section is in the configuration. It hides **internal addresses** (owner decision of 2026-12-10): the `Via`,
`Record-Route` and `Contact` headers. It is not a back-to-back user agent. Security comes first here (owner decision of 2026-12-18), so nothing the far side
holds is made from an address by a function: the real values are kept by the SBC and never sent.

```json
"topology_hiding": {}
```

```json
"topology_hiding": { "mask_address": "192.0.2.12" }
```

## What the far side gets

| Header | What the far side sees | Where the real value is |
|---|---|---|
| `Contact` | `sip:<SBC address>:<port>` (and `;transport=tcp` or `tls` on those transports), the same for every call: nothing in it comes from the real one | in the table `topo` of the SBC, by Call-ID and tag |
| `Via` (the lines the sender and its proxies wrote) | the SBC's own line only | in the transaction of the SBC; the answer gets the sender's own lines back |
| `Record-Route` (the lines of the sender's side) | the SBC's own line only | in the transaction; the answer to the first INVITE gets the SBC's line, then the sender's own lines |

There is no encoding to read, break or compare: two calls of one phone give the far side the same `Contact` (the SBC's address) and nothing that
tells them apart, and a far side that collects what it is given learns nothing about the real addresses however many calls it collects.

A request of the dialog (the ACK, a re-INVITE, an INFO, the BYE) comes to the SBC with the SBC's address as its Request-URI. The SBC finds the
other party by the Call-ID and the tag of the request, puts the `Contact` that party gave as the Request-URI, and sends it on to the peer of the dialog
(the address the dialog was set up with: a Route set or a Request-URI the sender wrote never decides where a request goes). Only a request that sets
the target of the dialog (INVITE, UPDATE) and its answer give a new `Contact`; an INFO, an ACK or a BYE cannot change where the dialog's requests go.

**A pair.** The table `topo` is copied to the other node with the calls (the same replication, over the HA link), so a call that moves to the
other node goes on with its requests reaching each side at its real address. The copy has the delay of the replication (a fraction of a second): a
request that arrives on the other node before the copy does is relayed with the SBC's own address as its Request-URI, which a trunk that follows the
dialog by Call-ID and tags answers as always; the call is not lost.

**A restart of the signalling service** keeps the contacts with the calls ([KEEP-CALLS.md](KEEP-CALLS.md)).

What is **not** changed, on purpose:

- every header and part of the NENA preservation guarantee (`Call-Info`, `Geolocation`, `Geolocation-Routing`, `P-Asserted-Identity`, `History-Info`,
  `Resource-Priority`, `Priority`, every part of a multipart body): they cross byte for byte as before ([EMERGENCY.md](EMERGENCY.md)). `Contact` was
  never in that list.
- the `Call-ID`. The script, the media relay, the logs, the i3 logging service and the recordings find a call by it. A `Call-ID` that holds an internal
  address (`abc@10.1.2.3`) shows it: the phone chose it, and the SBC does not change it.
- the `From`, `To`, `P-Asserted-Identity` and the Request-URI of the first request: the numbers and the domains of the call are the call.
- the media: the relay already writes its own address in the SDP.

## The mask address

The `Contact` carries one address: `mask_address`, which has to be one of the addresses the SBC listens on (`listen.address` or one of
`listen.addresses`) and is the first of them when it is left out, with the port of the transport the message goes out on. A request of the dialog
does not depend on it: it goes to the SBC's own `Record-Route` line, which carries the address of the link the call came in on. With listeners on
several links the `Contact` of every call still names the one mask address; a far side that sends a request of the dialog straight to the
`Contact` and ignores its route set would use it, and one on another link may not reach it. Choose the address that every far side can reach, or do
not hide the topology of a call that goes between networks that cannot.

## Limits to know

- One mask address, as above: both sides are given the same one.
- A trunk that passes redirects on (`redirects: "pass"`) is refused with the section: the `Contact` of a redirect is replaced by the SBC's address, and a
  new call to it is not a request of a dialog, so nothing could put the real one back. Redirects stay blocked, as they are by default.
- A `Contact` that is more than one (a second line, or a list in one line) is replaced by the one address of the SBC; the first of the real ones is the
  one kept.
- A request of a call that carries made-up values (a Request-URI and a route line that name other addresses, a victim named beside them) is not followed:
  nothing reaches the address named, the request that is relayed goes to the peer of the dialog at the address that peer gave, and the call's own BYE
  ends the call. (The live test sends such requests.)
- A call is held in a table of the SBC (the contacts), in memory. It does not survive a restart of a single SBC; a pair copies the table to the other node over
  DMQ, as it does the calls. A request of the dialog whose contact is no longer in the table is not given a real Request-URI: it stays the SBC's own address
  and reaches nobody. The entries expire a little after the dialog ends; an answer that never comes or a call that is never confirmed is held for a short time
  only, and a dialog keeps at most eight early ones.
- Only the SBC's own `Record-Route` lines are told from the sender's by their address: a line of the sender that carries one of the SBC's own addresses, or a
  quoted comma inside a line, is not split correctly. The SBC's lines are the ones that name the addresses it listens on.
- A request that goes out of a second interface of a pair or an interface of its own is given the `Record-Route` of both interfaces by the double
  Record-Route; the address of the second one is the SBC's own and still shows to the far side.
- A name in quotes in a `Record-Route` line of the caller's request is left out (it may hold a comma, by which the lines are told apart): the caller gets its line back without the name.
- The proxies a side asked to be on the route of the dialog (its `Record-Route` lines) are left out of what the other side is given, and the SBC puts them on the
  requests it relays as a `Route`, and keeps them for the requests it ends the call with. The trunk is given a line of the SBC's own address in the place of each
  `Record-Route` line of the caller's request (marked `topod`), because the dialog module counts on getting them back; the caller is not given them.
- In a call that goes to several trunks at once, a request of an early dialog (a PRACK or an UPDATE) is sent to the first trunk until one has answered, and an
  UPDATE or PRACK that names the early dialog of another trunk is given that trunk's `Contact` in the Request-URI. Calls to the 911 trunks are serial, so
  this is for the other kinds of calls only.
- The transport named in the `Contact` is the one of the first trunk the call went to; a call that fails over to a trunk on another transport keeps it.
- The late copy of an answer is sent to the address the request came from, with the transport it came in on: what the caller wrote as `received`, `rport` or
  transport in its `Via` is not followed.
- The `Call-ID` is not changed (above).
- What the SBC does not touch stays as it is: addresses in other headers (`Warning`, `Server` and `User-Agent`, `P-Charging-Vector`, `Diversion`,
  `History-Info`, `Error-Info`, `P-Asserted-Identity`, `Remote-Party-ID`, `Path`, `Reply-To`, `Alert-Info`, `Reason`) and in the bodies other than the SDP. `History-Info` and the rest of the NENA headers are not changed on purpose.
- A `Via` of a **reply** that the SBC itself makes (a refusal of a request it does not relay) is the sender's own, as always.
- Turning the section on or off restarts the signalling service like any change of the script. Calls that are up go on; a call that began with hiding and goes on without it is described in [KEEP-CALLS.md](KEEP-CALLS.md).

## How it is tested

The call in `test/siprobe/topology.go` has a caller behind a proxy of its own (a second `Via`, a `Record-Route`, a `Contact` with internal addresses)
and a trunk behind a proxy of its own. It checks, against the real Kamailio and relay, that the trunk sees none of the caller's network and the caller
none of the trunk's, that the `Contact` each side is given is the SBC's address and nothing else, that the caller gets its own `Via` lines and its own
`Record-Route` back (also in a copy of the 200 that the trunk repeats), and that the ACK, a re-INVITE and the trunk's BYE reach the other side with the
real Request-URI. The same call without the section shows the addresses, so the checks are not blind, and a script with the hiding taken out is noticed.
The NENA scenarios (every header and multipart shape, the retransmitted 200) run with the topology hidden and hold; requests with made-up addresses
reach nobody; a pair holds the contacts of a call on both nodes; and a verification run (`OSBC_IT_TOPOLOGY=1`) hides the topology in every test of the
suite.
