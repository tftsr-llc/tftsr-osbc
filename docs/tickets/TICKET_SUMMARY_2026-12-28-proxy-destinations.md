# Calls to elements of proxy sets (part 3 of 4)

## Description
A trunk can have its calls sent to elements of its proxy sets (`trunks[].send_to_proxy_sets`, default off), with the probing, failover and TLS check of
trunk alternates.

## Acceptance Criteria
- With the choice off, or no proxy sets, the rendered files are those of before.
- A destination is one address or host name, with one port and one SIP protocol (the trunk's); a commit refuses the choice with no such element.
- A destination obeys the trunk's limits and rules, and is the same trunk for call records, transfers, the SIP trace and i3 logging.
- A trunk with the choice never has fewer usable addresses than without it.
- On a UDP or TCP trunk with no alternates an emergency call tries the trunk's host first, as without the choice; elements are only its fallback.
- A change of an element does not end a call that is up.

## Work Implemented
- `config`: `send_to_proxy_sets`, `ProxyDestinations`, `WithDestinations`, the refusals.
- `render`: the elements in the trunk's dispatcher set; the trunk's own address once more, unprobed, on a UDP or TCP trunk with no alternates; host names
  looked up by `osbc-dns`, out of service until a probe was answered, sent to by address; TLS entries of host names found from the answer's address.
- The answering address is kept for the call, so that taking an element out does not refuse the far side.
- A commit warns (`proxy_media_closed`) where an element's audio is not let in by the closed media rules.
- SNMP address status and `net sip-check trunk` include the destinations.
- Docs: CONFIG.md, ROADMAP.md, field help.

## Testing Needed
- `make integration`, not run: `internal/render/destinations_integration_test.go` has never been run. It holds `kamailio -c`, failover to an element, a trunk
  that answers no OPTIONS (scenario `last-resort`), an emergency call to a silent trunk that moves to the element (`last-resort-911`), and the TLS certificate
  gate with a host-name element (`tls-alt`).
- The late reply is proven only by render tests.
- Not covered by any live test: a UDP or TCP host-name element, taking an element out while calls are up, a configuration change with calls up.

## Security review
A second review found three faults; all are fixed, each with a test that failed first:
- High: on a TLS trunk the address of a host-name element was put in place of its name before the certificate gate looked it up, so a healthy element was
  skipped (503 where nothing followed it, on a 911 call too).
- Medium: a UDP or TCP trunk with no alternates whose host ignores OPTIONS could lose its emergency calls to an element that answers OPTIONS and refuses
  calls. Emergency calls now try the host first. Ordinary calls still follow the probes (CONFIG.md says so).
- Low: the documented order was wrong for `round_robin` and `random`.
Also fixed: a late reply from an address a call had left could become the address the call accepts. A move to the next destination of a routing rule or
of LoST has the same gap without this feature; it is not changed here.
An earlier review by the author found that the TLS entry of a host-name destination was chosen by address without the port (fixed). By design: the address
that answered is accepted for that one call from any port and transport; a destination's certificate must name the trunk's `tls_server_name`.

## Limits
- After the last element fails, a UDP or TCP trunk with no alternates tries its own address once more only if it was not the first one tried.
- An ordinary call that an element refuses with anything but 408 or 503 does not reach a host that answers no OPTIONS.
- An emergency call leaves a host that says nothing for 3 s when an element is up, and the element's refusal is then final.
- In the seconds before probes mark a dead address down, a rule's next destination is reached later than without the choice: each silent address costs
  up to 3 s. The same is true of alternates.
- A host name with no address of the trunk's family cannot be reached, as for a trunk host name.
