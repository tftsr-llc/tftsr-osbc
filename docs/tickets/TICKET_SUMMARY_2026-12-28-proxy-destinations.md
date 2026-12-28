# Calls to elements of proxy sets (part 3 of 4)

## Description
A trunk can have its calls sent to elements of its proxy sets (`trunks[].send_to_proxy_sets`, default off), with the probing, failover and TLS check of
trunk alternates.

## Acceptance Criteria
- With the choice off, or no proxy sets, the rendered files are those of before.
- A destination is one address or host name, with one port and one SIP protocol (the trunk's); a commit refuses the choice with no such element.
- A destination obeys the trunk's limits and rules, and is the same trunk for call records, transfers, the SIP trace and i3 logging.
- A trunk with the choice never has fewer usable addresses than without it.
- A change of an element does not end a call that is up.

## Work Implemented
- `config`: `send_to_proxy_sets`, `ProxyDestinations`, `WithDestinations`, the refusals.
- `render`: the elements in the trunk's dispatcher set; the trunk's own address once more, unprobed, on a UDP or TCP trunk with no alternates; host names
  looked up by `osbc-dns`, out of service until a probe was answered, sent to by address; TLS entries of host names found from the answer's address.
- The answering address is kept for the call, so that taking an element out does not refuse the far side.
- SNMP address status and `net sip-check trunk` include the destinations.
- Docs: CONFIG.md, ROADMAP.md, field help.

## Testing Needed
- `make integration`, not run: `internal/render/destinations_integration_test.go` (`kamailio -c`, failover to an element, a trunk that answers no OPTIONS) has
  never been run. The probe has a new scenario `last-resort`.
- Not covered by any live test: a host-name element (the dispatcher with an unresolved entry, and sending by address), a TLS element, taking an element out
  while calls are up, a configuration change with calls up.

## Security review
Reviewed by the author only (no second reviewer ran). One fault found and fixed with a test: the TLS entry of a host-name destination was chosen by address
without the port. Left, by design: the address that answered is accepted for that one call from any port and transport; a destination's certificate must name
the trunk's `tls_server_name`. A second review is needed.

## Limits
- After the last element fails, a UDP or TCP trunk with no alternates tries its own address once more only if it was not the first one tried.
- In the seconds before probes mark a dead address down, a rule's next destination is reached later than without the choice: each silent address costs
  up to 3 s. The same is true of alternates.
- A host name with no address of the trunk's family cannot be reached, as for a trunk host name.
