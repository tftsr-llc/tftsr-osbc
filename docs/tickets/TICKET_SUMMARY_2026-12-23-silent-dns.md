# A name server that does not answer must not stop the SBC

## Description

A trunk may have a host name. The signalling service looked that name up itself, in the process that handled the call. When the name server did not answer, each such call held a process for ten seconds, and sixteen calls held them all: the SBC then answered nobody, calls to 911 and to trunks with an address included, for as long as calls for the name kept coming. Measured: 20 calls for a name, a silent server; `OPTIONS` and every other call waited 10 seconds, and the calls ended with 478.

The review of the first version found more: calls to 911 refused in the first moments of every start, a call that lost its trunk when the trunk's address changed, a clock that could delete an address for good, and helpers with no time limit in the only timer process. The owner decided that calls **from** the last known address of a carrier are taken for 24 hours while DNS is silent, with an alarm.

## Acceptance Criteria

- No process that handles a packet asks a name server, whatever name a trunk, a peer or a feed has.
- `OPTIONS` and a call to a trunk with an address are answered within a second while 20 calls go to a name nobody resolves.
- A trunk whose name resolved once is called at its last known address while DNS is silent, over a restart too, for 7 days.
- Calls from the last known address are taken for 24 hours while the name servers are silent, and for 1 hour when they answer that the name or the address is gone. A restart, a clock that is changed, or a resolver that hangs makes neither longer.
- No call is refused because the SBC has just started and has not looked a name up yet.
- A trunk whose name has no known address is passed over; with no other destination the caller gets 503 at once.
- A call that is up stays at the address it was sent to when the name moves.
- The Request-URI, the `To`, the TLS server name and the check of the certificate stay on the name.
- The operator sees which trunk or source is affected, until when its calls are taken, and what to do.

## Work Implemented

- **The program `osbc-dns`** (`cmd/osbc-dns`, `internal/hostdns`) replaces the generated shell script. It asks the name servers itself, because `getent` gives one and the same exit code for a name that does not exist and for a server that is silent. It reads `/etc/hosts` and `/etc/resolv.conf`, goes to TCP after a truncated answer, uses a random id and port, and checks each answer against its question. Each step has a time limit, and a run ends after 150 seconds whatever hangs.
- **The state per name, family and address**: answered, silent, gone or moved, with the time of the last good answer, in `/var/lib/osbc-dns/addresses.json`. The clock is the uptime of the host; the time of day counts only between two boots. An entry of the table of trusted addresses never gets more than an hour, so a resolver that hangs ends every trust within an hour. The 24 hours need an address that was seen for an hour.
- **The start**: the service reads the known addresses before the first packet, each name is published as soon as it resolves, and a name that was not looked up yet is told apart from one without an address. The caller over UDP gets no answer and repeats its INVITE (5 seconds at most, then 503); over TCP and TLS it gets 503 with `Retry-After: 1`. A call with another destination goes there.
- **Calls that are up** go to the address the call was sent to, also for the winner of a parallel rule. The probe of a TLS trunk goes to the same address.
- **The peers' own names**: a name in a later INVITE or UPDATE, or in its answer, is learned too, so the BYE the SBC makes finds its way. The names of the configuration are in a table from the start, and no peer can take one.
- Loopback, link-local, multicast, broadcast and unspecified addresses and the SBC's own are refused as answers of DNS.
- **Alarms**: `trunk.dns` and `source.dns`, `dns.trust_ending` (6 hours before), `dns.trust_ended`, `dns.stalled`. The texts give clock times.
- **Warning** `media_relay_by_name` for a media relay given by a host name.
- An instance of the template unit has a directory of its own. The package, the image and the check of the appliance have the program.
- Manuals: CONFIG, ALARMS, OPERATIONS (When DNS does not answer), MONITORING, CDR, CAPTURE, EMERGENCY, TESTING.

## Known limits

- A BYE that the SBC makes itself (the longest duration, a call that is ended by hand) to a trunk whose `Contact` has the trunk's own configured host name goes to the address the name has at that time, not to the address of the call.
- The call record shows the address a call to a trunk with a host name was sent to (`dst`), where it showed the name.
- A media relay given by a host name is still looked up by the signalling service. The check of the configuration warns of it.
- A forwarder that answers "does not exist" when its own upstream is down counts as an answer: calls from the carrier are refused after 1 hour. Enter `sources` for each carrier.

## Testing Needed

- Done: unit tests of each row of the owner's rule in a simulated outage (restarts, clock changes, silence after gone and after moved, a new address at hour 23), of the answers of a name server, of the alarms and of the configuration; tests on the real signalling service with a silent name server: a call at hour 23 and at hour 25, calls through a start, a name that moves in a call, a name a peer claims. The tests of the start, of the claimed name, of the moved name and of the later Contact fail when their part of the change is taken out.
- Measured with the shell script of the first version: 1,000 names nobody answers for took 77 seconds in the review, not the time given before. The program takes 16 seconds.
- Open: the whole integration suite on an image built from this change; the file and the alarms on an appliance, and a takeover of a pair in an outage; a TLS trunk of a real carrier by name.
