# A name server that does not answer must not stop the SBC

## Description

A trunk may have a host name. The signalling service looked that name up itself, in the process that handled the call. When the name server did not answer, each such call held a process for ten seconds, and sixteen calls held them all: the SBC then answered nobody, calls to 911 and to trunks with an address included, for as long as calls for the name kept coming. Measured: 20 calls for a name, a silent server; `OPTIONS` and every other call waited 10 seconds, and the calls ended with 478.

The review of the first version found more: calls to 911 refused in the first moments of every start, a call that lost its trunk when the trunk's address changed, a clock that could delete an address for good, and helpers with no time limit in the only timer process. The owner decided that calls **from** the last known address of a carrier are taken for 24 hours while DNS is silent, with an alarm. For a name that got another address within the hour before the outage the owner decided: calls **to** it go to the new address first, then to the old one, until DNS answers again.

## Acceptance Criteria

- No process that handles a packet asks a name server, whatever name a trunk, a peer or a feed has.
- `OPTIONS` and a call to a trunk with an address are answered within a second while 20 calls go to a name nobody resolves.
- A trunk whose name resolved once is called at its last known address while DNS is silent, over a restart too, for 7 days.
- Calls from the last known address are taken for 24 hours while the name servers are silent, and for 1 hour when they answer that the address is gone, or have answered for 5 minutes that the name is. A restart, a clock that is changed, or a resolver that hangs makes neither longer.
- No call is refused because the SBC has just started and has not looked a name up yet.
- A trunk whose name has no known address is passed over; with no other destination the caller gets 503 at once.
- A call that is up stays at the address it was sent to when the name moves.
- When a name moved within the hour before DNS fell silent, a call that the new address does not take (408, 503, no answer, no connection) goes to the old one in the same call, before any other destination. A call to 911 goes there after every refusal but 486, 600 (busy) and 487 (cancelled). A call that rang, or whose caller hung up, does not. It counts once, its record and its BYE have the address that took it, and the TLS check holds for both.
- The `Route` of a call to 911 that is routed by location names the trunk by its host name.
- A disk that cannot be written, a damaged entry of the state or a name taken out by mistake ends no trust and loses no address.
- The Request-URI, the `To`, the TLS server name and the check of the certificate stay on the name.
- The operator sees which trunk or source is affected, until when its calls are taken, and what to do.

## Work Implemented

- **The program `osbc-dns`** (`cmd/osbc-dns`, `internal/hostdns`) replaces the generated shell script. It asks the name servers itself, because `getent` gives one and the same exit code for a name that does not exist and for a server that is silent. It reads `/etc/hosts` and `/etc/resolv.conf`, goes to TCP after a truncated answer, uses a random id and port, and checks each answer against its question. Each step has a time limit, and a run ends after 150 seconds whatever hangs.
- **The state per name, family and address**: answered, silent, gone or moved, with the time of the last good answer, in `/var/lib/osbc-dns/addresses.json` and in `/run/kamailio/osbc-dns.json`; the newer copy counts, so a disk that cannot be written does not take a run back to old times. The clock is the uptime of the host; the time of day counts only between two boots. An entry of the table of trusted addresses never gets more than an hour, so a resolver that hangs ends every trust within an hour. The 24 hours need an address that was seen for an hour. "Does not exist" counts after 5 minutes, and an answer with nothing but refused addresses counts as none. A trust that has ended is begun by an answer only. A damaged entry is taken from the other copy with the age it has there, or left out, and the file is kept as `.bad`; a name that leaves the configuration is remembered for 7 days.
- **The address before a move**: `route[DNS_OLD]` gives a call its second address, and `failure_route[MEDIA_FAIL]` moves the call there ahead of the destinations of its rule. A call to 911 moves on after every 4xx, 5xx and 6xx but busy and cancelled. The old address then has 3 seconds for a first sign of life (100 counts). A 401 or 407 is noted: the SBC has no password of its own, so when the old address says nothing or refuses and there is no other destination, the caller gets the demand. Busy, a call that rang and a caller who hung up end the call as they do without a demand. Also when nothing can be sent to the new address at all, for a parallel rule (the old addresses are rung together), and after a restart in the outage. A TLS trunk has its certificate checked at both addresses, each with an entry of its own. Counter `dns_old_address`.
- **The `Route` of a LoST call** has the host name of the trunk; it was built from the destination, which is an address since the first version of this change.
- **The search list** of `/etc/resolv.conf` is for names without a dot only. When a name with a dot has no address, the list is asked once for the message: the system log and the alarm give the name in full.
- **The start**: the service reads the known addresses before the first packet, each name is published as soon as it resolves, and a name that was not looked up yet is told apart from one without an address. The caller over UDP gets no answer and repeats its INVITE (5 seconds at most, then 503); over TCP and TLS it gets 503 with `Retry-After: 1`. A call with another destination goes there.
- **Calls that are up** go to the address the call was sent to, also for the winner of a parallel rule. The probe of a TLS trunk goes to the same address.
- **The peers' own names**: a name in a later INVITE is learned too, so the BYE the SBC makes finds its way (the dialog takes a new `Contact` from an INVITE only, never from an answer or an UPDATE). The names of the configuration are in a table from the start, and no peer can take one. Each side of a call has one name; the last one goes when it brings another, unless another call has it too.
- Loopback, link-local, multicast, broadcast and unspecified addresses and the SBC's own are refused as answers of DNS.
- **Alarms**: `trunk.dns` and `source.dns`, `dns.trust_ending` (6 hours before), `dns.trust_ended`, `dns.not_kept`, `dns.stalled`. The texts give clock times, and both addresses of a name that moved shortly before. A trunk whose `sources` lack an address of its name has them too.
- **Warning** `media_relay_by_name` for a media relay given by a host name.
- An instance of the template unit has a directory and a control socket of its own, and keeps its copy in memory over a stop. The package, the image and the check of the appliance have the program.
- Manuals: CONFIG, ALARMS, OPERATIONS (When DNS does not answer), MONITORING, CDR, CAPTURE, EMERGENCY, TESTING.

## Known limits

- A BYE that the SBC makes itself (the longest duration, a call that is ended by hand) to a trunk whose `Contact` has the trunk's own configured host name goes to the address the name has at that time, not to the address of the call.
- For the same reason that BYE goes to the new address when the call was taken by the address before a move.
- The new address of a name that moved shortly before the outage is tried first even when it was forged: such a call is offered to it. This is the owner's decision; an operator who knows better enters the address.
- An ordinary call that the SBC ends to make room for a call to 911 gets such a BYE too. When the name of the trunk has moved since that call began, the BYE may go to the new address: the carrier's channel at the old address stays up until its own timer ends it, and a carrier that is full may refuse the 911 call. The next destination of the rule then gets it.
- A host that starts with its clock days ahead while DNS is silent sends no calls to the trunk, and takes none from it without `sources`, until the clock is right.
- A media relay given by a host name is still looked up by the signalling service. The check of the configuration warns of it.
- A forwarder that answers "does not exist" when its own upstream is down counts as an answer: calls from the carrier are refused after 1 hour. Enter `sources` for each carrier.

### A TLS trunk that is back

Found with these tests, and older than this change: a probe of a TLS trunk that nobody answered ends 30 s after it was sent, and its end removed what a later probe had seen. A trunk that came back lost calls for 30 s (25 of 44 calls got a 503), also after each failover, because the standby's probes leave from an address it does not hold. The end of an old probe changes nothing now.

### After a failover

Both nodes run the signalling service and the resolver, so the node that takes over has the addresses, in its tables and in its own `/var/lib/osbc-dns`, before it takes over. A call that runs has its trunk's address in the dialog, which both nodes hold. Tested with a pair. The files are not copied between the nodes: a node that is installed, or was off, while the name moved and DNS fell silent does not know what the other one knew.

### A demand the SBC passes on

The 401 or 407 goes to the caller in a reply the SBC builds: at most 8000 characters of the trunk's headers, and none with a lone carriage return. A line feed ends a header for the parser, a folded line stays folded. When nothing is left of the demand, the old address's answer stands. The demand also stays when the rule, or the default trunk of a call routed by location, has another destination that cannot take the call (no address for its name, full, or nothing can be sent to it).

### In the console

`show alarms` and `show status` have the alarms of DNS like the web interface. The network tools (`net ping`, `net port-check`, `net sip-check` and the others) asked the name servers themselves, and so could not reach a carrier in an outage while the calls still did. They use the last known address now, and `net sip-check trunk` asks the old address too when the name moved. UDP to media ports keeps away from all known addresses of a peer. The lockdown takes away the rights of owner and group on programs, `sudo` and login shells; `osbc-dns` needs none of them: the signalling service runs it as its own user, which owns `/var/lib/osbc-dns`.

### In the support bundle

The bundle takes `/var/lib/osbc-dns/addresses.json` (`dns.json`): which address was used in an outage, and until when it was trusted. A damaged file that was put aside (`addresses.json.bad`) is not taken.

### For the release notes

- **Before the upgrade: write the host name of every trunk, allowed source and capture feed in full.** A name with a dot in it (`trunk.site`) is no longer completed with the search list of `/etc/resolv.conf`. A trunk that relied on it has no address after the upgrade: no calls go to it, and calls from it are refused unless its `sources` are entered. The alarm `trunk.dns` and the system log give the full name when the list has it: "write it in full: trunk.site.corp.example".
- The `dst` of a call record is now the address a call was sent to, also for a trunk with a host name, where it was the name. A program that groups records by `dst` must use the trunk (`egress_trunk`) instead.

## Testing Needed

- Done: unit tests of each row of the owner's rule in a simulated outage (restarts, clock changes, silence after gone and after moved, a new address at hour 23), of the answers of a name server, of the alarms and of the configuration; of the disk that cannot be written, a damaged entry, times in the future, a run that hangs, and the random number of a question; tests on the real signalling service with a silent name server: a call at hour 23 and at hour 25, calls through a start, a name that moves in a call, a name a peer claims; the address before a move with every kind of failure, over UDP and TLS and in a parallel rule, and the `Route` of a LoST call to a trunk by name. The tests of the start, of the claimed name, of the moved name and of the later Contact fail when their part of the change is taken out. So do those of the `Route`, of the second address (its place in the call, the answer of a parallel rule, the check of the certificate) and of the one name for each side. The record of each call has the address that took it. Also done on the real service: calls to 911 that the new address refuses with 403, 404, 500, 603, 401, 407, 486, 600 and 487, calls whose caller hangs up first, and what the old address does after a 407 or 403: silent (the caller has an answer within 8 seconds), slow with a 100, busy, rings and refuses, caller hangs up.
- Measured with the shell script of the first version: 1,000 names nobody answers for took 77 seconds in the review, not the time given before. The program takes 16 seconds.
- Open: the whole integration suite on an image built from this change; the file and the alarms on an appliance, and a takeover of a pair in an outage; a TLS trunk of a real carrier by name.
