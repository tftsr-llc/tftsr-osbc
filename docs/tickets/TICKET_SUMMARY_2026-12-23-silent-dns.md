# A name server that does not answer must not stop the SBC

## Description

A trunk may have a host name. The signalling service looked that name up itself, in the process that handled the call. When the name server did not answer, each such call held a process for ten seconds, and sixteen calls held them all: the SBC then answered nobody, calls to 911 and to trunks with an address included, for as long as calls for the name kept coming. Measured: 20 calls for a name, a silent server; `OPTIONS` and every other call waited 10 seconds, and the calls ended with 478.

## Acceptance Criteria

- No process that handles a packet asks a name server, whatever name a trunk, a peer or a feed has.
- `OPTIONS` and a call to a trunk with an address are answered within a second while 20 calls go to a name nobody resolves.
- A trunk whose name resolved once is called at its last known address while DNS is silent, over a restart too, for 7 days.
- A trunk whose name has no known address is passed over; with no other destination the caller gets 503 at once.
- The Request-URI, the `To`, the TLS server name and the check of the certificate stay on the name.
- The operator sees which trunk is affected.

## Work Implemented

- `internal/render/dns.go`: the resolver script (run by a timer process) puts one address of each name into the DNS cache of the signalling service and keeps the last good ones in `/var/lib/osbc-dns/addresses`. The service itself has no name server (`dns_servers_no=0`); with a media relay given by name it keeps them, with one question of a second.
- A check of the name before a call is sent (`dnsname`), which replaces the check that only routing lists had. Counters `dns_refused` and `dns_refused_emergency`.
- The name a peer gives for itself in its Contact or Record-Route is taken for the address it signals from, for the BYE the SBC makes itself.
- Alarm `trunk.dns`; state `down` over SNMP for a trunk with no address; the counters in the metrics, the charts and the example alert.
- The directory of the file (`osbc-tmpfiles.conf`) and the right of the service to write there (`osbc-hardening.conf`).
- `/etc/hosts` works for sending too. Manuals: CONFIG, ALARMS, MONITORING, CAPTURE, EMERGENCY, TESTING.

## Testing Needed

- Done: unit tests of the script, the rendered configuration, the status and the alarm; integration tests with a silent name server, one of them against the old behaviour.
- Open: the whole integration suite on an image built from this change; the file and the alarm on an appliance (the service runs there as its own user behind the hardening of the unit); a TLS trunk of a real carrier by name.
