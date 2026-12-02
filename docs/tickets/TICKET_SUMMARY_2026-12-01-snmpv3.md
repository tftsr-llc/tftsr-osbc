# SNMPv3 traps for alarms

## Description
Network management systems take their alarms as SNMP traps. A channel of type `snmpv3` sends each alarm event as an SNMPv3 notification, built with the Go standard library alone.

## Acceptance Criteria
- Messages are always authenticated (HMAC-SHA-1/224/256/384/512 with the truncations of RFC 3414 and RFC 7860) and, unless `priv: none`, encrypted with AES-128 in CFB mode (RFC 3826); there is no MD5, no DES and no unauthenticated message; passwords are at least eight characters, from files only their owner can read.
- The SBC is the authoritative engine: its engine ID is configured or made once and kept, its boots count goes up at every start, its time counts from the start.
- Key localization matches RFC 3414's test vector, and net-snmp's `snmptrapd` reads the notifications of every protocol, encrypted and not, and refuses one signed with another password (live test).
- The notifications and objects are defined in `docs/OSBC-ALARM-MIB.txt`, which net-snmp reads; texts are cut to 255 octets.
- The documentation says a trap is not acknowledged.

## Work Implemented
- `internal/snmpv3` (BER, key localization, HMAC, AES-CFB, the message), `internal/alarm/snmp.go` (the channel and the engine state), `channels.go` (type `snmpv3`, state directory), `test/snmpsend` (the sender of the interoperability test).
- `docs/OSBC-ALARM-MIB.txt`, `docs/ALARMS.md`, `docs/ROADMAP.md`; `make integration` now also runs `internal/alarm`'s live tests.

## Testing Needed
- `go test ./...`, `make lint`, `make integration` (includes the snmptrapd test; needs Docker and the network to pull `rockylinux:9`).
- With a real NMS: set up the user and engine ID as in docs/ALARMS.md, raise an alarm and see the trap.
