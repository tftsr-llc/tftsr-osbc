# The enterprise number of TFTSR

## Description

SNMP objects, alarms over SNMPv3 and the structured data in syslog are named by an enterprise number of IANA. Until now the product had 32473, which is reserved for examples in documentation, and every release was refused with it. IANA has registered **68265** for TFTSR.

## Acceptance Criteria

- The MIBs, polling, traps, syslog and the audit forwarding use 68265.
- The checks of a release accept the number and go on refusing 32473.

## Work Implemented

- `internal/pen`: the number, in one place, and a test that holds it. The MIB files in `docs` were made again from it.
- `docs/ALARMS.md`, `docs/API.md` and `docs/MONITORING.md` name the number.
- The tests of the SNMP protocol keep 32473: it is meant for examples.

## Testing Needed

- Done: the unit tests, and the number compared with the public list of IANA.
- Open: polling and a trap with net-snmp and the new MIBs (integration tests), and an SBC that ran a test build before. Its engine ID was made with the old number and stays, which is allowed; its OIDs change. No release had the old number. On the manager of such an SBC: load both MIB modules again, change rules of a syslog collector from `osbc@32473` to `osbc@68265`, and empty `enterprise` in the configuration where it was set to the old root.
