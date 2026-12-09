# System requirements document

## Description
A system requirements document for the OSBC: what vCPU, memory, disk, network and hypervisor settings carry how many concurrent calls, plain and encrypted, from the lab load tests.

## Acceptance Criteria
- The document states the test conditions and what was not measured.
- It has measured limits per vCPU count, for plain and encrypted (SRTP) audio, in kernel forwarding mode.
- Planning figures are marked as proposals.
- It lists the hypervisor and VM settings the limits depend on.

## Work Implemented
`docs/SYSTEM-REQUIREMENTS.md`: test conditions, limits table (2, 4, 8, 16 and 32 vCPU), proposed planning figures, userspace fallback, signalling, memory, media ports, network, hypervisor changes (ring size, UDP hashing), logging, VM settings.

## Testing Needed
Documentation only. The figures need confirming on physical network cards and with the generator on separate hardware; a HA pair, TLS signalling and a longer soak were not measured.
