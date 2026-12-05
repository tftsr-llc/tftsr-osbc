# HA runtime file (M4)

## Description
The HA program (`osbc-ha`) runs as root and should not parse the whole configuration. The management service makes a small strict file from the validated configuration (`RuntimeFrom`, `Marshal`) and the program reads only that (`ParseRuntime`): node id, the two heartbeat paths, the gateway, each virtual address with the service interface that carries it, the peer's BMC, the policy and the times.

## Acceptance Criteria
- The values follow from the configuration; the interface of a virtual address is the service link whose network holds it; defaults of the times are applied (500 ms, six intervals).
- The file is read strictly: one object, no unknown field, no trailing data, at most 64 KiB, and it must be exactly the form this package writes (a key twice, a key in another case, or an address written another way is refused, so what an auditor sees is what the program does).
- Every value is checked as the configuration checks it, since a corrupt file must not make a decision the configuration would not: unicast addresses (not 0/8, 240/4, 4in6, zoned, link-local); no two of the four path addresses, the gateway, the virtual addresses and the BMC are the same address; both ends of a path are of one family; virtual-address prefix lengths, network and broadcast addresses; no `lo`; fence user, lower-case GUID (not all zero or all f), credentials file directly in `/etc/osbc/ha/`; policy hold or promote; heartbeat 100 to 5000 ms; dead time at least five intervals plus the runner's 100 ms margin and at most 60 s.

## Work Implemented
`internal/ha/runtime.go`, `runtime_test.go` (the fixture of the export tests is the configuration under test).

## Testing Needed
Security review round 1 done (gateway equal to a node or peer address, dead-time rule different from the runner's, a virtual address equal to a peer address, duplicate keys: all fixed, with tests written first). Open and noted: a file without `fence` (or with `null`) is valid and means no fence, as in the configuration. Tightening the credentials-file name in the configuration is not done (the runtime accepts what the configuration accepts).
