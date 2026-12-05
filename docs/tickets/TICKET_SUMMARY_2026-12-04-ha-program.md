# osbc-ha, the program of an HA node (M4)

## Description
`osbc-ha run` is the service of one node of the pair: it reads the runtime file, the key of the pair and its epoch file, binds the two heartbeat sockets, and runs the heartbeats and decision loop (`internal/ha.Service`) until SIGTERM, SIGINT or SIGHUP, which is a planned stop (the active node hands over). `osbc-ha genkey FILE` makes the key of a pair. `ha.Assemble` builds the service from a `Runtime`; `ha.LoadRuntime` reads the file safely.

## Acceptance Criteria
- A runtime file, key, status directory or epoch file that is not right (missing, bad content, wrong owner or mode, a link, a directory others can write) stops the start with exit 1 and a message; a usage error is exit 2.
- Each start has a higher epoch than the last (stored, flushed).
- One UDP socket per path, bound to this node's own address on that path and port 7911; if the second cannot be bound the first is closed. The sockets are closed after the service has ended, so the hand-over heartbeats are not cut.
- The peer id is the other id; no fence section means no fence in the node; the policy, the dead time and the hold-down follow the runtime.
- The gateway probe takes less than a heartbeat interval (80 % of it, at most 900 ms), so a gateway that does not answer does not slow the decisions of the node.
- A heartbeat that cannot be sent on a path and a packet that is refused are logged (the same line once a minute, never a flood).
- A lost log stream (SIGPIPE) does not kill the process; SIGHUP is a planned stop.

## Work Implemented
`cmd/osbc-ha`, `internal/ha/assemble.go` (`Assemble`, `Wiring`, `probeTimeout`, `reporter`), `LoadRuntime` and its directory check in `runtime.go`; tests first for each.

## Testing Needed
Security review round 1 done: fixed the unreported send errors and refused packets, the probe slower than the tick, SIGPIPE and SIGHUP, the parent directory of the runtime file. Open, for the packaging slice: the unit (user, `CAP_NET_ADMIN CAP_NET_RAW`, `TimeoutStopSec` above the fence's total time + 10 s + tick + dead time + 5 s, `KillMode=control-group`), who writes `runtime.json` (the directory must be owned by root or the service user, closed to group and others), `rp_filter=1` on the heartbeat links (Linux delivers a packet for the address from any interface; the HMAC is what authenticates, but a path could look alive through another route; `SO_BINDTODEVICE` would close it and needs the interface of each path in the runtime), the firewall rule for port 7911 on the HA and management links, and `genkey` run as the service user. The real `serve()` (signals) is not unit tested; the live failover test will run it.

## Change of the folder
The credentials folder of the configuration moved from `/etc/osbc/ha/` to `/etc/osbc-ha/` (`config.HACredentialsFolder`, the validation, the runtime file, the fixtures, the docs): `/etc/osbc` is `root:kamailio` mode 0710, which the service's own user cannot enter, and its key and credentials must be in a directory it owns (`/etc/osbc-ha`, 0700).

## The runtime file's folder
The service reads its runtime file from `/etc/osbc-ha-runtime` (root:osbc-ha, 0750: root's, so that the applier never writes into a folder an unprivileged user owns; made by the tmpfiles line of the applier's change), not from its own `/etc/osbc-ha`, which holds the key and the BMC credentials.
