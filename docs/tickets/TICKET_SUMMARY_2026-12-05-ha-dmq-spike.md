# M4.6b spike: dialogs and call slots over Kamailio DMQ

## Description
Before building the replication of calls to the standby, find out whether Kamailio's own DMQ carries dialogs and call slots between two nodes of the image's Kamailio 6.1.5, and what its settings and pitfalls are.

## Acceptance Criteria
- A dialog made on one node is on the other, with its confirmed state after the ACK.
- A request in the dialog on the other node ends it on both.
- A call slot (a replicated hash table) set on one node is on the other.
- The settings, the load order and the security consequences are written down.

## Work Implemented
- A throwaway two-node test (two containers of the image's Kamailio and a plain UAS) showed all three results above.
- `docs/HA-REPLICATION.md` has a new section with the settings, the order of the modules, the pitfalls found and the security rules for the DMQ listener (HA link address only, firewall for the peer only, DMQ handled only from the peer).
- `docs/ROADMAP.md` M4.6 says what is done and what is open.
- No code changed.

## Testing Needed
- Build the DMQ settings in the renderer, the firewall rule and the live two-node test (M4.6b/M4.7) with the owner's rule: a call younger than the replication delay at failover may be lost and the standby alarms with the count.
