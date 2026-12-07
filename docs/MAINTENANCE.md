# Maintenance: quiesce and drain (M4.8)

## Decisions (owner, 2026-12-07)

1. **Quiesce first.** New calls are refused, emergency calls included, with one SIP answer; calls that are up go on. SIP OPTIONS gets the same answer, so the other side takes the SBC out of service.
2. **Wait with no time limit** until the last call has ended, then mark the SBC **drained**. The services keep running and keep refusing until the operator resumes, reboots or upgrades. (A call is still bounded by `max_call_seconds`.)
3. **The answer** is 503 by default; the operator may choose 480, 486, 488, 500, 502, 503 or 504. Settable through the API and the CLI now, and by the GUI when it exists (M3).
4. **Cancel** at any time. **Force** (administrator only, typed confirmation, audited) ends the calls that remain, emergency calls included.
5. The active node of a pair is never drained: it fails over with its calls.
6. A quiesced standby **stays quiesced and never takes over**. Consequence: if the active node fails while the standby is quiesced, neither node takes calls, emergency calls included, until an operator resumes the standby.

## Built: the signalling behaviour (M4.8a)

`route[MAINT]` of the rendered configuration answers OPTIONS and new INVITEs while the table `maint` holds an entry `code`. A new call is refused after routing and before any state exists, so a stranger or an unrouted number gets the answer it always got. A 503 carries `Retry-After: 60`. A retransmission of a call admitted before the quiesce is absorbed, not refused. Refused INVITEs are counted (`maint_refused` in the stats table); a refused emergency call is logged at CRIT and is not counted as admitted.

The state is the file `/etc/kamailio/dbtext/osbc_maint`. The installer creates it when it is missing and never writes, removes or rolls it back afterwards, so neither an apply nor its rollback ends a quiesce, and a restart of the signalling service keeps it. A running service is told with `kamcmd htable.sets maint code s:503` (or `htable.delete maint code`); `htable.reload` is not used, it read the copy made at the start. It is not replicated to a peer.

**A damaged state file.** The signalling service does not start on a table it cannot read, and `kamailio -c` does not notice one. So the file is checked before each start of the service (`ExecStartPre`, `osbc-render -repair-state -root /`) and at each apply: anything but a whole table becomes the table that takes calls, and the start says so in the journal. Whoever writes the file must replace it whole (a new file renamed over it), and the command that will write it must share a lock with the repair, so that a damaged file is not replaced on top of a state written a moment later.

**Known limit.** SIP OPTIONS is answered to any source, as before, so anyone who can reach the SBC can see that it is quiesced.

## Not built yet

There is **no operator command yet**: nothing in the product writes the file or sets the entry.

- The command: API and CLI (quiesce, status, cancel), a privileged helper that writes the file and sets the entry, the drained state, the audit records, an alarm, the refusal on the active node of a pair.
- Force.
- A pair (decision 6): the HA service neither promotes nor fences while its node is quiesced. Proposed with it: a critical alarm for as long as a standby is quiesced, because the pair then has no failover.
- Manual switchover and the rolling upgrade.
