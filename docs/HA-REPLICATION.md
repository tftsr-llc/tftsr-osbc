# HA configuration replication (M4.5)

The active node of a pair owns the configuration. Its shared part (`config.Shared`: trunks, routes, TLS, listen, relay, virtual addresses, HA policy) is
pushed to the standby after each commit; the node-local part (interface addresses, `ha.node_id`, heartbeat paths, BMC) is never sent.

## Who does what

| Piece | Runs in | Why |
|---|---|---|
| Authenticated transport (a request out, a request in, one answer back) | `osbc-ha` | it alone can read the pair key (`/etc/osbc-ha/key`, the folder is 0700 of its own user, the file 0400); it knows nothing of the configuration and carries bounded opaque frames |
| Policy: what to send, validation, staging, applying | the management service (`osbc-api`) | it owns the store; it never sees the key |
| The two meet | unix sockets | `/run/osbc-ha-sync/sync.sock` (osbc-ha listens; the management service calls) and `/run/osbc-replica/replica.sock` (the management service listens; osbc-ha calls). Each is mode 0660 in a setgid 2750 folder of the listening service whose group is the other service's (tmpfiles), so only the two can reach it; every accept checks the peer's uid (`SO_PEERCRED`: the management service on `sync.sock`, `osbc-ha` on `replica.sock`) and logs a refusal; frames on them have the same size limit |

## Wire protocol (osbc-ha to osbc-ha)

TCP on the heartbeat link, port `config.HASyncPort` (7912), from the node's own link address to the peer's; the firewall admits it on that link only. A
connection from any other address is closed before a byte is read.

1. The server sends a 16-byte nonce `Ns`.
2. The client sends a nonce `Nc` and `MAC(k, "c" || idClient idServer || Ns || Nc)`. The node ids (1 and 2) are in every proof, so a node's own connection bounced back to its own server is refused.
3. The server checks it, then sends `MAC(k, "s" || ids || Ns || Nc)`; the client checks it. The labels stop a reflected answer standing for the other side's.
4. The client sends one request frame: 4-byte length, payload, `MAC(ks, seq 0 || length || payload)`. The server sends one answer frame the same way with seq 1.
   `ks = HMAC(k, "sess" || ids || Ns || Nc)`. Frames are limited to `config.MaxConfigBytes` plus 64 KiB; a longer length is refused before it is read.
5. The connection closes. The handshake has a deadline of 3 s and the rest of the connection 15 s; a handler that does not return in 90 s is answered with a refusal "timed out" (and the client waits 150 s, longer than all of it). One connection is served at a time; a failed one costs the peer a pause.

The listener is bound to the node's own link address, never to a wildcard; a link-local peer address is named with its interface (`fe80::2%eth1`) and is compared with it.

The payload is not encrypted, only authenticated. `config.Shared` must carry no secret (TLS contexts are file paths; trunks have no credentials); a test fails if a field of it is named like one. A field that must hold a secret needs the frames encrypted first.

`k = HMAC(pair key, "osbc-ha-sync-v1")`, so the heartbeat key and this one never stand for each other.

## Push (active node)

After a commit is applied and confirmed, the management service sends `offer` = `{digest, revision, shared JSON}` and waits for the answer; then `apply` with
the digest. The standby answers `staged` or a refusal with its reason. Failures are retried with a back-off and raise the alarm `ha.replica.behind` (the
standby's last acknowledged digest differs from the active node's running one for more than a minute); a refusal raises `ha.replica.refused` with the reason.

## Receive (standby)

While the HA status says the node is the standby, its store refuses a configuration whose shared part differs from the running one (or the staged one): `SetCandidate`,
`Import` that stores, and `Commit` answer "this node is the standby of the pair; change the shared part ... on the active node". The node's own part (interfaces,
`ha.node_id`, heartbeat paths, BMC) stays editable here, since it is never replicated. A node with no configuration yet may make its first.

The receiver (`cfgstore.ReplicaHandler`, behind the unix socket) takes two requests, only from the socket of osbc-ha (the uid of the caller is checked), and
only while the node is the standby (an offer that came back to the active node is a refusal and an alarm, not an acknowledgement):

- `offer {digest, shared}`: `config.ParseShared` (strict), the digest must be the document's, the shared part is joined with the node's own running part, and the result
  passes the same validation as any commit (the TLS paths stay inside the folders a local commit may name, so a pushed path cannot point at the pair key). It is
  kept as the staged version (a file named by its digest, in the state) and nothing runs. A second offer replaces the first.
- `apply {digest}`: only the staged digest. The staged shared part is joined with the node's own part *as it is now*, made the candidate and committed through the
  applier, which renders, installs and runs `kamailio -c` and rolls back on a failure (all or nothing). A failure is the answer to the active node (an alarm there) and the
  version stays staged; a node with a candidate of its own is refused, so it is never overwritten. A repeated apply of what already runs is not an error.

A node that becomes the active one drops a staged version (`DropStaged`): an offer that was never confirmed is not applied. The certificate and key files behind
the TLS paths are not replicated: they must exist on the standby, or every offer that names them is refused. After a failover the new active node's store is the owner.

### Limits that are known

- A rollback on the standby is held to the same rule as a commit (the history holds what the node ran as the active one).
- A commit with a time to confirm that was pending when the node turned into the standby is reverted by its timer to the previous version, which may have another shared part than the active node's: the sender (M4.5b3) offers again whenever the acknowledged digest is not the one the active node runs, so it heals; the revert is right, since keeping an unconfirmed network change is worse.
- A candidate of the node's own blocks an apply (it is not overwritten): the active node's alarm for this case names it ("the standby has a candidate of its own").
- An older active node (split brain) that offers and applies an older shared part is accepted as long as it holds the key. There is no term in the offers (the term lives in memory only, and a persisted one would wedge a pair after a restart of both); what keeps this narrow is that a node takes offers only while its fresh status says it is the standby, and the only node that can send is the peer.

### The unix sockets

`internal/ha/local.go`: the server reads the kernel's record of the caller's user (`SO_PEERCRED`) before reading a byte and serves one user only (never a negative one or 65534, the id of an unmapped user); the client checks the server's user before it sends one. The folder of a socket must be a real folder of the service that others cannot write to (checked), and a socket that is serving is not taken over. One handler runs at a time: after a timeout the answer says the outcome is not known, and until that handler is done every request is answered "busy", so the sender offers again (an offer of what the standby already holds changes nothing) before it decides a push failed. The relay tells the peer's own refusal (`peer: ...`) from a failure to reach the peer (`unreachable: ...`), and only the first is the alarm `ha.replica.refused`; the second is `ha.replica.behind` after a minute. The sender also offers again every five minutes, since it knows only what it sent: a standby that was rebuilt, restored or reverted is brought back. Callers wait longer than the server's handler time. When the service is stopped, the server waits for a handler that is running (a change being applied) for up to 30 s (`ShutdownWait`) before it returns, and says so in the log if one is left. The trust boundary is the user id: every process that runs as the management service's user (the helpers it starts included) can call `sync.sock`, so what `osbc-ha` carries onward is only what the peer will validate again.

### The alarm state (M4.6a)

The alarms themselves are not copied: each node raises its own from what it sees. What the standby needs is what an operator did and where the numbers are, so the active node tells it (op `alarms`, same relay and sockets, after the configuration push; resent when it changed, and every 5 minutes): the acknowledgements of the active alarms (id, key, who, when) and the next alarm number.

- The standby takes the list whole or not at all (`alarm.Engine.Adopt`): ids from the catalogue, keys and names that pass the same checks as local ones, at most 500, no id twice, a time on each, and a next number at most 2^32 ahead. The list replaces what it held; an alarm that is active, or is raised later, with a held acknowledgement is acknowledged by the same person and time. A local acknowledgement is never undone.
- The next number never goes down and is kept in the state file, so after a failover the numbers go on above those the old active node gave.
- Only a node that is the standby takes it (the same gate as an offer). Refusals that begin `alarm: ` are told to the active node; other failures stay in the standby's log.
- A failure to tell it is tried again every 15 s and raises no alarm of its own (the configuration push alarms for an unreachable standby); it is logged once per run of failures.
- Held acknowledgements are not written to disk: after a restart of the standby's service the next send (within 5 minutes) brings them back.
- Held acknowledgements are used only while this node is the standby and for 15 minutes after they arrive (`HeldFor`): a node that has taken over never carries the old active node's acknowledgements into alarms nobody there has seen. The next number has a ceiling of 2^53.

## Calls over DMQ (M4.6b, spike 2026-12-05)

A spike with two Kamailio 6.1.5 containers (the image's own `dmq.so`, `dialog.so` and `htable.so`) and a plain UAS behind them showed that Kamailio's own replication carries what a failover needs, so nothing of ours sits between the two Kamailio processes:

- A dialog made on node A (`dlg_manage()`, `modparam("dialog", "enable_dmq", 1)`) is on node B at once, and again with its confirmed state (4) after the ACK. A BYE sent to B ends the dialog on both nodes.
- A call slot (an `htable` with `enable_dmq` and `dmqreplicate=1` on the table) appears on B when A sets it.
- Order and settings that matter: `dmq.so` is loaded before `dialog.so` and `htable.so` (otherwise `register_dmq_peer(): peer list not initialized`); `dmq` `server_address` must be an address Kamailio listens on (not `0.0.0.0`); the other node is `notification_address`; `htable` needs `modparam("htable", "enable_dmq", 1)` as well as the per-table flag; an in-dialog request is only matched when `dlg_manage()` runs for it too; the UAS reply needs a Contact or the dialog cannot take the callee leg.
- DMQ messages carry no authentication of their own. The DMQ listener is therefore bound to this node's address on the HA link only, the firewall lets only the peer reach it, and the script calls `dmq_handle_message()` only for a request from the peer (`dmq_is_from_node()`), never for any other source.
- Kept apart from the tables the node must not share: only `calls` (the call slots) is replicated; the flood, ban and rate tables stay on the node.
- Decided by the owner (2026-12-05): a call younger than the replication delay at failover may be lost (best effort); the standby counts what it could not restore and alarms.

Built (M4.6b1, 2026-12-05): with an `ha` section the renderer writes the DMQ settings (`internal/render/kamailio.go`: `listen=udp:<this node's HA address>:5090`, `dmq.so` before `dialog.so` and `htable.so`, the server and notification addresses from `ha.link`, `enable_dmq` for the dialogs and the hash tables, `dmqreplicate=1` on the `calls` table only), the first lines of `request_route` hear a KDMQ request only from the peer's address on port 5090 and drop everything else that arrives on that port, and the firewall lets the peer's UDP 5090 in on the HA link only (`callRule`). A live test with two SBC containers (`internal/render/pair_integration_test.go`) shows a call through one node held by the other in the same state, with its slot, and gone from both after the BYE.

Protections found by the security review of M4.6b1: no listen port of the service may be 5090 (`config.HADMQPort`; the script tells replication traffic by that port); the guard compares the source and the receiving address as addresses (`compare_ips`, since an IPv6 address is printed in more than one form), not as text; and a packet that claims the peer's address on any other link than the link of that path is dropped first (`spoofGuard`), so a host on a service link cannot pass for the peer. Live tests show that the replication port and the service port answer nothing they should not.

Residual risk, open: DMQ has no authentication and encryption of its own. A host that can put packets on the HA link itself can add dialogs with any variables (the trunk and caller addresses a call is routed by), delete call slots, fill the slot table and add nodes that then receive every dialog. The HA link is a dedicated link between the two nodes (no other host on it); the encrypted and authenticated HA link (WireGuard, IPsec or MACsec) and an output rule that lets port 5090 leave only for the peer are on the list in the roadmap.

### The calls alarms (M4.6b2)

Kamailio copies the dialogs; what the pair adds is a check that the copy keeps up, from counts alone (no call data goes through our services).

- The active node tells the standby how many dialogs it holds (op `calls`, `{"dialogs": N}`, every 10 s; the count is the one `osbc-sigstatus` publishes every 30 s). The standby keeps it with the time it arrived by its own clock; a count older than two minutes is not compared, and a tell that is not through in 10 s is dropped, not delivered late.
- `ha.calls.behind` (major): the standby holds more than 2 (or 5%) dialogs fewer than the active node said, for a minute or more. It ends when the gap closes.
- `ha.calls.lost` (major): a node that was the standby and took over, holding fewer dialogs than the old active node last said (more than 2 or 5% fewer), judged 40 s after the take-over on a count published after it. The detail says the numbers; the alarm stays 15 minutes. A node that never heard from an active node, or whose last word is older than two minutes, judges nothing; the word is used for one take-over only, and a check that could not be made within about two minutes of the take-over (the helper's count did not come) is not made later.
- The numbers are a measure of a gap, not an exact count of lost calls: calls that ended in the seconds before a failover are in the old count.
- Only a standby takes a count (`ErrNotStandby` otherwise) and a bad count (negative, or beyond 200000, what the helper can list) is refused with a reason that begins `calls: `. A failure to tell it is logged once and raises no alarm of its own.
- Limits, known: a count that the sender gave up on after 10 s may still reach the standby through the relay (up to about 150 s later) and is then stamped with the time it arrives; the effect is an alarm decided on an older count, nothing else. The check is by counts taken at different moments (the active node's about 10 s old, the standby's up to 75 s), so it is approximate; a node that is told nothing (the active node's service is down, or an older version that does not know the op) raises nothing; and whoever controls the count (a compromised active node, or a process running as the HA user) can hide a loss or raise a false alarm, which is within the trust of the pair and touches neither calls nor configuration.

Still to build: the failover tests with media (M4.7) and the rest of the media sessions (below).

## Media sessions over Valkey (M4.6c, spike 2026-12-06)

A spike with two containers of the SBC image (rtpengine mr26.3.1.5) and Valkey 8.1 (`valkey` from Rocky 9's AppStream, BSD licensed and signed by the distribution; Redis 7.4 and later are not under a free licence, Redis 6.2 is in the AppStream too) found:

- rtpengine keeps its sessions in Redis (`--redis`, `--redis-write`, `--subscribe-keyspace`) and a second rtpengine that reads the same database knows them (`list` and `query` on the standby answered for a call offered on the active node).
- The obvious set-up, a replica of the active node's database on the standby, does not work: an rtpengine that reads from a replica and writes to it refuses to start ("connected to Redis in slave mode, but wanted mode is master"). What works, and needs no master and replica to be switched at a failover: **every node has its own standalone Valkey; each rtpengine reads its own (`--redis=127.0.0.1:6379/1`, `--subscribe-keyspace=1`) and writes to the peer's (`--redis-write=<peer on the HA link>:6379/1`)**. The active node's sessions then land in the standby's database and its rtpengine loads them; after a failover the new active node writes to the old one's database, whenever that node is back.
- The keyspace events must be on in both (`notify-keyspace-events K$`).
- The standby's rtpengine binds the sockets of a session it loads on the same address and port as the active node; with the virtual address as its interface it can do that only when it holds the address (or with `ip_nonlocal_bind`, which the image sets): how the standby's relay takes over with the media going, and what the gap is, is for the failover tests (M4.7).

Built (M4.6c1, 2026-12-06): the renderer. On a node of a pair the generated `rtpengine.conf` ends with the lines `redis` (this node's own database, loopback), `redis-write` (the peer's address on the HA link, IPv6 in brackets, which the relay takes), `subscribe-keyspace`, `no-redis-required` and short error and timeout limits (the relay starts and relays with no database, and leaves one that fails alone for 10 s after 10 errors); and a generated `valkey.conf` binds the database to the loopback and this node's HA address only, keeps nothing on disk, announces every key event (`notify-keyspace-events KEA`) and holds at most 256 MB with no eviction. Valkey is in the image (`valkey`, with `valkey-rdma` as its dependency, both in the bill of materials). Both files were read by the real daemons (a live check, not a test in the suite). A single SBC gets neither. The file changes restart the relay on the first HA apply, like any change of `rtpengine.conf`.

The relay writes to the peer's database while it handles an offer or an answer, so a peer that does not answer must cost a call little: the waits are 150 ms (a direct cable; Kamailio waits 1 s for the relay), and after 3 errors the relay leaves that database alone for 60 s, so with the standby down three calls a minute pay 150 ms each. The cost: a session made in the off window reaches the peer only with its next update, so a failover in that window loses it. The database refuses what anyone who can connect (a local process, the peer) could use to reconfigure or stop it (they can still delete keys, see the trust paragraph), and limits clients and buffers so that it cannot be used to take the node's memory (`maxclients 64`, 8 MB for a query and a bulk string, 32 MB of output): `enable-protected-configs`, `enable-debug-command` and `enable-module-command` are off and the default user has the commands that are left after the administrative, dangerous and scripting groups are taken away, with `INFO`, `ROLE`, `KEYS`, `SCAN`, `PING`, `SELECT` and `PSUBSCRIBE` put back (`CONFIG SET bind` was found to work without this: `bind` is no protected setting, the refusal of `CONFIG` stops it). A strict allow-list is a later hardening. Read in a live two-node run (offer on one node, the call listed by the other, no refusals). Not yet checked: that a delete is carried over (the relay keeps a deleted call for 30 s) and that a session written by the peer cannot replace or delete a call this node owns; both are for the live failover tests.

Trust, as for the DMQ: anyone who can connect to the database, on the HA link or on the loopback of either node, can write sessions that the other node's relay loads as foreign calls (media ports and addresses; the relay's loader parses what the peer wrote, so a forged session could point media elsewhere after a failover), fill the ports or delete the copy; the firewall rule (built, M4.6c3: peer address only, on the HA link) narrows who can connect, and the password (built, M4.6c4, below) narrows it to the holder of the key. `/etc/valkey` belongs to the valkey user (package), so the service can rewrite its own file; the next apply puts the generated one back. The database stays disabled in the image until the unit slice, and with its address not yet up it does not start (the bind fails).

Built (M4.6c2, 2026-12-06): the unit. A drop-in (`packaging/sbc/valkey-osbc.conf`, installed as `valkey.service.d/10-osbc.conf`) ties the package's `valkey.service` to a pair and confines it: it does not start unless `/etc/osbc-ha-runtime/runtime.json` is there, comes after the addresses (`osbc-hostnet-boot`) and the firewall, tries again every 2 s while the address of the link is not up (the bind fails), has no capability, a read-only file system, no namespaces, no address family but UNIX, IPv4 and IPv6, the system-call filter of a service, 512 MB of memory and 64 tasks at most (`systemd-analyze security`: 1.7 OK). The image does not enable it: the applier enables it with the HA service when the configuration has an ha section, and disables it with it, and restarts it only when this node's address on the HA link changes (a restart throws away the sessions the peer wrote). The database's actions are their own: a database that will not start or stop is logged and does not keep the HA service from its restart, nor the runtime file from going. `/etc/valkey` is the installer's (root:valkey, 0750; the package's tmpfiles line, which gives it to the service at every boot, is replaced by `/etc/tmpfiles.d/valkey.conf`), the applier's unit may write it, and the unit reads no options file (`EnvironmentFile=` is emptied). The image has `ip_nonlocal_bind`, so the bind does not fail before the address is up; the unit has no start limit all the same. Run in a systemd container: it stays inactive without the file, starts with it and answers, and the folder is still the installer's after a boot.

Built (M4.6c3, 2026-12-06): the firewall rule. On the HA link only, from the peer's address on the path to this node's address on it, TCP 6379, new connections only (what comes back is an established flow), both address families, placed before the heartbeat rule (which stays last before the drop); no other link has the port, and a host that is not in a pair has no rule. The rule is `render.sessionRule`, the same shape as the sync rule, and the port the firewall names is the constant the database's file uses (a test ties the two).

Built (M4.6c4, 2026-12-07): the password. It is derived from the pair's key, `hex(HMAC-SHA256(key, "osbc-ha-session-db-v1"))` (64 hex characters; `ha.SessionPassword`), so it is the same on both nodes without a second secret to pair and is not the key, nor the key of the replication or of the heartbeats. The key stays with the one program that reads it: the installer (`osbc-apply`, root with no capability in its unit, so it can neither become another user nor read their files) starts `osbc-ha-password.service`, a one-shot unit of the user `osbc-ha` that runs `osbc-ha session-password -out /run/osbc-ha-password/password` and leaves the derived password (not the key) there, mode 0640 in that user's group; the installer is a member of that group (and of the relay's, `ngcp-rtpengine`, to give the relay's file to it) and reads the file. The renderer cannot make a pair's files without it (`render.ErrSessionPassword`; the value is checked to be 64 lower case hex characters, so it can be written into a settings file as it is). It goes into `rtpengine.conf` (`redis = PW@127.0.0.1:6379/1`, `redis-write = PW@peer:6379/1`) and into `valkey.conf` only as a SHA-256 hash (`user default on #HASH ...`; the value is 256 bits, so the hash cannot be guessed back). That makes `rtpengine.conf` a file with a secret: it is installed mode 0640 with the group `ngcp-rtpengine` (the relay's), the only installed file that is not world readable (`deploy`: a file that is there with the right content and the wrong mode is replaced, and a restore puts it back the same way), and `osbc-sigstatus` and `osbc-reaper`, which read the relay's ports from it, are given that group. Live (2026-12-07, the lab pair; the security review found that the first version, which had the installer run `osbc-ha` as the key's user, could not work in the installer's unit, which has no capability, and the unit above replaced it): the installer's rights (a process with no capability and the group `osbc-ha`) read the password file and one without the group is refused, both nodes derive the same value, the journal never holds it, the database refuses a client without the password (`NOAUTH`) and a wrong one (`WRONGPASS`), accepts the derived one, and ten calls survive a power-off of the active node with the sessions going over the authenticated database. A missing or unreadable key makes the unit fail and removes the old file, so a pair is never rendered with the password of an earlier key. Two limits: the password crosses the HA link in clear text (the database's own protocol, no TLS), so anyone who can sniff the cable between the nodes gets it, which is the trust the link already has; and `osbc-sigstatus` and `osbc-reaper` are in the relay's group to read its ports, so both can read the password (the first cannot use it: no address family but UNIX; the reaper can reach the loopback, so it could write to the local database, which it can already do through the relay's own control port). **A node that has no password yet** (an upgrade): the first apply on each node rewrites `rtpengine.conf` and restarts the relay (the audio of calls in progress is cut, as for any change of that file) and restarts the database; until both nodes have done it, sessions written to the peer are refused and the relay carries on without them (`no-redis-required`), so do both in one maintenance window.

Still to build (each its own PR, tests first, security review, live test): an alarm when the other node's database cannot be written, restarting the database when `valkey.conf` changes.

## Slices

- M4.6a the alarm state (acknowledgements and numbers), `internal/alarm/replica.go`, op `alarms`.
- M4.5b1 transport in `osbc-ha` (this document, `internal/ha/sync*.go`).
- M4.5b2 the standby store: the gate on the shared part, `Stage`/`ApplyStaged`/`DropStaged` and the handler (`internal/cfgstore/replica.go`).
- M4.5b3 the sender, alarms, firewall rule (HA link only, `render.syncRule`), `osbc-ha.service` and tmpfiles for the sockets (done); the live two-node test is M4.7.
