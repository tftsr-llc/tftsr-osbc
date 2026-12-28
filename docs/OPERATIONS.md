# Operations

To be written alongside the implementation (install, upgrade, HA, backup, troubleshooting).

## The management service (osbc-api) and its root helper (osbc-apply)

The image ships `osbc-api`, `osbc-apply`, `osbc-audit` and `osbc-render` in `/usr/sbin`, the units `osbc-api.service`, `osbc-apply.service`
and `osbc-apply.path`, the user `osbc` and `/usr/lib/tmpfiles.d/osbc.conf` (`/etc/osbc` 0710 root:kamailio, `/var/lib/osbc` and its `audit` and
`config` directories 0700 osbc, `/etc/osbc-api` 0750 root:osbc for the service's configuration, certificate and key, the spool
`/var/spool/osbc-apply` 2770 osbc, `/var/lib/osbc-license` 0700 root (the clock guard), `/var/spool/osbc-license` 2770 osbc (requests to acknowledge a clock rollback); the user osbc has the fixed id 250). The management service runs as **osbc, with no capabilities**;
it cannot install files, run commands or reach systemd. A configuration commit leaves a request in the spool; the helper `osbc-apply`
(started as root by `osbc-apply.path` when a request appears, in the group osbc, with no capabilities either) parses the configuration
again with the strict reader, renders and installs the Kamailio files, runs `kamailio -c`, restarts Kamailio (which waits for calls that are being set up, usually up to 20 seconds, at most two and a half minutes with emergency calls, and keeps those that are up: [KEEP-CALLS.md](KEEP-CALLS.md)) and writes the answer back.
A service that is taken over can at most ask for a valid configuration, which an administrator can do anyway; the helper applies at most one
request every 10 s (`-min-interval`, the time of the last is in `/var/lib/osbc-apply`), so it cannot be used to keep Kamailio restarting
in a loop, and every request is a line in the journal with the digest of its configuration and the outcome, written by a process the
service cannot influence: compare it with the audit log (`show logs apply` in the [console](CONSOLE.md)). On an SBC the installer or the command `setup` does the following; it is written here for a development host, where you are root:

1. `systemd-tmpfiles --create` (the directories).
2. Put the server certificate and key where you like, **owned by osbc**, the key mode 0600 (`install -m 0600 -o osbc -g osbc`; not in
   `/etc/osbc/tls`, which the signalling service's group can read) in `/etc/osbc-api`, and write `/etc/osbc-api/osbc-api.conf`:
   `OSBC_API_ARGS=-listen 192.0.2.10:8443 -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow 192.0.2.0/24`.
   `-listen` must be an address of this host, and `-allow` lists who may connect (everyone else is dropped at accept).
   [Below](#the-certificate-of-the-web-interface-and-the-api) is how to get a certificate with the right names.
3. As the service user, `runuser -u osbc -- osbc-audit keygen` makes the key that signs the audit log (`/var/lib/osbc/audit.key`, never
   overwritten), then `runuser -u osbc -- osbc-api user create -name NAME -role admin` reads the first administrator's password from
   standard input. The stores belong to osbc, so the host commands (`osbc-api user ...`, `osbc-audit ...`) are run as osbc; they need the
   service stopped (they own the stores while they run).
4. `systemctl enable --now osbc-apply.path osbc-api`. The service starts only once `/etc/osbc-api/osbc-api.conf` exists and does not restart
   after a mistake in its arguments or files (exit status 2). If `osbc-apply.path` is not active a commit times out after 31 minutes
   ("the helper did not answer").

Both units run in a sandbox (read-only file system except what each needs, no home directories, a private `/tmp` and `/dev`, no kernel
tunables or modules, no writable-executable memory, a system call filter, no capabilities, no new privileges). The helper may write
`/etc/kamailio`, `/etc/sysconfig` and the spool; the service only `/var/lib/osbc` and the spool.
`TestTheManagementServiceRunsUnderSystemdFromTheImage` boots the image with systemd and proves it: the service runs as osbc with no
capabilities, answers over TLS, its state is private, its audit key survives a restart, a commit goes through the spool to the helper
(started by the path unit) and the real check and restart of Kamailio, the audit log verifies, and the service user can neither write the
Kamailio configuration nor restart a service. Stopping the service waits for a change being applied (up to 11.5 minutes).

For development and tests `osbc-api serve -root DIR` applies in the service's own process (it must then run as root).

## The certificate of the web interface and the API

The service reads the files of `-cert` and `-key` once, when it starts. Browsers and API clients look at the subject alternative names of the certificate only, so it has to
hold every name and address the node is reached on: the node's own, and in a pair with `ha.management_vip` that address too. Each node of a pair has its own key and its own certificate, and
**both** certificates name the management address, because either node can answer on it. The key and the certificate are not part of the configuration and are not copied to the other node.

The [console](CONSOLE.md) of the SBC fills the names in: the addresses of the management link and the management address of the running configuration, the name of the
host, and what `names` adds (a DNS name for the node or for the management address, say). It uses the key that the node has. The key is never shown.

1. `certificate request names sbc.example.com` shows a signing request; have your authority sign it. From your own computer, `ssh osbcadmin@SBC certificate request names sbc.example.com > api.csr` saves it. The authority has to keep the alternative names of the request.
2. `certificate install paste` takes the signed certificate (the node's first, then the intermediates), or `certificate install usb FILE` from a USB medium; `certificate install usb FILE key FILE` takes a key too. The certificate is checked before it replaces anything: it is refused when the service would not start with it, a certificate of the chain is damaged, a management address is missing, it is not for a server, or its date is wrong. The web interface then restarts; if it does not start, the earlier certificate is put back.
   Do not do this while a configuration is being applied or waits to be confirmed: a confirmation whose time runs out while the service is away is reverted when it starts. On a pair do the standby first, and the active node when the standby is right. Calls are not affected.
3. `certificate check` looks at what is installed, at any time.

Without an authority, `certificate self-signed` makes a certificate for the same names that lasts two years, and uses it; the clients have to be told to trust it, for each node (`certificate show`). Before `ha.management_vip` is committed the running configuration does not have it: name it with `names`.

When the certificate in use does not name the management address, the alarm `tls.cert.name` is raised on that node ([ALARMS.md](ALARMS.md)). The alarms
`tls.cert.web.expiring` (30 days before) and `tls.cert.web.expired` watch the end date of the certificate the service serves: get a new one in the same steps. They end with the restart of step 3, not when the file is replaced.

## Boot behaviour

What starts when a node boots, and who decides it:

- The image enables the units every node needs (the firewall, `osbc-hostnet-boot`, the management and logging helpers). It does **not** enable `kamailio`, `rtpengine`, `osbc-ha` or the session database `valkey`: a node with no configuration (a new image) starts none of them.
- Once a configuration is live, the applier enables `kamailio` (and `rtpengine` when the relay is this host's own, not one on another host) with `systemctl enable`, on every successful apply, an identical one too, so a node whose enable failed gets it with the next apply. A reboot, including a node that the fence power-cycled, then brings the signalling and the media relay back by themselves. They start after `osbc-hostnet-boot` and the firewall (drop-ins `osbc-boot.conf`); the virtual addresses of a pair need not exist yet, because the image sets `ip_nonlocal_bind`. The signalling service runs on both nodes of a pair, the standby too. None of `kamailio`, `rtpengine` and `osbc-ha` starts at boot when `osbc-firewall.service` failed (an `ExecCondition` guard: a node never carries signalling, media or the virtual addresses with no rules; a skipped firewall is not a failed one). When a configuration moves the relay to another host, the applier disables the local `rtpengine`.
- `kamailio` and `rtpengine` are always started again when they end by themselves, after 1 and 2 seconds, however often that happens: systemd's limit of five starts in ten seconds, after which a unit stays down until somebody starts it, is off for both. A media relay that crashed is the alarm `media.relay.crashed`, and a signalling service that keeps restarting `signalling.restarting` ([ALARMS.md](ALARMS.md)).
- For a configuration with an `ha` section the applier enables `osbc-ha` and `valkey` the same way, and disables them when the section goes. `osbc-ha.service` has an `[Install]` section (`WantedBy=multi-user.target`): without it the unit is static and `systemctl enable` would link nothing. It starts after the network, `osbc-hostnet-boot` and the firewall, and only when `/etc/osbc-ha-runtime/runtime.json` exists.
- A node that boots always starts as a standby, with no virtual address and with no memory of having been active: it listens for the dead interval before it judges anything, and it never takes the active role while its peer says it is active (the active node keeps the addresses; a returning node never takes them back). It takes the role only by the rules of the pair: its peer is silent on both paths and the gateway answers (the peer is fenced first), or neither is active and it is the one that reaches the gateway, the lower id when both do. With a fence, node 2 waits about 45 seconds longer when it does not hear node 1 after its start ([why](HA-REPLICATION.md#two-nodes-that-start-at-the-same-time)).

## A pair: forming it, and taking over by hand

The rules behind these steps are in [HA-REPLICATION.md](HA-REPLICATION.md#forming-a-pair-and-taking-over-by-hand).

### Form a pair: the fence comes last

1. Make the key in the [console](CONSOLE.md) of one node (`ha key create`), show it there (`ha key show`), and type it in the console of the other node (`ha key enter`). Both nodes need the same key. On a host without the console: `runuser -u osbc-ha -- osbc-ha genkey /etc/osbc-ha/key`, and copy the file to the same place on the other node over a channel you trust (owner `osbc-ha`, mode 0600).
2. On **node 1**: commit the `ha` section **without `fence`** and with `on_fence_failure: hold`, and **confirm the commit**. Check that no commit waits for its confirmation any more. **From now until node 2 is there, no calls are taken**: node 1 has never heard node 2, so it stays a standby and raises `ha.pair.unformed`, with `promote` too. So have node 2 ready before you begin. If calls must run before node 2 is there, and node 2 is off or has no `ha` section yet, [take over by hand](#take-over-by-hand) on node 1; that is needed again after every start of `osbc-ha` until node 2 has joined. A commit that is not confirmed goes back by itself: node 1 is then a single node again and uses its addresses as before, beside a node 2 that takes the same ones. Two machines with one address break the calls.
3. Only then, on **node 2**: commit its `ha` section, also without `fence`, and confirm it.
4. Look at the Pair panel of the dashboard on **both** nodes: the other node must be `online` with both heartbeat paths up, and after a few seconds node 1 is active (or the node that was taken over on). `ha.heartbeat.refused` means that the keys differ or that both nodes have the same `node_id`.
5. Now add `fence` on each node, with the controller of the **other** one, and commit: first on the standby, wait until both paths are up again, and then on the active node. The active node hands its role over to take the setting (15 seconds to 2 minutes later). If you want `on_fence_failure: promote`, set it now.
6. Check on both nodes that `ha.pair.unformed` is not raised. It stays until the two have heard each other on **both** paths. From then on a node that goes silent is powered off and the other one takes over by itself.
7. **Test the power-off itself, in both directions, before calls run.** Switching the active node off by hand proves neither that the standby may power it off nor that it names the right machine. So, with both nodes running and no calls:
   1. Pull both heartbeat cables (the HA link and the second path) **at the active node**. The standby must keep its own cables, because it reaches the controller through them. On a virtual machine, disconnect the two network cards of the active node.
   2. The **active node must lose its power** within seconds, without anybody touching it, and then the standby must become active. Its journal says "is powered off: its controller confirms it".
   3. Put the cables back and switch the node on. It comes back as the standby: wait until both paths are up on both nodes.
   4. Repeat with the roles changed: now the other node is active and must lose its power.

   What it finds: if the **standby** goes dark instead, its `ha.fence` names its **own** controller and its own GUID or UUID, and it powers itself off when it is needed. The values in `ha.fence` are always those of the **other** node. A commit whose `system_uuid` or `system_guid` is that of the node itself is refused when the node can tell. When it cannot tell, the answer of the commit says so, and this test is what is left. (Only a commit that brings another machine or another type of fence is refused: a node that runs with such a fence already takes every other change, a new address of the controller too, and each apply writes a warning to the journal of `osbc-apply`.) **Two machines with the same UUID**, for example cloned VMs, cannot have a fence of this kind: give one of them another UUID (on Proxmox `qm set <vmid> --smbios1 uuid=...`, with the VM off), or, if that cannot be done, run the pair without a fence and take over by hand. Not every controller shows the same id as the machine, so the test stays necessary. If nothing loses its power, look at `ha.fence.failed` and its reason in the journal (rights, address, certificate).

If the fence or `promote` is there too early, no healthy node is lost and there are no two active nodes: a node does nothing about a peer that it never heard, and says so with `ha.pair.unformed`. The order of steps 2 and 3 has no such net: keep it.

### Change the addresses the pair talks over

For `ha.link` and `ha.second` (this node's address, or the peer's). From the first commit until the two nodes have heard each other on the new addresses, **neither node takes over by itself**: `ha.pair.unformed` is raised on both and names the path. If the active node dies in that time, a person has to [take over by hand](#take-over-by-hand). So have both changes ready, and do not leave the pair in between.

**Do it in a quiet hour.** A commit that changes an address of the link restarts the signalling service of that node. On the active node (step 3) the calls that are up go on, the ones that are being set up are waited for and then cut, and new calls are refused for a moment ([KEEP-CALLS.md](KEEP-CALLS.md)).

1. See on **both** nodes that the other one is `online` with both paths up, and that `ha.settings.pending` is not raised. If a node or its HA service started in the last two minutes, wait: the active node must first learn that the standby holds its configuration.
2. Change **one** path, on the **standby** first: its own address on the link, `local` and `peer`. Commit and confirm. The HA service starts again by itself; the other path must come up again.
3. Make the matching change on the **active** node, commit and confirm. It hands its role over (15 seconds to 2 minutes later) and starts again on the new addresses.
4. See both paths up on both nodes, and `ha.pair.unformed` gone. From then on the pair takes over by itself again.
5. Only then change the other path, in the same way.

If the changed path does not come up, one of the four addresses is wrong. `ha.pair.unformed` shows the addresses each node uses: `local` of the one must be `peer` of the other. Nobody is powered off meanwhile.

**The change stopped half way**: both nodes have the new address, the path stays down, and the active node raises `ha.settings.pending` (5 minutes after its commit). That happens when the standby started again shortly before the first commit, or started again or was away between the two: the configuration is replicated over the link, so the active node cannot learn that the standby holds it. When the changed path is the second one it does not happen. Nothing is lost: calls run, and no node is powered off. But nobody takes over by itself, so do not leave it. First see on both nodes that the **other** path is up and that no commit waits for its confirmation. Then:

1. On the **standby**: [restart the HA service](#restart-the-ha-service).
2. Wait until the dashboard of the **active** node shows the other node on the path that did not change: a few seconds.
3. On the **active** node: restart the HA service. It hands the role to the other node; new calls are refused for about a second.
4. See both paths up on both nodes, and `ha.pair.unformed` and `ha.settings.pending` gone, within about 10 seconds.

If nobody can restart a service there (a host without the console, and no root): commit the addresses of before on **both** nodes, wait until both paths are up and `ha.replica.behind` is gone, and make the change again from step 1 above, on the standby first.

### Restart the HA service

On the console of the node: `service restart ha`. On a host without the console, as root: `systemctl restart osbc-ha`. An active node hands its role to the other one first. With no other node to take it, calls are refused until this one is active again (about 6 seconds and the time of the fence), and a node that has to wait for a person stays a standby: so read the alarm that sent you here to the end.

### Change the key of a pair

Remove the fence first. A node that starts again on the **old** key knows its pair from before, does not hear the other node, which has the new key, and can power it off although it is healthy and carries the calls. Refused heartbeats are no proof of life, so they do not hold a fence back. Do this in a quiet hour: calls may be refused for some seconds in step 3.

1. Set `on_fence_failure: hold` (on the active node, if it is not so already), remove `fence` on **both** nodes, and confirm the commits. Wait until both run without it: about a minute, and `ha.settings.pending` is not raised.
2. Make the new key on one node (`ha key create`, `ha key show`) and type it on the other (`ha key enter`), without a restart in between. On a host without the console: put it in `/etc/osbc-ha/key` on **both** nodes (owner `osbc-ha`, mode 0600). What a node knew of the other one (that the pair had formed, that the other one was confirmed off) does not count with the new key.
3. [Restart the HA service](#restart-the-ha-service) on the standby, and right after that on the active node.
4. See on **both** nodes that the other one is `online` with both heartbeat paths up. `ha.heartbeat.refused` means that a node still runs on the old key.
5. Add `fence` again on each node, and set `on_fence_failure` back if you changed it. Check that `ha.pair.unformed` and `ha.sessions.unwritable` are not raised.

### Take over by hand

When: the active node is dead, and the standby raises `ha.fence.hold` or `ha.pair.unformed` and stays a standby. Also when node 2 has just started, node 1 is dead, and you do not want to wait the 51 seconds that node 2 leaves node 1 after a start (`ha.peer.lost` says so).

1. **Make sure that the other node is off.** Switch it off at its controller, or pull its power. A node that is only silent may still run: a cut cable looks the same from here. If it runs, two nodes are active and calls fail, 911 calls too.
2. Open the standby's **own** management address (the management address of the pair was on the dead node) and log in as an administrator.
3. Maintenance, **Take over by hand**: type `THE OTHER NODE IS POWERED OFF` and press the button. From the CLI: `api ha takeover {"confirm":"THE OTHER NODE IS POWERED OFF"}`.
4. If the management service does not run: `ha takeover` in the [console](CONSOLE.md) of the standby. On a host without the console: `osbc-ha takeover` as root. Both ask for the same words and are checked in the same way.
5. The node listens for the other one once more (3 seconds by default), tries the fence if there is one (up to 45 seconds), and becomes the active node. The page and the command say so, or say why not. To ask again while a takeover is under way changes nothing: it ends when the first one would have.
6. Keep the other node off until it is repaired. Check its heartbeat cables before you switch it on. It comes back as the standby.

If the standby raises `ha.pair.unformed` because it was not heard on the addresses set now, compare `ha.link` and `ha.second` of the two nodes before step 1: with a wrong address a **healthy** node is silent.

| The answer | What to do |
|---|---|
| node N is heard, or heartbeats of node N still arrive | it runs. If it is healthy, ask for a switchover; if not, power it off first |
| the controller of node N says that it is powered on | power it off, then take over again. If you stand in front of the machine and it **is** off, the controller is wrong: see below |
| this node is quiesced | Take calls again (`maintenance resume` in the console), then take over |
| this node does not reach its gateway | repair its network: it could not carry calls |

**The controller says "on" and the machine is off.** The words of a person do not count against a controller that says "on". The way out is to take the controller out of the configuration of **this** node:

1. Look again: the right machine, no power. If it runs, the next steps give two active nodes.
2. On this node, the standby, remove `ha.fence`, commit **and confirm**: a commit that is not confirmed goes back by itself, and brings the fence back with it. A standby takes that commit: the fence is its own part. Leave `on_fence_failure` as it is.
3. Wait until the HA service has started again without the fence. With a silent partner that takes about 30 seconds, and `ha.fence.failed` is gone then.
4. Take over by hand. If the answer still names the controller, wait a little and ask again.
5. Put `ha.fence` back when the other node is repaired and both nodes hear each other.

**The record.** `api ha takeover` and the page are in the audit log. A takeover is not held up when the audit log cannot take records (a full disk, for example): it is then missing there. A takeover from the console is there too, as `console.ha.takeover`. The journal of the HA service (`show logs ha` in the console) has every takeover that was asked, and what came of it.

If somebody restarts `osbc-ha` or the machine on this node while the other one is still off, take over again: the statement is not kept. After a **crash** of `osbc-ha` it is: the node asks the controller of the other one, and with no answer it is active again after some seconds ([HA-REPLICATION.md](HA-REPLICATION.md#a-crash-while-the-other-node-is-off)). Before you switch the other node on again, see that its heartbeat cables are in.

## When DNS does not answer

A trunk or an allowed source with a host name goes on working for a while when the name servers are silent, for two different times: calls **to** it for **7 days**, calls **from** it, 911 included, for **24 hours**. Both count from the last good answer, and a restart does not start them again. The rules are in [CONFIG.md](CONFIG.md) (Host names).

**Before it happens.** Enter the addresses of each carrier under `sources` of its trunk (ask the carrier for all of them). Its calls are then taken however long an outage lasts. This also covers a name server of your own that answers "does not exist" when the server behind it is down: that counts as an answer, and calls from the carrier would be refused after **1 hour**.

**When it happens.**

1. `trunk.dns` (for an allowed source `source.dns`) comes after 5 minutes. Its text says whether nobody answers or whether the name is said not to exist, and the time at which calls from it will be refused. When it says **write the name in full**, the trunk is written with a part of its name only (`trunk.site`), which is not completed with the search list of the host: enter the name it gives. When it also says that **the name moved shortly before**, it has two addresses: calls go to the new one, and to the old one when that does not take it (a call to 911 after any refusal but busy). Ask the carrier which one is right. A wrong new address costs each call 3 seconds, and an address that somebody else forged gets the calls first: enter the right address as the `host` of the trunk until DNS is back.
2. Repair DNS if you can: nothing else is to be done then, the alarms end within a minute.
3. If that will take longer than the time in the text, enter the last known addresses under `sources` (for an allowed source under `security.allowed_sources`) and commit. A commit restarts the signalling service: calls that are up are lost, so do it in a quiet hour, before the time in the text.
4. `dns.trust_ending` is the last call, 6 hours before the end. `dns.trust_ended` says that calls from it are refused now: step 3 brings them back.

The last known addresses are in `/var/lib/osbc-dns/addresses.json` of each node. A host that starts with its **clock far ahead** (by days) while DNS is silent takes those addresses for too old: it refuses calls from the carrier, and beyond 7 days it does not send calls **to** the trunk either, until the clock is right (within the first 6 hours after the start; the times are then measured again) or DNS answers. `sources` of the trunk avoid the first; an address as the `host` of the trunk avoids both. In a pair each node has its own: both signalling services run all the time and both ask DNS, so a node that takes over in an outage has the addresses and what is left of the times. A node that was installed or started for the first time during the outage has none.

`dns.not_kept` says that this file cannot be written: the disk is full, or read-only after an error. The addresses are kept in memory and nothing changes for the calls, but a restart of the host would lose them. The system log (tag `osbc-dns`) has the reason. A file `addresses.json.bad` beside it is one that could not be read, or not whole; it is only there for you to look at, and may be deleted.

`dns.stalled` says that the resolver itself does not finish its runs. Look in the system log for `osbc-dns`; a restart of the signalling service starts it again, and ends the calls that are up.

## The audit log: segments, retention, pruning

The active file `/var/lib/osbc/audit/audit.log` becomes a segment (`audit-<first record number>.log`) at 32 MiB. In the [console](CONSOLE.md), `audit verify` checks
all of them and the chain between them, and `audit segments` lists them. The service never deletes records. To free space, make sure that a
collector has them (below), and use `audit prune N`, which keeps the N newest segments and the active file. If `GET /v1/status` shows
`audit_rotation_failing`, free disk space or remove the file that is in the way of the next segment; nothing is lost meanwhile.

An anchor (`audit anchor`) kept elsewhere finds a pruned log only while the record it names is still in the log or is the newest record
the prune removed (the base). Take a new anchor after each prune.

## Forwarding the system logs (the journal)

The audit log above is forwarded as syslog; the system logs (the systemd journal) are shipped by the optional `osbc-logfwd.service` as OTLP logs over HTTPS to an OpenTelemetry
collector, which can export to Elasticsearch (Kibana) or Loki. It is enabled in the image and starts only when it has settings (`logship install usb` in the [console](CONSOLE.md)). Setting it up, the keys, what the
logs may contain and what happens when the collector is away: [MONITORING.md](MONITORING.md#shipping-the-journal-opentelemetry-elasticsearchkibana-loki). `show services`
and `show logs logfwd` say how it is doing.

## The host's license

See [LICENSING.md](LICENSING.md): in the [console](CONSOLE.md), `license host-id` for the license server, `license install paste` or `license install usb FILE`, `license show`,
and `show logs apply` for why a license was refused.

## Reading the journal

The journal is readable by root only, and nobody is root on an SBC. An administrator reads the logs of the services of the SBC in the [console](CONSOLE.md): `show logs apply`, `show logs signalling follow`, `show logs api since 2h lines 500`. Secrets are masked there. The image removes the ACLs that the distribution gives the groups `adm` and `wheel`, and nobody is a member of `systemd-journal` (membership reads the journal): do not add users to it. How long the journal is kept is `logging.retention_days` (`docs/CONFIG.md`, default 30 days, at least 7; lowering it deletes the older entries when journald restarts, so ship the journal off the machine first, and the audit record of the change says `retention_lowered=true`); with a log drive the size limit applies as well, and the first limit reached removes the oldest entries. Sealing and the log drive: `packaging/appliance/README.md`.

## Sending data to support

Make an encrypted support bundle ([SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md)): page **Support bundle**, `support make` in `osbc-cli`, or `support make` and `support export` in the [console](CONSOLE.md), also when the web interface is down. On a pair, make one on each node. It holds telephone numbers and locations of callers, and only TFTSR support can open it.

When none can be made, look at `show logs support` and `show disk` in the console. It needs 1 GiB of free disk.

## Forwarding the audit log to a collector

In the [console](CONSOLE.md), with the files on a USB medium: `audit collector set collector.example.org 6514 ca collector-ca.pem`
(and `certificate FILE key FILE` for a collector that asks for a client certificate). Without `ca` the authorities of the system are trusted. `audit collector off` ends it. On a development host the same is in `OSBC_API_ARGS` in `/etc/osbc-api/osbc-api.conf` (`-syslog-addr`, `-syslog-ca`, `-syslog-cert`, `-syslog-key`). Every file the forwarding and the alarm channels read (CA, certificate, key, secret) must be a plain file, **not a link** and **not writable by
group or others** (a file that decides whom the collector is taken for must not be changed by others): to trust the system's CAs leave `-syslog-ca` out
(`/etc/pki/tls/certs/ca-bundle.crt` is a link on RHEL: give the real file under `/etc/pki/ca-trust/extracted/pem/` if you want to name one). Where alarms go is
set in `/etc/osbc-api/alarms.json` ([ALARMS.md](ALARMS.md)); the audit collector is also a channel, named `syslog`. The collector's certificate must be valid for the name in the address (or `-syslog-server-name`); there is no way to
switch the check off. `GET /v1/status` shows `audit_forward`: `failing` means the collector cannot be reached or
trusted, or the log did not verify; `show logs api` gives the reason. If the position that was sent
is ahead of the log, someone rolled the log back or replaced it: use `audit verify`, and only then `audit forward-again`, which sends the log from its start. Keep the collector's copy: it is what an anchor is for.
