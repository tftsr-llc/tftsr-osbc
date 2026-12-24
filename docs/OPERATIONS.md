# Operations

To be written alongside the implementation (install, upgrade, HA, backup, troubleshooting).

## The management service (osbc-api) and its root helper (osbc-apply)

The image ships `osbc-api`, `osbc-apply`, `osbc-audit` and `osbc-render` in `/usr/sbin`, the units `osbc-api.service`, `osbc-apply.service`
and `osbc-apply.path`, the user `osbc` and `/usr/lib/tmpfiles.d/osbc.conf` (`/etc/osbc` 0710 root:kamailio, `/var/lib/osbc` and its `audit` and
`config` directories 0700 osbc, `/etc/osbc-api` 0750 root:osbc for the service's configuration, certificate and key, the spool
`/var/spool/osbc-apply` 2770 osbc, `/var/lib/osbc-license` 0700 root (the clock guard), `/var/spool/osbc-license` 2770 osbc (requests to acknowledge a clock rollback); the user osbc has the fixed id 250). The management service runs as **osbc, with no capabilities**;
it cannot install files, run commands or reach systemd. A configuration commit leaves a request in the spool; the helper `osbc-apply`
(started as root by `osbc-apply.path` when a request appears, in the group osbc, with no capabilities either) parses the configuration
again with the strict reader, renders and installs the Kamailio files, runs `kamailio -c`, restarts Kamailio and writes the answer back.
A service that is taken over can at most ask for a valid configuration, which an administrator can do anyway; the helper applies at most one
request every 10 s (`-min-interval`, the time of the last is in `/var/lib/osbc-apply`), so it cannot be used to keep Kamailio restarting
in a loop, and every request is a line in the journal with the digest of its configuration and the outcome, written by a process the
service cannot influence: compare it with the audit log (`journalctl -u osbc-apply`). Setting it up, as root:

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
   after a mistake in its arguments or files (exit status 2). If `osbc-apply.path` is not active a commit times out after 16 minutes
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

`osbc-api cert` (as root on the node, beside the running service) fills the names in: the addresses of the management link and the management address of the running configuration, the name of the
host, and what `-name` adds (a DNS name for the node or for the management address, say). It uses the key in `/etc/osbc-api/api.key` (`-key`), or makes one there when there is none, mode 0600 and owned by
`osbc`. The key is never printed. The names are printed on standard error; read them before you use the result.

1. Make a signing request, and have your authority sign it. The authority has to keep the alternative names of the request.
   `osbc-api cert request -name sbc.example.com > /root/api.csr`
2. Put the signed certificate (the node's first, then the intermediates) in `/root/api.crt` on the node, and check it. The check fails when the service would not start with the
   files, a certificate of the chain is damaged, a management address is missing, the certificate is not for a server, or its date is wrong; add `-name` for the DNS names you need. A date of the chain that is
   wrong is a warning. The check also fails when the running configuration cannot be read, because it could not look for the management address. On a new node, where nothing was committed yet, there is none to
   compare with: give the names with `-name` (`request` and `self-signed` need it too), and the check says that only those were checked.
   `osbc-api cert check -cert /root/api.crt`
3. Install it and restart the service. Do not do this while a configuration is being applied or waits to be confirmed: the stop waits for a change that is being applied, and a confirmation whose time runs out while
   the service is away is reverted when it starts. On a pair do the standby first, and the active node when the standby is right. Calls are not affected; the web interface is away for some seconds.
   `cp -p /etc/osbc-api/api.crt /root/api.crt.old`
   `cp -p /etc/osbc-api/api.key /root/api.key.old`
   `install -m 0644 -o osbc -g osbc /root/api.crt /etc/osbc-api/api.crt`
   `osbc-api cert check`
   `systemctl restart osbc-api`
   `systemctl status osbc-api`
   Repeat the `-name` of step 2 in this check when the node has no configuration yet. The check now looks at the installed files, and also that the service can read them: restart only when it passes. If the service is not running after the restart, put the two old files back with `cp -p` and restart it.
   Remove `/root/api.key.old` when all is well: it is a private key.

Without an authority, `osbc-api cert self-signed > /root/api.crt` in the place of step 1 makes a certificate for the same names that lasts two years; the clients have to be told to trust it, for each node. For a new
key, give `-key /etc/osbc-api/new.key` in steps 1 and 2; in step 3, after the two copies and together with the `install`, `mv /etc/osbc-api/new.key /etc/osbc-api/api.key`, and then the check and the restart. Before `ha.management_vip` is committed the running configuration does not have it: name it with `-name`.

When the certificate in use does not name the management address, the alarm `tls.cert.name` is raised on that node ([ALARMS.md](ALARMS.md)). The alarms
`tls.cert.web.expiring` (30 days before) and `tls.cert.web.expired` watch the end date of the certificate the service serves: get a new one in the same steps. They end with the restart of step 3, not when the file is replaced.

## Boot behaviour

What starts when a node boots, and who decides it:

- The image enables the units every node needs (the firewall, `osbc-hostnet-boot`, the management and logging helpers). It does **not** enable `kamailio`, `rtpengine`, `osbc-ha` or the session database `valkey`: a node with no configuration (a new image) starts none of them.
- Once a configuration is live, the applier enables `kamailio` (and `rtpengine` when the relay is this host's own, not one on another host) with `systemctl enable`, on every successful apply, an identical one too, so a node whose enable failed gets it with the next apply. A reboot, including a node that the fence power-cycled, then brings the signalling and the media relay back by themselves. They start after `osbc-hostnet-boot` and the firewall (drop-ins `osbc-boot.conf`); the virtual addresses of a pair need not exist yet, because the image sets `ip_nonlocal_bind`. The signalling service runs on both nodes of a pair, the standby too. None of `kamailio`, `rtpengine` and `osbc-ha` starts at boot when `osbc-firewall.service` failed (an `ExecCondition` guard: a node never carries signalling, media or the virtual addresses with no rules; a skipped firewall is not a failed one). When a configuration moves the relay to another host, the applier disables the local `rtpengine`.
- For a configuration with an `ha` section the applier enables `osbc-ha` and `valkey` the same way, and disables them when the section goes. `osbc-ha.service` has an `[Install]` section (`WantedBy=multi-user.target`): without it the unit is static and `systemctl enable` would link nothing. It starts after the network, `osbc-hostnet-boot` and the firewall, and only when `/etc/osbc-ha-runtime/runtime.json` exists.
- A node that boots always starts as a standby, with no virtual address and with no memory of having been active: it listens for the dead interval before it judges anything, and it never takes the active role while its peer says it is active (the active node keeps the addresses; a returning node never takes them back). It takes the role only by the rules of the pair: its peer is silent on both paths and the gateway answers (the peer is fenced first), or neither is active and it is the one that reaches the gateway, the lower id when both do.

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

The active file `/var/lib/osbc/audit/audit.log` becomes a segment (`audit-<first record number>.log`) at 32 MiB; `osbc-audit verify` checks
all of them and the chain between them. `osbc-audit segments` lists them. The service never deletes records. To free space, copy the
oldest segments away (they stay verifiable together with the log: keep the key), stop the service, and run
`osbc-audit prune -keep N -yes`, which keeps the N newest segments and the active file. If `GET /v1/status` shows
`audit_rotation_failing`, free disk space or remove the file that is in the way of the next segment; nothing is lost meanwhile.

An anchor (`osbc-audit head`) kept elsewhere finds a pruned log only while the record it names is still in the log or is the newest record
the prune removed (the base). Take a new anchor after each prune.

## Forwarding the system logs (the journal)

The audit log above is forwarded as syslog; the system logs (the systemd journal) are shipped by the optional `osbc-logfwd.service` as OTLP logs over HTTPS to an OpenTelemetry
collector, which can export to Elasticsearch (Kibana) or Loki. It is enabled in the image and starts only when `/etc/osbc-logfwd/logship.json` exists. Setting it up, the keys, what the
logs may contain and what happens when the collector is away: [MONITORING.md](MONITORING.md#shipping-the-journal-opentelemetry-elasticsearchkibana-loki). `systemctl status osbc-logfwd`,
`journalctl -u osbc-logfwd` and `/var/lib/osbc-logfwd/status.json` say how it is doing; `runuser -u osbc-logfwd -- osbc-logfwd check` checks the configuration.

## The host's license

See [LICENSING.md](LICENSING.md): `osbc-license host-id` for the license server, the file in `/etc/osbc-license/license.lic`, `osbc-license show`,
and `journalctl -u osbc-apply` for why a license was refused.

## Reading the journal

The journal is readable by root only: on the appliance the administrator (`osbcadmin`, in the group `wheel`) reads it with `sudo journalctl` (`sudo journalctl -u osbc-apply`, `sudo journalctl -u kamailio -f`). The image removes the ACLs that the distribution gives the groups `adm` and `wheel`, and nobody is a member of `systemd-journal` (membership reads the journal): do not add users to it. How long the journal is kept is `logging.retention_days` (`docs/CONFIG.md`, default 30 days, at least 7; lowering it deletes the older entries when journald restarts, so ship the journal off the machine first, and the audit record of the change says `retention_lowered=true`); with a log drive the size limit applies as well, and the first limit reached removes the oldest entries. Sealing and the log drive: `packaging/appliance/README.md`.

## Sending data to support

Make an encrypted support bundle ([SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md)): page **Support bundle**, `support make` in `osbc-cli`, or `osbc-support make` as root on the SBC when `osbc-api` is down. On a pair, make one on each node. It holds telephone numbers and locations of callers, and only TFTSR support can open it.

When none can be made, look at `systemctl status osbc-support.path osbc-support.service` and `journalctl -u osbc-support`. It needs 1 GiB of free disk.

## Forwarding the audit log to a collector

Add to `OSBC_API_ARGS` in `/etc/osbc-api/osbc-api.conf`: `-syslog-addr collector.example.org:6514 -syslog-ca /etc/osbc-api/collector-ca.pem`
(and `-syslog-cert FILE -syslog-key FILE` for a collector that asks for a client certificate; the key mode 0600, owned by the service user `osbc`, outside
`/etc/osbc/tls`). Every file the forwarding and the alarm channels read (CA, certificate, key, secret) must be a plain file, **not a link** and **not writable by
group or others** (a file that decides whom the collector is taken for must not be changed by others): to trust the system's CAs leave `-syslog-ca` out
(`/etc/pki/tls/certs/ca-bundle.crt` is a link on RHEL: give the real file under `/etc/pki/ca-trust/extracted/pem/` if you want to name one). Where alarms go is
set in `/etc/osbc-api/alarms.json` ([ALARMS.md](ALARMS.md)); the audit collector is also a channel, named `syslog`. The collector's certificate must be valid for the name in the address (or `-syslog-server-name`); there is no way to
switch the check off. Restart the service. `GET /v1/status` shows `audit_forward`: `failing` means the collector cannot be reached or
trusted, or the log did not verify; read the service's output (`journalctl -u osbc-api`) for the reason. If the position in
`/var/lib/osbc/forward.state` is ahead of the log, someone rolled the log back or replaced it: run `osbc-audit verify` before you remove the
file. Keep the collector's copy: it is what an anchor is for.
