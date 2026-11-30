# Operations

To be written alongside the implementation (install, upgrade, HA, backup, troubleshooting).

## The management service (osbc-api)

The image ships `osbc-api`, `osbc-audit` and `osbc-render` in `/usr/sbin`, the unit `osbc-api.service` and `/usr/lib/tmpfiles.d/osbc.conf`
(`/etc/osbc` 0750 root:kamailio, `/var/lib/osbc` and its `audit` and `config` directories 0700 root). Setting it up, as root:

1. `systemd-tmpfiles --create` (the directories).
2. Put the server certificate and key where you like (the key 0600) and write `/etc/osbc/osbc-api.conf`:
   `OSBC_API_ARGS=-listen 192.0.2.10:8443 -cert /etc/osbc/api.crt -key /etc/osbc/api.key -allow 192.0.2.0/24`. Create the file and the key
   with `install -m 0600 -o root -g root` and keep them out of `/etc/osbc/tls`: the signalling service's group can read that directory,
   and the API refuses a key that is readable by any group.
   `-listen` must be an address of this host, and `-allow` lists who may connect (everyone else is dropped at accept).
3. `osbc-audit keygen` makes the key that signs the audit log (`/etc/osbc/audit.key`, never overwritten; the service's sandbox cannot make it), then
   `osbc-api user create -name NAME -role admin` reads the first administrator's password from standard input. These host commands
   need the service stopped (they own the stores while they run).
4. `systemctl enable --now osbc-api`. The unit starts only once `/etc/osbc/osbc-api.conf` exists, and does not restart after a mistake in its arguments or files (exit status 2).

The service runs as root, because a commit installs files under `/etc/kamailio` and `/etc/sysconfig` and restarts Kamailio, inside a
sandbox: read-only file system except `/var/lib/osbc`, `/etc/kamailio` and `/etc/sysconfig`, no home directories, a private `/tmp` and
`/dev`, no kernel tunables or modules, no writable-executable memory, only unix, IP and netlink sockets, no capabilities at all, a system call filter, no new privileges. A root process that can talk to systemd can still start any unit, so this limits a bug's reach but is not containment: the unprivileged API with a root helper (roadmap) is.
`TestTheManagementServiceRunsUnderSystemdFromTheImage` boots the image with systemd and proves it: the service answers over TLS, the
state is private, the audit key survives a restart, a configuration commit goes through the real check and restart of Kamailio, and the
audit log verifies. Stopping the service waits for a change being applied (up to 6 minutes).

## The audit log: segments, retention, pruning

The active file `/var/lib/osbc/audit/audit.log` becomes a segment (`audit-<first record number>.log`) at 32 MiB; `osbc-audit verify` checks
all of them and the chain between them. `osbc-audit segments` lists them. The service never deletes records. To free space, copy the
oldest segments away (they stay verifiable together with the log: keep the key), stop the service, and run
`osbc-audit prune -keep N -yes`, which keeps the N newest segments and the active file. If `GET /v1/status` shows
`audit_rotation_failing`, free disk space or remove the file that is in the way of the next segment; nothing is lost meanwhile.

An anchor (`osbc-audit head`) kept elsewhere finds a pruned log only while the record it names is still in the log or is the newest record
the prune removed (the base). Take a new anchor after each prune.

## Forwarding the audit log to a collector

Add to `OSBC_API_ARGS` in `/etc/osbc/osbc-api.conf`: `-syslog-addr collector.example.org:6514 -syslog-ca /etc/osbc/collector-ca.pem`
(and `-syslog-cert FILE -syslog-key FILE` for a collector that asks for a client certificate; the key mode 0600, owned by root, outside
`/etc/osbc/tls`). The collector's certificate must be valid for the name in the address (or `-syslog-server-name`); there is no way to
switch the check off. Restart the service. `GET /v1/status` shows `audit_forward`: `failing` means the collector cannot be reached or
trusted, or the log did not verify; read the service's output (`journalctl -u osbc-api`) for the reason. If the position in
`/var/lib/osbc/forward.state` is ahead of the log, someone rolled the log back or replaced it: run `osbc-audit verify` before you remove the
file. Keep the collector's copy: it is what an anchor is for.
