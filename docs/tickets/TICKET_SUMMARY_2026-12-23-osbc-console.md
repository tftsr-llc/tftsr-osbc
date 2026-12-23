# OSBC console: osbcadmin gets a fixed set of SBC commands, and no shell

## Description

The owner decided on 2026-12-23: osbcadmin is restricted to SBC commands and can never become root; the operating system and the services below the SBC are not open to
direct access; no root login exists, and a damaged system is reinstalled from the ISO and its configuration restored from a backup. Network tools (ping, port check, scan,
capture, SIP check, over UDP too) are allowed, as commands of the console and never as the programs themselves. A user of the web interface can get SSH keys and then
lands in the console under their own name and role.

Until now osbcadmin was in the group wheel with `NOPASSWD:ALL` and had /bin/bash, on the ISO and on the virtual machine image.

### Inventory: what an operator is told to do on the host today, and what replaces it

Places: M = the User's Manual (chapter:line), D = docs, C = texts in the code. "web" means that a page of the web interface does it already.

| Host command today | What for | Where | Replaced by |
|---|---|---|---|
| `dd` of the ISO, commands on the operator's own computer | make the medium | M 03, INSTALL | stays: it is not on the SBC |
| `sudo`, `sudo su` | rights | M 03:137, INSTALL, README | nothing: there is no root |
| `journalctl -u UNIT`, `-n`, `--since`, `--until`, `-f` | logs | M 03:144, 11:262, 12:110, 14:66-78, 14:111, 17:76; OPERATIONS, UPGRADE, README | `show logs SERVICE [lines N] [since T] [until T] [follow]` |
| `systemctl status`, `--failed`, `is-active` | state of the services | M 14:39-40, 11:178, 17:75 | `show status`, `show services` |
| `systemctl restart osbc-api`, `osbc-ha`, `chronyd`, `osbc-logfwd` ... | restart | M 05:63, 05:81, 13:119; C ha/settings.go | `service restart SERVICE` |
| `systemctl enable --now osbc-api` | start of the web interface at the first setup | OPERATIONS | done by the installer and by `setup` |
| `osbc-license host-id`, `show` | license | M 05:10, 05:23; LICENSING | `license host-id`, `license show`, web |
| `install license.lic /etc/osbc-license` | put the license in place | M 05:17, LICENSING 34-51 | `license install`, web |
| editing `/etc/chrony.conf`, `chronyc sources` | time | M 05:52-63, 14:89 | `time show`, `time sync`, `time set`. The servers are fixed by the license rule (every upgrade puts them back) |
| copy of `/etc/osbc-api/api.crt` | trust the web interface | M 04:70 | `certificate show` |
| `osbc-api cert request`, `self-signed`, `check`; `install api.crt api.key` | certificate of the web interface | M 05:79-81; OPERATIONS; API; C alarms.go | `certificate request`, `self-signed`, `check`, `install` |
| editing `/etc/osbc-api/osbc-api.conf` | listen address, clients | M 05:90-93 | `network web-address`, `network web-allow` |
| `systemctl stop osbc-api; runuser -u osbc -- osbc-api user reset` | lost password of a web administrator | M 05:126-136; API 73-113 | `user reset NAME`, `user list` |
| `osbc-logdisk /dev/sdb` | log disk | M 05:161; README | `logdisk list`, `logdisk use DISK` |
| `cat /root/journal-verification-key`, `rm` | key that proves the journal | README | `logdisk key show`, `logdisk key delete` |
| `osbc-audit verify`, `segments`, `prune` | audit log | M 05:179; OPERATIONS; C routes.go, auditfwd | `audit verify`, `audit segments`, `audit prune N` |
| `nft list table inet osbc` | firewall rules | M 06:100, 14:86; CONFIG | `show firewall` |
| `nft delete table inet osbc` | a wrong rule locked everybody out | M 06:106; C hostnet | `network web-allow`, `config rollback N`. Removing the firewall is not offered |
| `ss -lunpt`, `ip addr` | ports, addresses | M 14:88 | `show ports`, `show addresses`, `show links`, `show routes` |
| `osbc-ha genkey`, base64, copy, `chown` | key of the pair | M 11:111-130; alarm-actions:95 | `ha key create`, `ha key show`, `ha key enter` |
| `systemctl disable --now osbc-ha` | take a node out of the pair | M 11:164-178 | `ha leave`, `ha join` |
| `osbc-ha takeover` (branch of the HA takeover) | the other node is dead | C ha/takeover.go | `ha takeover` (in the table; it says so until that branch is merged) |
| `osbc-maint resume` | take calls when the web interface is gone | M 12:43; MAINTENANCE; C maintenance.go | `maintenance resume`; also `quiesce`, `status` |
| `reboot`, `poweroff` | restart, power off | M 12:55, 12:61 | `restart`, `poweroff` |
| `mount -o ro,... ISO`, `osbc-upgrade verify`, `apply`, `umount` | upgrade | M 12:98-102; UPGRADE; C gui lib.js | `upgrade verify usb`, `upgrade apply usb` (or `upload`: the image that the web interface took). The console mounts |
| `osbc-upgrade recover` | finish an interrupted upgrade | M 12:116; UPGRADE | `upgrade recover`, `upgrade status` |
| copies of /etc/osbc/tls, /etc/osbc-api, /etc/osbc-ha, /etc/osbc-capture | backup | M 12:141-156 | `backup create`, `backup restore FILE` (USB, encrypted with a passphrase) |
| `osbc-api first-config`, files under /var/lib/osbc | configuration by hand | OPERATIONS, CONFIG 486, 537 | `setup`, `config export`, `import`, `versions`, `rollback` |
| `logship.json`, `osbc-logfwd check` | sending the journal away | M 13:104-119; MONITORING 156, 238 | `logship install usb`, `logship show`, `logship off`, `show logs logfwd` |
| `-syslog-addr ...` in `/etc/osbc-api/osbc-api.conf` | sending the audit log away | OPERATIONS | `audit collector set HOST PORT [ca FILE] [certificate FILE key FILE]`, `audit collector off` |
| `rm /var/lib/osbc/forward.state` | the forwarding stopped at a log that was put back | OPERATIONS; C auditfwd | `audit forward-again` |
| `osbc-audit head` | an anchor of the audit log | OPERATIONS, API | `audit anchor` |
| `localectl`, `/etc/vconsole.conf` | the keyboard of the machine | the installer | `console keyboard list`, `console keyboard set LAYOUT` |
| BMC credentials in /etc/osbc-ha | fencing | M 11:64 | web (Files) |
| `osbc-api user create`, `osbc-audit keygen` | first setup | OPERATIONS | the installer, `setup` |
| `kamcmd` | look into the signalling service | EMERGENCY:48 | `show status`, `net sip-check`; direct access is not offered |
| `ping`, `traceroute`, `dig`, `telnet`, `nmap`, `tcpdump` | network faults | new | the group `net` |
| cloud-init user data (`runcmd`, users) | first start of the VM image | README | address, host name and SSH key only (`cidata` drive), then `setup` |

Commands of branches that merge later have their place in the table: `ha takeover` (HA takeover) and the group `upgrade` (key of the packages).

## Acceptance Criteria

- The login of osbcadmin, on the console and over SSH, reaches one program with a fixed table of commands; nothing else can be started from it, by any input.
- osbcadmin is in no privileged group; no sudo, su or other setuid program is left in the image; root and every other account cannot log in.
- Every command, also a refused one, is in the audit log with user, source and time, and without secrets.
- No emergency shell, debug shell, GRUB editing or cloud-init command gives root.
- An upgrade of an older release closes the same ways without locking the operator out; going back to the older release gives its own way in back.
- A test image with root access is made only on request, carries `-test` in its name, says so at login and in the status, and cannot be released.
- Network tools cannot harm calls: limits on rate, hosts, ports, time, size and number at once; no media payload and no keys in a capture.
- A web user with an SSH key lands in the console as themselves, with the permissions of their role, and loses the right at once when the user, key or role goes.

## Work Implemented

- **The console** (`cmd/osbc-console`, `internal/console`): the login shell of osbcadmin and the forced command of every SSH key. It has no rights, starts no program, parses a line into a command of the fixed table with typed arguments, and asks the root helper over a local socket. A signal or a crash ends the login.
- **The root helper** (`cmd/osbc-console-helper`, `internal/console/host`): one process for one command, started by systemd from `osbc-console.socket`. Its own table, its own check of every argument, programs by fixed paths with arguments made here. Who the caller is and what they may do is looked up for each command, and every five seconds for one that runs. Why a socket and not sudo or a setuid program: the caller hands over a checked document and nothing else, no environment, no descriptors, no terminal, no working folder.
- **Audit**: every command goes through a spool into the audit log of the product, also while the management service is down (`internal/console/spool`).
- **Network tools** (`internal/console/nettool`), written for this product and run as a user whose one right is raw packets: ping, trace-route, lookup, port check (TCP, UDP, TLS), scan, SIP check, capture without media.
- **Configuration and maintenance without the management service**: `osbc-api config ...`, `osbc-maint quiesce`; backup with a passphrase; collectors of the audit log and the journal; keyboard; the address on the screen above the login.
- **SSH keys of the users**: own parser (`internal/sshkey`), store beside the users, API, `osbc-cli`, the pages Users and tokens and Account, copy to the standby in a message of its own. One SSH account and one file of keys that root writes, each key with its forced command: no account of the system for a user, no program that sshd asks at a login, and it works when the management service is down.
- **The system is closed** (`internal/console/host/lockdown.go`, the package `osbc`, image, ISO): no sudo, no cloud-init, no setuid program that helps, locked accounts, no emergency shell, no debug shell, locked boot menu, Ctrl-Alt-Del and SysRq without effect, a guest agent that runs nothing. An upgraded SBC keeps its keys and is closed only after the console was seen to answer; what was changed is kept so that an older release gets its login back.
- **First start of the image** (`internal/console/seed`): host name, address, name servers and SSH keys from the drive of the hypervisor, by a strict reader.
- **Test images**: `OSBC_TEST_ACCESS=1`, `-test` in the name, a text at login and in `show status`; `check-appliance.sh` and the ISO build refuse one as a release.
- **Texts**: alarms, errors, pages, OPERATIONS, INSTALL, UPGRADE, README of the appliance and the other documents name the commands of the console; new: [CONSOLE.md](../CONSOLE.md). For the User's Manual the inventory above is the table old to new; chapter 3 also needs the new sentence of the installer about the SSH key.
- Left for branches that merge later: `support bundle` (its action says that this release has none), the action behind `ha takeover`.

## Testing Needed

Done here: unit tests of every part, among them attempts to break out (metacharacters, options, control characters, NUL, very long lines, command strings of ssh, environment, links, hostile media, answers with terminal codes, forged records, keys with options), formatting, vet, lint, shellcheck. **Nothing was run on a real system yet.** To do:

1. Build the image and the ISO, `check-appliance.sh` on both; the same for a test image, and that each release check refuses it.
2. In a VM, BIOS and UEFI: login on the screen, the serial line and SSH; `ssh host COMMAND`, `scp`, `sftp`, `-L`, `-R`, `-D`, `-A`, `-X`, `-w`; SELinux enforcing with no denial (the console as a login shell and the helper are the parts to watch).
3. The boot: edit the menu, a damaged root file system, a unit that fails, Ctrl-Alt-Del, SysRq, `init=/bin/bash`.
4. Installation from the ISO, no shell on any terminal; the first start of the qcow2 on Proxmox with a cloud-init drive, also with `runcmd` and users in it; `setup`.
5. Upgrade of an SBC of the release before this one: keys taken over, sudo and shell gone; a forced failure and its rollback; back to the older release with its shell; an SBC whose osbcadmin has no key.
6. Every command once on a single SBC and on a pair, with the management service stopped too; the audit log of each.
7. Network tools while calls run: load, ping, scan and capture at their limits, no lost packet of a call.
8. SSH keys of users: each role, deleted user, removed key, lowered role during a session; the pair, with a standby of the older release; the dialog in a browser (keyboard and screen reader too).
9. Backup on a USB stick, reinstallation, restore.
