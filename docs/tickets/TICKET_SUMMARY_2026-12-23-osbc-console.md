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
- **After the first two reviews** (the ids of the commits are in the history of the branch):
  - A pasted text ends only when nothing more comes; what follows it is never a command or an answer. Adding a key asks, with its fingerprint. Every read has the limit of 15 minutes.
  - The start file on the EFI partition is closed too, or the closing fails (on a machine started by the BIOS, and on a system that is closed already, it is told instead). A closing that was cut off is completed, a removed key stays removed after a way back, every account is closed or named, the settings of sshd are compared as a whole, an unknown boot menu is an alarm (`system.boot.open`) and a line in `show status`.
  - A role that is lowered ends a running command. A reader who stands still is dropped after 30 seconds and holds up no change; places at once for each key, for all users, and kept free for osbcadmin and the screen.
  - Commits from the console have every gate of the service, and the store refuses when a gate is not set. A configuration, a backup, a certificate and the files of the collector are checked first and put back when the web interface does not answer. The listen address and the networks allowed follow the configuration. A change of the network over SSH waits for `config confirm` from a new login. An open edit of the web interface stays.
  - A backup names its machine; the present valid license stays; another machine's needs `other-node`.
  - No UDP to a port of a peer that can have audio, by any tool, and nothing when the peers are not known. `sip-check trunk` refuses on a standby. Captures have a filter in the kernel, a check of the free space and a timer that deletes them.
  - A key is one login's, in the API, the console, `setup` and the drive of the hypervisor. The page Users and tokens lists the keys of osbcadmin and removes one.
  - Captures and encrypted backups can be downloaded on the page Maintenance (one at a time, 10 MB a second, audited). `show alarms`.
- **After the second look at the closing**: a setting of the SSH service that lets nobody in stops the closing as well. On a system that is closed already no check of it can fail an upgrade or its way back: it goes on, with the alarm `system.close.unchecked` and the line `NOT CHECKED` in `show status`; settings of SSH that are wrong are not loaded. A key that is with osbcadmin and with a user opens as osbcadmin. The forced command of a key of osbcadmin has its fingerprint, which is looked up for every command and is in the records; removing the key ends an open login. The last key is not removed without a password, in the console too. The reason of a failed closing is in the message of the upgrade. A download ends with the session or the permission. A terminal that marks a paste says where it ends.
- **After the second look at the network and the configuration**:
  - One journal (`/var/lib/osbc-console/waits.json`) for every change of the console: the settings of the web interface, the version, and each file with whether there was one before. It is on the disk before anything is changed; without it nothing is changed. A change that waits, that was cut off by a crash or a loss of power, or that failed after its commit is taken back by the same code: the files first, then the configuration, then the web interface. `osbc-console-boot.service` puts the files back before the services start; the timer does the rest.
  - A restart takes a change that waits back at once; only a login with a number above the highest one at the time of the change confirms; a commit of the web interface is never confirmed or taken back by the console, except by `network revert`.
  - The web interface takes a connection from its own address, so the check of the console works with every access list (a request from there still needs to be in the list).
  - A restore beside the same configuration loads the certificates without a restart (`osbc-api config load-tls`); files that do not match are refused, and everything goes back.
  - A change of a heartbeat path is refused when the pair service runs and gives no answer; with no service it is made after one wait, with `ha_paths=unchecked` in the audit record of the console and of the web interface.
  - While `system.close.unchecked` is up, the closing runs again at each start (`osbc-console-lockdown-again.service`). A capture says what its filter leaves out, and shows ICMP with a port.
- **After the third look**:
  - Whenever no way back is being made, the files under `/etc/osbc/tls` are those of the configuration in force, so that the signalling service can start. A start leaves the certificates of a change that waits; the other files go back before their services start. The way back puts the earlier certificates in place, then the configuration at once; when that does not go back, the certificates of the change return. Both are kept beside each other (`.was-`, `.chg-`) until the journal ends. New certificates go after the configuration that names them (`osbc-api config state` lists them).
  - A restore repairs a signalling service that is down: the pairs are checked, the files stay, the service is started. A service that is only stopped stays so when it is not enabled, on a quiesced node, and on a node of a pair that is not known to be active.
  - While a change waits, no other command with the lock for changes runs, except `config confirm`, `network revert`, `service restart`, `ha switchover`, `ha takeover`, the clock and `console key remove`; the web interface refuses files and channels with 409 `console_change_waits`.
  - The journal has a format number. A journal that is damaged or of another format is not guessed at: nothing is touched, no change is made, the alarm is raised, and `network revert` ends it.
  - After five tries `config.takeback.failed` is raised, and the console tries again each hour. The journal stays until the change is back or another configuration is committed.
  - A take-back that began is in the journal: nobody can confirm the change after that. The way back waits 11 seconds and tries once more when the helper refuses.
  - The end of a journal is on the disk before the earlier files go. What a cut left (`.was-*`, half-written files) is removed at the next change and at each start. `certificate install` uses the journal.
- **After the last look**:
  - The web interface cannot confirm a change whose way back has begun, or whose journal is damaged (409 `console_change_waits`), and starts no upgrade while a change of the console waits or is being taken back.
  - After a change that was given up the console refuses only what has files that the change can have too. The table is in docs/CONSOLE.md; a test has every command of the console in it, and fails for a new one that is not.
  - An upgrade is possible after the five tries. It touches neither the journal nor the files under `/etc/osbc/tls`, on its way and on its way back; the hourly try waits for its end. With a damaged journal it is possible when the configuration is at rest, else in the console half an hour after the alarm, so that no state is left in which only a new installation helps.
  - `console key remove` works at any time; the last key without a password stays. `console key add` works after a change was given up.
  - A commit whose outcome is not known (the intent in the store) is in `osbc-api config state` as `unfinished`. The certificates and the journal stay until the management service has put the recorded configuration in force again.
- **New alarms of this branch**, for the MIB of the SNMP module (none has a key beside its id):

  | Id | Severity | Raised while |
  |---|---|---|
  | `system.boot.open` | major | the boot menu is not the one of the SBC and can be edited |
  | `system.close.unchecked` | major | not all of a closed system could be checked or closed again |
  | `config.takeback.failed` | major | a change of the console could not be taken back as a whole |

- **What comes behind an answer** (`y`, the sentence of `ha takeover`, a password, a pasted text) is thrown away and the command refused, also when the machine was paused meanwhile, and when the terminal cannot be watched. The look takes 0.3 seconds behind `y` and 1 second behind the others. The first line at the prompt after such a command is not run by an Enter that comes with it. The same in `osbc-cli`. Tests run both programs on a real terminal (a pty), with pauses by SIGSTOP.
- **The questions of `setup` and of the installer**: the second byte of a CR LF or CR NUL does not answer the next question, also when it comes late: an empty line in the first second behind a question asks it again. What was typed or pasted before a question is thrown away, and the screen says so. Tests answer every question on a real terminal and compare the result.
  An empty line that came at once is asked again with the reason, once per question. "Nothing was changed" and "nothing was erased" are said only as long as no installation has begun to write a disk.
- **The records of the console reach the audit log**: the helper wrote them so that only root could read them, and the management service took them for forged ones and removed them. They were in the journal only. Found on a virtual machine; the file mode no longer depends on the umask, and a record of root that cannot be read stays and is reported. Records that such a build left behind are opened to the management service when the console writes the next one.
  A refused file leaves a line in the journal and a record in the audit log, and there is one alarm with a count (`audit.console.records`), also when records have waited for ten minutes.
- **A refused line is refused once** on the screen, not twice.
- **Integration tests** take the image from `OSBC_SBC_IMAGE` at run time. When it is set, a missing image is a failure and not a skip. `make integration` has every package with such tests, and a test keeps it so.
- **`service restart`** asks afterwards whether the service runs. It says when the service is not in use on this SBC, or did not start; both count as a failure.
- **SNMP** (merged from main): the console restarts and shows the service `snmp`, and a backup has the password files of `/etc/osbc-snmp-keys`. The user `osbc-console` has the number 264, because 263 is the one of `osbc-snmp`. Nothing changes the number on a machine built from this branch before the merge: there is none, and nothing was released.
- **Merge notes**:
  - The support bundle in the console, since the merge with main: `support contents`, `make`, `status`, `export` (USB) and `delete`. Left for branches that merge later: the action behind `ha takeover`.
  - With `fix/ha-first-fence` (contact of the pair is proven again after a change of its addresses): `peer.paths[].unproven` belongs into the HA status of the console, in the words that the dashboard has for it.

**Files for a USB medium, test packages and the login screen (follow-up).**

- `config export usb`, `backup create`, `net capture-export` and `support export` use one function. It writes `NAME.part`, unmounts the medium, mounts it again for reading only, compares the SHA-256 with the source, and renames the file only then. The time goes with the size. What was cut off is removed at once, or by the next copy. `osbc-support copy` is gone: the console was its only user.
- When the `.part` cannot be removed (the medium was pulled out, or takes no more), the person and the audit record (`left`) are told that it can still be on the medium, and that it is not encrypted when it is a capture or a configuration. A removal counts only when the medium has confirmed it.
- The records at the end of `support make` and `support export` have the id and the SHA-256 of the bundle; every export has the SHA-256 of its file, from the moment the check on the medium has passed. When only the last write or the unmounting fails, the message says that the file is on the medium.
- `support export` says when a bundle is still being made, waits, or is being deleted.
- The package of a test build is `osbc-X.Y.Z-0.test`, older for rpm than the release X.Y.Z. The build of the package and of the ISO check it, and an upgrade refuses a medium whose mark (`test`) and package do not agree. The kept copy of the release that runs is not checked for it, so that hosts with older test releases can still be upgraded.
- The screen above the login shows OSBC and its version, before the set-up too. The greeting of SSH shows OSBC without the version, which would help an attacker. `check-appliance.sh` refuses an image that names the operating system or its kernel there, or the version over SSH.
- The kernel writes only its errors over the login. The rest is in the journal, as before.
- `last-use.json` of a support bundle is a list. Before, the use of a key was removed when letters of its fingerprint looked like the name of a secret.
- When the waiting for `support make` is ended (Ctrl-C, a lost login), the record at the end names the bundle and says that it is still being made, or was asked for and had not begun. One that is done by then is named as after a success. Requests of others and older ones are not named.
- Tests that were missing: a file of the console is not sent when its record cannot be written; the names of waiting records; no part `console` in a bundle when a file with secrets cannot be read.

## Testing Needed

Done here: unit tests of every part, among them attempts to break out (metacharacters, options, control characters, NUL, very long lines, command strings of ssh, environment, links, hostile media, answers with terminal codes, forged records, keys with options), formatting, vet, lint, shellcheck. **Nothing was run on a real system yet.** To do:

1. Before each release, by `make release-check`, which the workflow of a release tag runs: `OSBC_EVERY_CUT=1 go test -run TestEveryCutEndsWhole ./internal/console/host`. It makes a loss of power at every place of a restore and at every place of its way back. The normal run makes all of the first and one in nine of the second, and always those where the configuration goes back.
2. Build the image and the ISO, `check-appliance.sh` on both; the same for a test image, and that each release check refuses it.
3. In a VM, BIOS and UEFI: login on the screen, the serial line and SSH; `ssh host COMMAND`, `scp`, `sftp`, `-L`, `-R`, `-D`, `-A`, `-X`, `-w`; SELinux enforcing with no denial (the console as a login shell and the helper are the parts to watch).
4. The boot: edit the menu, a damaged root file system, a unit that fails, Ctrl-Alt-Del, SysRq, `init=/bin/bash`.
5. Installation from the ISO, no shell on any terminal; the first start of the qcow2 on Proxmox with a cloud-init drive, also with `runcmd` and users in it; `setup`.
6. Upgrade of an SBC of the release before this one: keys taken over, sudo and shell gone; a forced failure and its rollback; back to the older release with its shell; an SBC whose osbcadmin has no key.
7. Every command once on a single SBC and on a pair, with the management service stopped too; the audit log of each.
8. Network tools while calls run: load, ping, scan and capture at their limits, no lost packet of a call.
9. SSH keys of users: each role, deleted user, removed key, lowered role during a session; the pair, with a standby of the older release; the dialog in a browser (keyboard and screen reader too).
10. Backup on a USB stick, reinstallation, restore.

Done on 2026-12-23 on a virtual machine made from the image (emulated x86, SELinux enforcing, real sshd), and not needed again:

- SSH: key of `osbcadmin` only; root, `osbc`, an unknown key and a password are refused. A command, `-t`, `sftp`, `scp` both ways, `-s sftp`, a second session in one connection: refused. `-L`, `-R`, `-D`, `-W`, `-J`, `-w`: nothing passes. Variables that the client sends change nothing.
- The screen (serial line): login with the password, a wrong one, root and `osbc` refused. `setup` with a terminal that sends CR LF: every answer is where it belongs, and the SBC starts with it.
- Pasted texts with a command behind them, `y` with a command behind it, over a fast and a slow line (2500 bytes a second, 350 ms), and with the machine paused for 6 seconds: nothing of it ran.
- No denial of SELinux in the journal. The records of the console are in the audit log.

Done on 2026-12-24 on two virtual machines (emulated x86, one UEFI, one BIOS), installed from an ISO of the main branch as release 1.0.0. The upgrades went to test releases 1.0.1 and 1.0.2 of this branch, signed with a test key:

- The power cut in the package step of the first upgrade, on both: after the start the SBC is back on 1.0.0 with its shell and sudo, and the services run. The upgrade then goes through; the shell and sudo are gone, and the key of osbcadmin is taken over.
- The boot menu asks for a user name before it opens the editor (BIOS) or a command line (both), and gives none. Login on the serial line: `osbcadmin` gets the console, a wrong password and root are refused.
- UEFI: with the management service off, three commands, one of them refused, and a record of the console set to 0600 root:root by hand: all of them are in the audit log after the start, and the folder was empty at the next look.
- UEFI: a change that waits, with the program that puts a configuration into force made to fail: five tries in half an hour, `config.takeback.failed`, an upgrade refused before that and possible after it. The upgrade goes through, and `network revert` then takes the change back and ends the alarm. When that program gave no answer at all, one try took eleven minutes, with the web interface off for as long.
- BIOS: a damaged `waits.json`: the alarm is up after about a minute, an upgrade goes through, `network revert` clears it.
- The web interface in a browser: a key added, used and removed; a private key and a wrong password refused; a capture downloaded. **Found and fixed**: the keys of osbcadmin, the files of the console and the own keys were never shown on their pages, and Esc did not close the dialog of the keys after a change. The fixes were tested in the browser in place of the shipped files, not from an image.
- No denial of SELinux on either machine.

The same day, for the files on a USB medium and the login screen, on two virtual machines (emulated x86, one UEFI, one BIOS, SELinux enforcing) with a test release of main and the follow-up up to its commit 57f65e19:

- Export to FAT32 and to exFAT: the SHA-256 of the file, read on another computer, is the one that the console showed.
- No medium, a full medium, and a stick pulled out twice during the copy: a clear message, and no file with the right name. A file of the same name is not written over.
- Ctrl-C and a lost login during `support make`: the bundle is made to its end.
- `support make`, `status` and `export` with the management service off, as osbcadmin and with the key of a user; the waiting records reached the audit log afterwards.
- A change that was given up after five tries: `show status` and the alarm `config.takeback.failed` say it, `support make` and `support export` work, and the bundle has the state of the change. `network revert` took the change back once the cause was gone.
- The upgrade from 1.0.0 to the test release 1.0.1 on UEFI. No denial of SELinux in the bundles that were opened.

What came after that commit was tested by unit tests only. **The next round on virtual machines must check:**

1. `kernel.printk` is `4 4 1 4` after an upgrade and after a restart, and a warning of the kernel is in the journal only, not over the login.
2. Ctrl-C and a closed SSH login during `support make`, also right after Enter: the record at the end names the bundle and says `left`.
3. A stick pulled out while the copy is checked: the person and the record are told of the `.part`, and it is as they say.
4. An upgrade on BIOS (only a new installation was done there with the follow-up).
5. The greeting of SSH has no version, the screen and the serial line have it.

Not done: a pair, a real machine, a forced way back from 1.0.1 or later to 1.0.0, and the closing itself cut off by a loss of power.

From the first review (console, closing of the system):

1. Paste a license or a certificate with further lines behind the dot, in one piece and with pauses of 400 ms, on the screen, the serial line and over SSH: nothing of it runs.
2. UEFI, installed by the ISO of the release before: after the upgrade press Esc and `c` and `e` in the menu; look at EFI/rocky/grub.cfg on the EFI partition.
3. The EFI partition, three cases:
   - A second disk that has a partition OSBC-EFI too: the one on the disk of the system is closed, the other one is not touched.
   - The first upgrade, with an EFI partition that cannot be mounted: undone, and the page Upgrade says why.
   - The same on an SBC that is closed already: the upgrade goes through, and so does a forced way back, with the alarm `system.close.unchecked` and `NOT CHECKED` in `show status`.
4. Way back to the release before on UEFI and BIOS: shell, sudo and the old start file are there again.
5. Upgrade, way back, remove a key in the home, upgrade: the key is not back.
6. Cut the power during the closing, at several moments: it is completed at the next upgrade, and the old home is not in use.
7. Lower a role, delete a user and remove a key during `show logs follow` and `net capture`: the command ends within seconds.
8. A terminal stopped with Ctrl-S, and four and more logins of one key: `maintenance resume` works on the screen and over SSH as osbcadmin. Then 32 sessions of a viewer that do not read: `show status` at the screen answers.
9. A key that is with osbcadmin and a user (from the other node of a pair): it opens the console as osbcadmin, `show status`, `console key list` and the page say so, also while the user has to change their password. Removed from osbcadmin, it opens as the user.
10. Accounts with names such as john.doe and Support before the upgrade: locked after it.
11. A file with `Match`, `AllowUsers` or `PermitRootLogin yes` in sshd_config.d before the upgrade: the upgrade is undone and names the file. One after the other `AllowGroups wheel`, `DenyUsers osbcadmin`, `AuthenticationMethods publickey,password` and `ForceCommand /bin/true`: undone, and the page Upgrade names the setting. With the files that Rocky has itself it goes through.
12. A changed boot menu before the upgrade: the line in `show status` and the alarm.
13. A full disk: what changes the SBC is refused, the repairs work, osbc-api stopped for a day of commands does not fill the spool.
14. `config export screen` over SSH: the document can be imported again.
15. A stick that is pulled out during a command, then another one: the second one is read. Each record is in the journal once.

From the second look at the closing:

1. SSH: `ssh host id` is refused and recorded; `scp` and `sftp` fail; `-N` with `-L`, `-R` and `-D` passes nothing; `-A`, `-X` and `-w` give nothing.
2. SELinux enforcing: every command once, among them `console password`, `time set` and `logdisk use`; an upgrade on UEFI; a key removed on the page. `ausearch -m avc -ts boot` shows no denial.
3. tty1 to tty6 and the serial line: osbcadmin gets the console, root and the accounts of the services are refused.
4. The guest agent: `guest-exec`, `guest-file-open`, `guest-set-user-password` and `guest-ssh-add-authorized-keys` are refused; ping and shutdown work.
5. A `cidata` drive on an SBC that is set up changes nothing.
6. `osbc-api` stopped, then an allowed, a refused and an invalid command, then started: three records in the audit log.
7. An image made with `OSBC_TEST_ACCESS=1` is refused in a release.
8. An upgrade on a machine started by the BIOS, then switched to UEFI: Esc and `c` give no command line.
9. An upgrade with a damaged file /var/lib/osbc-console/waits.json: it goes through when no configuration waits. When one does, it is refused with the reason, and goes through in the console half an hour after the alarm.
10. A key of osbcadmin removed while a login with it is open, at the prompt and during `show logs follow`: the login ends.
11. A role that is lowered, and a logout, during a download: the download ends within seconds.
12. A paste over a slow line with a terminal that marks it and one that does not (the screen of the machine).

From the second review (network tools, commits, backup):

1. A change of the only heartbeat path that is up, by `config import`, `config rollback` and `backup restore` with host-settings: refused, and no node is fenced.
2. `backup restore` on a standby: refused, and all files are as before.
3. Reinstallation, a new license, then `backup restore`: the new license stays.
4. `network web-address` with a wrong address (refused) and with port 9443 (the web interface and the configuration agree).
5. `network set-address` B, then `config rollback` to A: the web interface listens on A again.
6. A text file as the CA of the audit collector: refused, the old files stay.
7. `network web-allow` without the own network over SSH: refused; with `without-me` it is taken.
8. `net sip-check host` on a media port of a call that is up: refused.
9. `net sip-check trunk` on the active node and on the standby.
10. A capture of 10 minutes and a scan of 4096 connections under full call load: no lost packet of a call.
11. A capture of DTMF, SRTP, MSRP, INFO, VLAN tags and an INVITE larger than the MTU: headers and SIP only, no digits and no keys.
12. A role that is lowered during `show logs follow`.
13. `/proc/PID/status` of a network tool: its user, no right but raw packets, no new privileges.

What comes behind an answer, over a real sshd and on the screen of a virtual machine:

1. Paste the sentence of `ha takeover` with `poweroff confirm` as the next line, on a test pair; the same with `y` behind `restart`: nothing is done, and nothing of it runs.
2. The same, with the virtual machine paused in the hypervisor for 5 seconds right after the paste, and with the network of the SSH client held for 5 seconds: `poweroff confirm` runs in no case. At most it stands at the prompt with the reason.
3. Answer `y` by hand: the command starts without a wait that a person notices.
4. `ssh host license install paste < FILE`: the text is taken as before.

From the second look at the network and the configuration (on a real system):

1. `network web-allow` with a list that leaves out the SBC itself: it stays, and the web interface answers from the list.
2. `backup restore` over SSH without `config confirm`: after 12 minutes the configuration and the checksums of all files are as before, and there is no `.was-` file.
3. The same with a restart of the SBC after 2 minutes: as before, soon after the start. Then on a new installation, with a backup that has TLS files: after the restart the signalling service runs at once, and the change is taken back.
4. The power cut during a restore, then a restore that is refused: the files are the original ones.
5. A change over SSH confirmed in the web interface, and at once a commit there with 30 minutes: it is still waiting after 12 minutes, and `config confirm` does not touch it.
6. Two SSH logins open, a change from one of them: the other one cannot confirm, a new one can.
7. A pair with the BMC power-off DISABLED, or with a test BMC: osbc-ha stopped on the standby, the second path unplugged, and a wrong peer address: what is refused, what is made with `ha_paths=unchecked`, and which node would be powered off.
8. The alarm `system.close.unchecked` up, its cause removed, a restart: the alarm is gone. With the cause still there the start is as quick and complete as ever.
9. `backup restore` of other certificates beside the same configuration during a call: the call goes on, a new TLS connection has the new certificate; with a key that does not match, everything is as before.
10. A damaged certificate, the signalling service down, `backup restore` with the good one: the service runs, and the console says that it was started.
11. During a restore that waits: an upload of a certificate in the web interface and `license install` are refused, with the time.
12. osbc-apply made to fail (test SBC only), `backup restore` over SSH, no confirmation, until `config.takeback.failed` is up: `backup create save`, `user reset` and `config export usb` work; an upgrade to a good release goes through, once from the console and once from the page, and once with a forced way back. The signalling service runs each time, and the next hourly try takes the change back.
13. The power cut while osbc-apply works on a restore: the signalling service runs after the start, and some minutes later everything is as before.

Also new: a change of the address over SSH, confirmed from a new login and not confirmed (back after nine minutes, and at once when the SBC restarts in between); removal of a key of osbcadmin on the page, the last one too; download of a capture and a backup in a browser during calls; restore of a backup from an attached ISO on a virtual machine.
