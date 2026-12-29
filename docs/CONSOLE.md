# The console of the SBC

An SBC is a closed system. Its one login, `osbcadmin`, on the screen of the machine, on a serial line and over SSH, gives **the commands on this page and nothing else**. There is no Linux shell, no `sudo` and no root, for anybody. The operating system and the services below the SBC (Kamailio, rtpengine and the others) are not open to direct access. A system that is damaged beyond these commands is installed again from the ISO, and its configuration comes back from a backup.

```
ssh osbcadmin@192.0.2.10
osbc> show status
osbc> help net
osbc> net sip-check trunk carrier-a
```

`help` lists the commands of your role, `help GROUP` or `help COMMAND` says more, and Tab completes a word. A command can be given with `ssh` too, and its output saved on your own computer:

```
ssh osbcadmin@192.0.2.10 config export screen > sbc.json
```

A command that ends calls or cuts a connection says what it does and asks first. In a line for `ssh`, write the word `confirm` at its end instead. A command that would cut live audio is refused, and says how many calls and how many 911 calls would lose it; to do it all the same, type the command with the word `anyway` and then the phrase that the refusal named, at a terminal ([HA-REPLICATION.md](HA-REPLICATION.md#actions-that-would-cut-audio)). On `upgrade apply`, `anyway` means a [forced upgrade](UPGRADE.md#forced-upgrade), for a media relay that answers nothing: the console shows its risks (it cannot be known whether calls, 911 calls too, have audio; restarting the relay cuts whatever it carries; check the SBC and its audio if the upgrade does not complete) and goes on only when you type `CUT ANY 911 AUDIO AND UPGRADE`. Passwords and passphrases are asked for and never part of a line. A login in which nobody types for 15 minutes ends, at the prompt and at every question. After a pasted text the console waits until nothing more comes: when something follows the line with the dot, the whole command is refused and nothing of it counts as an answer or a command. The same holds behind `y`, the sentence of `ha takeover`, the phrase of `ha switchover anyway`, a password and a passphrase. The first line at the prompt after such a command is not run by an Enter that comes together with it: it stays there, the console says why, and Enter runs it or Ctrl-C drops it. One limit is left: an Enter that arrives alone, a tenth of a second or more after the text before it, looks like a person who presses the key. So look at the prompt after pasting. A program that types into the console, such as an `expect` script, must not send the first command after a question together with its Enter: better give each command to `ssh` (`ssh osbcadmin@SBC restart confirm`), or send the text first and Enter on its own, at least 0.1 seconds later. Commands that show or measure something end with Ctrl-C and with the login; one that changes something goes on to its end, also when the connection breaks. One command that changes the SBC runs at a time, one network tool and one capture. A user can have 4 commands open at once, all users together 16; places are kept free for `osbcadmin`, and for the screen. A change of the configuration (`config import`, `config rollback`, `backup restore`, `network revert`) restarts the signalling service, which would cut a call that is still ringing: while a call to 911 rings, the change is refused. To make it all the same, type the command with `anyway` and then the phrase `CUT THE RINGING 911 CALL` (when the phrase for audio is asked too: that one, `; `, then this one) ([KEEP-CALLS.md](KEEP-CALLS.md#while-a-911-call-rings)). Calls include the sessions of the media relay that have no call record and had audio lately; for one of an emergency call the phrase is `CUT THE 911 AUDIO IF IN USE` ([HA-REPLICATION.md](HA-REPLICATION.md#actions-that-would-cut-audio)).

## Who may log in

- **`osbcadmin`**: on the screen and the serial line with its password, over SSH with a key only. It has the rights of an administrator. The installer sets its password and its first key; `console password` and `console key add` change them. An administrator sees its keys on the page Users and tokens (comment, fingerprint, who added it and when) and can remove one there; a key is added in the console only. The last key cannot be removed there while `osbcadmin` has no password. On a pair each node has its own keys of `osbcadmin`.
- **The users of the web interface**: each can have up to five SSH keys. An administrator adds them on the page Users and tokens (or with `osbc-cli user key add NAME FILE`); everybody can change their own on the page Account, after typing their password again. With such a key the person logs in as `osbcadmin@SBC` **and is themselves**: they have the permissions of their role, and the audit log has their name. Give every person their own key, and use the one of `osbcadmin` for repair only.

Keys are ed25519, ECDSA, RSA from 3072 bits, or one of these on a security key (`sk-`). Options, certificates and private keys are refused. A key belongs to one login: a key of `osbcadmin` is refused for a user and the other way round. When one is with both all the same (from a backup, or from the other node of a pair), it opens the console as `osbcadmin`, with every right, and `show status`, `console key list` and the page Users say so: a user adds a public key without a proof, and must not take the login of `osbcadmin` away with it. A user has to have changed their first password before their key works. When a user is deleted, their key removed or their role lowered, new logins see it within seconds, a login that is open loses the right at its next command, and a command that runs is ended. A password that an administrator reset takes the keys of that user with it. Users of single sign-on cannot have a key, because their account ends elsewhere and the SBC would not know. The keys work when the web interface is down. On a pair they are copied from the active node to the standby with the users; a standby of an earlier release does not know them and goes on without them.

## The commands

"Asks" says that the command wants a confirmation. The role is the lowest one of the web interface that may use it; `osbcadmin` is an administrator.

| Command | What it does | Roles | Asks |
|---|---|---|---|
| `help` | the commands; help GROUP or help COMMAND shows more | everybody |  |
| `exit` | end the login | everybody |  |
| `setup` | set up an SBC that was started from the virtual machine image and has no configuration yet | admin |  |
| `show alarms` | the alarms that are active now | everybody |  |
| `show status` | the state of the SBC: release, role, services, calls, disk, clock | everybody |  |
| `show services` | every service and its state | everybody |  |
| `show logs SERVICE [lines LINES] [since MOMENT] [until MOMENT] [follow]` | the log of a service; follow shows new lines until Ctrl-C | admin |  |
| `show version` | the release | everybody |  |
| `show links` | the network links | everybody |  |
| `show addresses` | the addresses of the links | everybody |  |
| `show routes` | the routes | everybody |  |
| `show ports` | the ports the SBC listens on | everybody |  |
| `show firewall` | the firewall rules that are loaded | everybody |  |
| `show disk` | the room on the disks | everybody |  |
| `show media` | the USB media and discs the SBC sees | admin |  |
| `show notices [of NOTICE] [file NOTICE]` | the licenses and notices of the open source software in this product, and where its source is offered | everybody |  |
| `service restart SERVICE [anyway]` | restart a service, and say whether it runs afterwards; anyway, with the phrase that a refusal named, restarts ha or media although calls lose their audio | admin | yes |
| `maintenance status` | whether the SBC takes calls | everybody |  |
| `maintenance quiesce [answer CODE]` | refuse new calls and let the ones that are up go on (drain) | admin | yes |
| `maintenance resume` | take calls again | admin |  |
| `media sessions` | the sessions of the media relay without a call that stay, with their age, last packet and ports | everybody |  |
| `media release CALL-ID SEEN` | release one of them (media sessions lists them, with its SEEN mark), which cuts its audio if it is in use; a session of a call is ended with calls end instead | admin | yes |
| `upgrade status` | the release that runs, and what the last upgrade did; an admin also sees the last journal lines of upgrades | everybody |  |
| `upgrade verify usb` | check the release on the USB medium or disc; changes nothing | admin |  |
| `upgrade verify upload` | check the release that was uploaded in the web interface; changes nothing | admin |  |
| `upgrade apply usb [anyway]` | install the release from the USB medium or disc; anyway forces it: it goes on although it cannot be known whether the media relay carries audio, once you accept the risks with their phrase | admin | yes |
| `upgrade apply upload [anyway]` | install the release that was uploaded in the web interface; anyway forces it: it goes on although it cannot be known whether the media relay carries audio, once you accept the risks with their phrase | admin | yes |
| `upgrade recover [anyway]` | finish or take back an upgrade that was interrupted; anyway goes on, with the phrase that a refusal named, although calls lose their audio | admin | yes |
| `license show` | the license and what it allows | everybody |  |
| `license host-id` | the id a license is made for | everybody |  |
| `license install paste` | put a license in place: paste the text of the file | admin |  |
| `license install usb FILE` | put a license in place from a USB medium | admin |  |
| `ha status` | the role of this node and what it knows of the other one | everybody |  |
| `ha switchover` | hand the active role to the other node | admin | yes |
| `ha switchover anyway` | hand the active role over although calls lose their audio: asks for the phrase that ha switchover named when it refused | admin | yes |
| `ha takeover` | make this node active when the other one is dead and cannot be powered off by the SBC | admin | yes |
| `ha key create` | make a new key of the pair on this node | admin | yes |
| `ha key show` | show the key of the pair once, to enter it on the other node | admin | yes |
| `ha key enter` | enter the key that the other node shows | admin |  |
| `ha leave [anyway]` | stop the pair service of this node, so that it stays off; anyway goes on, with the phrase that a refusal named, although calls lose their audio | admin | yes |
| `ha join` | start the pair service of this node again | admin |  |
| `certificate show` | the certificate of the web interface, as text to import in a browser or in osbc-cli | everybody |  |
| `certificate check` | whether the certificate fits its key, its names and the date | everybody |  |
| `certificate request [names NAMES]` | make a request for your certificate authority | admin |  |
| `certificate self-signed [names NAMES]` | make a certificate signed by itself and use it | admin | yes |
| `certificate install paste` | use a certificate: paste its text and the text of its issuers (its key stays the one of the request) | admin | yes |
| `certificate install usb CERTIFICATE [key FILE]` | use a certificate, and its key, from a USB medium | admin | yes |
| `user list` | the users of the web interface | admin | yes |
| `user reset USER` | give a user a new password when nobody can log in to do it | admin | yes |
| `config versions` | the configurations this SBC had | everybody |  |
| `config export screen` | show the configuration as a document (no secrets are in it); ssh osbcadmin@SBC config export screen > FILE saves it | everybody |  |
| `config export usb` | write the configuration to a USB medium | admin |  |
| `config import paste [host-settings] [anyway]` | put a configuration into force; host-settings takes the addresses of the document too; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut | admin | yes |
| `config import usb FILE [host-settings] [anyway]` | put a configuration into force from a USB medium; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut | admin | yes |
| `config rollback VERSION [anyway]` | go back to an earlier configuration, its network too; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut | admin | yes |
| `config confirm` | keep a change of the network that was made over SSH: log in again after the change, and confirm it from the new login; without it the change is taken back after nine minutes | admin |  |
| `backup create [save]` | write a backup to a USB medium: configuration, certificates, keys and passwords it uses, encrypted with a passphrase; save keeps it on the SBC for a day instead, to download it in the web interface (page Maintenance) | admin |  |
| `backup restore FILE [host-settings] [other-node] [anyway]` | put a backup back on the machine it was made on, after it was installed again; host-settings takes the addresses of the backup too; other-node takes the backup of another machine, without its license and its password for the power-off of the peer; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut | admin | yes |
| `network revert [anyway]` | take back at once a change that waits for its confirmation, or that did not come to its end; anyway goes on, with the phrase that a refusal named, although calls lose their audio or a ringing 911 call is cut | admin | yes |
| `network set-address LINK ADDRESS [gateway ADDRESS]` | change the address of the management link | admin | yes |
| `network web-address ADDRESS [port PORT]` | the address (one of the management link) and the port the web interface listens on | admin | yes |
| `network web-allow SOURCES [without-me]` | the networks that may open the web interface and SSH; without-me takes a list that leaves out the address you come from | admin | yes |
| `net ping HOST [count COUNT] [link LINK]` | send echo requests to a host | operator, admin |  |
| `net trace-route HOST [link LINK]` | show the routers on the way to a host | operator, admin |  |
| `net lookup NAME [type RECORD] [server ADDRESS] [link LINK]` | ask the name servers (DNS) | operator, admin |  |
| `net port-check HOST PORT [udp] [tls] [sip] [link LINK]` | see whether a port of a host answers (TCP; udp, or tls with its certificate) | operator, admin |  |
| `net sip-check trunk TRUNK` | send one SIP OPTIONS to a trunk of the configuration | operator, admin |  |
| `net sip-check host HOST [port PORT] [transport TRANSPORT] [link LINK]` | send one SIP OPTIONS to a host (UDP unless told otherwise) | operator, admin |  |
| `net scan TARGET PORTS [udp] [link LINK]` | see which ports of a host or a small network answer | admin | yes |
| `net capture LINK [host ADDRESS] [port PORT] [protocol PROTOCOL] [seconds SECONDS] [save]` | show the packets of a link: headers and SIP, never the audio or a key; save keeps a file for a day, to download it in the web interface (page Maintenance) or to copy it to USB | admin |  |
| `net capture-list` | the captures that were saved (each is deleted after 24 hours) | admin |  |
| `net capture-export FILE` | copy a saved capture to a USB medium | admin |  |
| `net capture-delete FILE` | delete a saved capture | admin |  |
| `time show` | the clock and its time servers (which are fixed by the license) | everybody |  |
| `time sync` | set the clock from the time servers at once | admin | yes |
| `time set TIME` | set the clock by hand (UTC), when no time server can be reached | admin | yes |
| `logdisk list` | the disks, and which one holds the logs | admin |  |
| `logdisk use DISK` | put the logs on a disk of their own | admin | yes |
| `logdisk key show` | show the key that proves that the journal was not changed, to keep it elsewhere | admin | yes |
| `logdisk key delete` | delete that key from the SBC, once it is kept elsewhere | admin | yes |
| `audit verify` | check that the audit log was not changed | auditor, admin |  |
| `audit segments` | the files of the audit log | auditor, admin |  |
| `audit anchor` | the number and the mark of the newest record: kept elsewhere, they show later that the log was not put back | auditor, admin |  |
| `audit forward-again` | send the audit log to its collector from the oldest record on, after the forwarding stopped because the log was put back or replaced | admin | yes |
| `audit prune KEEP` | delete the oldest files of the audit log and keep this many | admin | yes |
| `audit collector set HOST PORT [ca FILE] [certificate FILE] [key FILE]` | send every audit record to a syslog collector over TLS; the files of its authority and of a client certificate come from a USB medium | admin | yes |
| `audit collector off` | stop sending the audit log to a collector | admin | yes |
| `logship show` | where the logs are sent | admin |  |
| `logship install usb` | send the logs to a collector: takes logship.json and the files it names from a USB medium | admin | yes |
| `logship off` | stop sending the logs, and delete the settings and the secret of the collector | admin | yes |
| `support contents` | what an encrypted support bundle holds, and what it never holds | admin |  |
| `support make [hours HOURS] [call-id CALL-ID]` | make an encrypted support bundle of this node, of the last 2 hours unless hours says otherwise; it holds telephone numbers and locations of callers, and only the support of the maker can open it; Ctrl-C ends the waiting, not the bundle | admin |  |
| `support status` | the support bundle of this node and its SHA-256 | admin |  |
| `support export` | copy the finished bundle to a USB medium (or download it in the web interface, page Support bundle) | admin |  |
| `support delete` | delete the bundle (it goes by itself after 24 hours) | admin |  |
| `console password` | change the password of osbcadmin on the local console | admin |  |
| `console keyboard list` | the keyboard layouts there are, and the one in use | admin |  |
| `console keyboard set LAYOUT` | change the layout of the keyboard of this machine | admin | yes |
| `console key list` | the SSH keys of osbcadmin | admin |  |
| `console key add` | add an SSH key of osbcadmin: paste one public key | admin | yes |
| `console key remove NUMBER` | remove an SSH key of osbcadmin | admin | yes |
| `restart [anyway]` | restart the SBC once its calls have ended or moved to its standby; anyway does not wait, with the phrase that a refusal named | admin | yes |
| `poweroff [anyway]` | power the SBC off once its calls have ended or moved to its standby; anyway does not wait, with the phrase that a refusal named | admin | yes |
| `restart cancel` | end a restart that waits for calls: nothing is restarted, and new calls are taken again | admin |  |
| `poweroff cancel` | end a poweroff that waits for calls: nothing is powered off, and new calls are taken again | admin |  |

`service restart signalling` keeps the calls that are up. It waits for those that are being set up (20 seconds, longer for emergency calls, 150 seconds at most) and says what became of all of them. `service restart media` cuts the audio of every call of the SBC and ends none of them: the parties hang up. The signalling service restarts with it. `config import`, `config rollback` and the changes of the network say first what they do to the calls and how many there are ([KEEP-CALLS.md](KEEP-CALLS.md)).

The `support` commands work also when the web interface is down, and at any time (`support export` waits for a change that waits for its confirmation). [SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md) says what is in a bundle. Say what happened, when and what you expected in your message to support: the console takes no sentence in a command, the web interface and `osbc-cli` put your words into the bundle. `show logs support` says why one was not made.

## A change that cannot lock you out

A change that takes effect whole or not at all: a configuration, a backup, a certificate and a change of the network are checked first. When the web interface does not answer afterwards, the console puts the old state back, files included, and says so.

- **A change of the network over SSH waits for you.** After `network set-address`, `config rollback`, `config import` or `backup restore` that changes the links, log in again (at the new address) and type `config confirm`. Only a login made after the change can confirm, because it proves that the way in still works. Without it the change is taken back after nine minutes (the console says at what time), and at once when the SBC restarts meanwhile; `network revert` takes it back at once. With a `backup restore` the certificates and keys go back too, right before the configuration does. The signalling service always has the certificates of the configuration in force, so that it can start at any moment: when the configuration does not go back, the certificates of the change return. On the screen of the machine nothing waits.
- **While a change waits, nothing else is changed**, because it would be lost when the change is taken back: the console refuses its other commands that change something, and the web interface refuses to upload or delete a file and to save the channels of the alarms. Both say until when. No upgrade of this SBC starts either. `config confirm`, `network revert`, `service restart`, `ha switchover`, `ha switchover anyway`, `ha takeover`, the clock and `console key remove` work. The web interface can confirm the change too, as long as it only waits: once it is being taken back, nobody can.
- **The same is refused while a change could not be taken back** (`NOT TAKEN BACK` in `show status`), for as long as that lasts. The table says what works then. Everything that only looks, and the network tools, work at any time.

  | Command | While a change waits | After it could not be taken back | With a damaged record of it |
  |---|---|---|---|
  | `config confirm` | yes, from a new login | no | no |
  | `network revert`, `service restart`, `ha switchover`, `ha switchover anyway`, `ha takeover`, `time sync`, `time set`, `console key remove` | yes | yes | yes |
  | `support export`, `config export usb`, `backup create`, `net capture-export`, `user list`, `user reset`, `console password`, `console key add`, `upgrade verify`, `upgrade recover` | no | yes | yes |
  | `upgrade apply`, and an upgrade in the web interface | no | yes, after the five tries (about half an hour; up to two and a half hours when the program that puts a configuration into force gives no answer at all) | yes, when no configuration waits and none is unfinished; try `network revert` first |
  | `config import`, `config rollback`, `network set-address`, `network web-address`, `network web-allow` | no | yes, because another configuration ends it | no: `network revert` first |
  | `backup restore` and every other change: license, certificates, the key of the pair, log disk, collector, keyboard | no | no | no |

  With a damaged record, a configuration that waits or is unfinished, and a `network revert` that does not succeed, `upgrade apply` runs in the console half an hour after the alarm was raised. So a release that cannot repair itself can always be replaced by another one.

  An upgrade changes nothing of the change that could not be taken back: its files stay as they are, the console does not try again until the upgrade has ended, and then it goes on.
- `network web-allow` refuses a list that leaves out the address you come from. Add `without-me` when that is what you want.
- `network web-address` takes an address of the management link only, and changes the port in the configuration with it.
- On a pair, the same questions are asked as in the web interface: a standby takes no change of the configuration, an upgrade that is under way freezes it, and the only heartbeat path that is up cannot be changed. When the pair service of the node runs and does not say whether it would still hear its peer, the change is refused. Only when that service does not run is an address of a path changed without the question, after ten seconds; the audit record says `ha_paths=unchecked` then. A fence that names this very node is refused; when the node cannot say what machine it is, the command says so, and the audit record says `fence=not_checked`.
- **A change that is cut off is undone.** Before the console changes a file or the configuration, it writes down how both were. When the power goes in the middle, the files go back at the next start, before the services read them, and the configuration with its certificates within some minutes after it. When it is not known whether a commit was made, the certificates and the record of the change stay until the management service has put the recorded configuration in force again. When a change cannot be taken back in five tries, the alarm `config.takeback.failed` and `show status` (`NOT TAKEN BACK`) say what is as before, what is not, and what to do; the console tries again each hour. When its own record of the change is damaged, it touches nothing and raises the same alarm: `network revert` then puts the earlier files back and takes back a configuration that waits. The certificates of the change stay when the configuration in force does not work with the earlier ones.
- **A signalling service that does not run** because of a damaged certificate is repaired by `backup restore`: the certificates are checked, stay, and the service is started. A node that is quiesced, or that is not the active one of its pair, is left stopped when it was stopped.
- An edit of the configuration that somebody has open in the web interface stays open, and the console warns about it.

## When something is wrong

| What happened | What to do |
|---|---|
| The web interface cannot be opened | `show status`, `show services`, `show logs api`; `service restart api`; `show addresses`, `network web-address`, `network web-allow`; `certificate check` |
| A change of the network cut the connection | over SSH: a change that nobody confirms (`config confirm`) is taken back after nine minutes, so try the earlier address again after ten. On the screen of the machine: `network revert` while the change waits, or `config versions` and `config rollback N`, or `network set-address LINK ADDRESS/LENGTH gateway ADDRESS` |
| Nobody knows the password of an administrator | `user list`, `user reset NAME` |
| New calls are refused | `maintenance status`, `maintenance resume` |
| `media.ports.high` or `media.sessions.unproven`: media sessions without a call hold ports | `media sessions`, `media release CALL-ID SEEN` ([MAINTENANCE.md](MAINTENANCE.md#releasing-a-media-session-without-a-call)) |
| A trunk does not answer | `net ping`, `net sip-check trunk NAME`, `net port-check HOST PORT`, `net capture LINK host ADDRESS` |
| An upgrade was interrupted | `upgrade status`, `upgrade recover` |
| An alarm is active | `show alarms`; [ALARMS.md](ALARMS.md) says what each one means |
| `show status` says RESTART | the system was closed by an upgrade: restart it when no call is up, because a program that was started before still has its old rights |
| `show status` says BOOT MENU | the boot menu is not the one of the SBC and can be edited: install the SBC again from the ISO, then `backup restore FILE` |
| You cannot find the fault | `support make hours 6`, then `support export`, or download it in the web interface; on a pair on each node ([SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md)) |
| The system is damaged | install it again from the ISO, then `backup restore FILE` |

## Media

A USB medium has a FAT file system, and its files are in the top folder. The console finds it, mounts it without the right to run anything on it, follows no link, and unmounts it after the command. A file that the console writes has `.part` at the end of its name until it was read again from the medium itself and compared; then it gets its name, and the console shows its SHA-256. So a file without `.part` is whole. If the copy is cut off, no file with the right name is there, and the next copy removes what was left. When the medium was pulled out, or does not take the removal, the console says that a file with `.part` can still be on it, and whether that file is encrypted: captures and exports of the configuration are not. The audit record says it too (`left`). Delete that file on another computer. "The file is on the medium, but it could not be unmounted" means that the content was checked, and only the end went wrong. Wait for "The medium can be removed." With two media in the machine it asks you to take one out. An upgrade can also come from a DVD or from the virtual drive of the machine.

**A backup** has the running configuration, the certificates and keys of the trunks, the passwords the SBC uses (BMC, directory, collectors, SNMP), the key of the pair and the license, encrypted with your passphrase (AES-256-GCM, key by PBKDF2). Without the passphrase nobody can open it, and neither can we. `backup create save` keeps the encrypted file on the SBC for a day instead of writing it to a medium: an administrator downloads it on the page Maintenance of the web interface, which is the way for a virtual machine. It does not have the users of the web interface, the certificate of the web interface, the collector of the audit log, the call history and the audit log.

**A backup belongs to the machine it was made on.** `backup restore` checks everything first and changes nothing when a part is refused. A license of this machine that is there now stays, and the console says so when it has expired; the one of the backup is used only when there is none, after the usual check. A license belongs to the machine id, which a new installation makes new: **after a new installation the license of the backup is refused** unless the machine id is the same as before, so ask for a new one with `license host-id`. When the configuration of the backup is in force already, the certificates and keys are loaded without a restart, and no call is lost; for the files of the pair and of the log collector the console names the service to restart. The backup of another machine is refused, unless you add `other-node`: then its license and its password for the power-off of the peer stay out. A virtual machine that was made anew is another machine. To bring a backup to a virtual machine, attach it as a disc (an ISO image with the file in its top folder).

## Network tools

They do one thing each, are part of this product and start no other program. All leave by the link you name (`link NAME`), end with Ctrl-C, run one at a time and at a low priority, and are written into the audit log with their target. One tool and one capture run at a time.

- **A scan can alarm the security systems of the network it goes to, and of networks between.** Ask before you scan a network that is not yours.
- `net scan` connects by TCP and nothing more: at most 256 addresses, 1024 ports and 4096 connections in a run, 32 at a time and 100 in a second.
- UDP (`udp`) sends one real request where the port has a known protocol (SIP, DNS, NTP) and a tiny datagram elsewhere, and once more when nothing came. **answers**: a reply came. **closed**: the host said so. **no answer: open, filtered or lost**: nobody can tell which. SNMP and syslog do not answer strangers. Hosts limit how often they say "closed", so a UDP scan sends about one datagram a second, to at most 32 ports in 256 requests; it says beforehand how long it can take. A UDP datagram to a port that could have the audio of a call with one of the SBC's own peers is refused, by `net sip-check` too; when the SBC cannot tell which hosts are peers, nothing is sent to such a port.
- `net sip-check` sends one SIP OPTIONS and shows the answer, its time, and for TLS the check of the certificate. For a trunk it uses the service address that the SBC uses, and shows what the SBC's own probes know of it. It leaves from a port of its own, not from the SIP port of the SBC: a far end that filters by port can answer differently. `net sip-check trunk` works on the active node of a pair only: the standby does not have the address that the trunk knows. A provisional answer (100 Trying) is not the result; the last answer is.
- **When no name server answers**, or it says that a name is gone, the SBC still calls a carrier at its last known address ([CONFIG.md](CONFIG.md)). The tools then use the same address and say so, `net lookup` names it, and `show alarms` says until when it is used. `net sip-check trunk` asks both addresses of a name that moved shortly before.
- `net capture` shows headers and SIP (with SDP, without the keys in it). **Audio and other media are cut off and cannot be captured**, and neither can the keys of TLS or SRTP. With a port or a protocol the later fragments of a packet and IPv6 packets with extension headers are not shown (the first line says so); with a port, ICMP is shown too, because "port unreachable" comes that way. What is not IP is never shown. At most 10 minutes and 32 MB. With `save` a file is kept for a day (at most ten, and only while the disk has room); an administrator downloads it on the page Maintenance of the web interface, and `net capture-export` copies it to a USB medium. It has the numbers and addresses of callers: treat it like a call record.

## The audit log

Every command is in the audit log of the SBC (page Audit log, `audit verify`) with the person, the address they came from or the word console, the time and the result; a refused command and a line that is no command too, without what was typed. Passwords, passphrases, keys and pasted texts are never in it. When a record cannot be written (a full disk, say), a command that changes the SBC, or that hands out a secret or data of callers, is not carried out, except the ones that repair an SBC: `service restart`, `maintenance resume`, `upgrade recover`, `ha switchover`, `ha takeover`, `ha join`, `config confirm`, `config rollback`, the `network` commands, the time, `restart` and `poweroff`.

## A virtual machine from the disk image

The image has no address and no configuration. At its first start it takes the host name, the address, the name servers and the SSH keys of `osbcadmin` from the cloud-init drive of the hypervisor (label `cidata`), and nothing else: commands, users, passwords and files of that drive are ignored. It reads plain `name: value` lines and lists, as Proxmox writes them. A drive with another form, a block of text behind `|` for example, is refused as a whole: correct the drive and restart the machine. Log in with the key (`ssh -t`) or, once it has a password, on the screen, and type `setup`: it asks the questions of the installer and restarts the SBC.

## What closes the system

- The login shell of `osbcadmin` is the console itself. It starts no program. Each command goes over a local socket to a helper that runs as root, knows a fixed table, checks every argument again and starts programs by fixed paths with arguments of its own; nothing is ever put together as text for a shell.
- SSH takes the user `osbcadmin` only, by key only. Each key is tied to the console, and is looked up again for each command: when a key is removed, of a user or of `osbcadmin`, a login that is open with it ends at its next command, and a command that runs for long within seconds. The last key of `osbcadmin` cannot be removed while there is no password for the screen. Copying files, forwarding of ports, agent, X11 and tunnels, variables and personal settings are off.
- `sudo` and cloud-init are not in the image, and no program is left that gives the rights of another user. Root and every service account are locked and have no shell.
- A start that fails shows a text and starts again after a minute; there is no rescue or emergency shell. The boot menu starts the SBC and cannot be edited. Ctrl-Alt-Del and the magic keys of the kernel do nothing. The start file on the EFI partition is closed too, also on a machine that the BIOS started. When that is not possible on a machine with UEFI, the upgrade that closes the system for the first time is undone; on a system that is closed already the upgrade goes on, and the alarm `system.close.unchecked` and `show status` (`NOT CHECKED`) say what could not be checked; it is checked again at each start until nothing is found. A boot menu that is not the one of the SBC stays as it is, and the alarm `system.boot.open` says so.
- The guest agent of the hypervisor can shut the machine down and ask for its state, and cannot run commands or read files.
- The settings of SSH are read back as the service sees them. Another file that lets somebody else in, that keeps `osbcadmin` out (`AllowGroups`, `DenyUsers`, `DenyGroups`, `AuthenticationMethods`, `ForceCommand`, `ChrootDirectory`, `MaxSessions 0`), a `Match` block or a file taken in from elsewhere stops the closing and names the setting. On a system that is closed already it is an alarm (`system.close.unchecked`), and the running service keeps its good settings until the next restart.
- Every account of the system is locked, whatever its name; one that cannot be read stops the closing. A closing that was cut off is done again from the start by the next one.
- An SBC that is upgraded from a release with a shell is closed at the end of the upgrade ([UPGRADE.md](UPGRADE.md#built-from-the-console)). What somebody did as root before then stays (a program, a service of their own): install the SBC again when you need to be certain.

### What this cannot stop

**Whoever has the disk or the hypervisor has the system.** The disk is not encrypted and Secure Boot is off, so somebody who can open the machine, start it from another medium, or read the virtual disk can read and change everything on it, the keys too. Protect the room, the remote console (BMC) and the hypervisor, and set a password for the firmware and its boot order.

What would close this, and is **not built**: a disk encrypted with a key in the TPM of the machine (LUKS2, bound to the measured start), and Secure Boot with a kernel module of the media relay that is signed. Both need a decision about machines without a TPM, about recovery when the board is changed, and about who keeps the signing key.

### Test images

The screen above the login (also on a serial line) shows OSBC and its version, also before the set-up, and not the operating system or its kernel. The greeting of SSH shows OSBC without the version: everybody who reaches the port can read it, and the version would tell an attacker what to try. After the login `show version` has it. Both come from files of the package `osbc`, so they are right after an upgrade.

The tests of this product need root. An image that was built with `OSBC_TEST_ACCESS=1` has `-test` in its name, says at every login and in `show status` that root can log in, cannot be signed as a release, and must never carry real calls.

## Licenses

The SBC contains open source software (Kamailio, rtpengine, Rocky Linux and others). `show notices` lists it with its licenses, `show notices of NAME` shows a license text, and `show version` names the address where the source is offered. That the login is closed takes nothing away from those licenses.
