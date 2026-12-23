# SNMPv3: the MIBs for the customer, and an agent that a monitoring system can poll

## Description

The SBC sent its alarms over SNMPv3, but its MIB was only in the source code, and nothing could be read from the SBC. Decided on 2026-12-23: the MIBs are part of the product; a read-only SNMPv3 agent answers listed management addresses, off by default, with a second MIB for the state; the documentation number 32473 is replaced by an own enterprise number, which is being requested from IANA. Until it is there, builds keep 32473 and a release refuses it.

## Acceptance Criteria

- Both MIB modules can be downloaded in the web interface, by the API and by `osbc-cli`, and are on the installation medium. They carry the enterprise number this SBC uses.
- The number is in one place of the code. A release, the ISO of a release and the check of the appliance refuse 32473.
- Every OID that is sent or answered is in a module with the same type, and the other way round (a test).
- The agent speaks SNMPv3 with authentication (SHA-256 or stronger) and encryption (AES-128) only; GET, GETNEXT and GETBULK; a SET is always refused.
- It is off without an `snmp` section, listens on the management link only, and answers the listed sources only.
- A poll never makes work for the signalling service. No caller data, secret or trunk address is answered.
- A failure of the agent raises an alarm and never undoes a configuration. A set-up that failed is made again until it works.
- A password file that is uploaded makes nothing else live: no restart of the signalling service without a commit.
- Somebody who can send with the address of the monitoring system cannot lock it out.
- In a pair each node answers for itself.

## Work Implemented

- `internal/pen` (the number), `internal/mib` (both modules, a parser for the tests), `GET /v1/mibs`, `GET /v1/mibs/{name}`, `osbc-cli show mib`, the buttons in the web interface, `mibs/` on the medium, the release checks.
- `internal/snmpv3`: the agent's engine (discovery, time window, replay, limits, the tree that answers) with fuzz tests.
- `internal/snmpagent`, `cmd/osbc-snmp`: the service, OSBC-STATUS-MIB, the `system` group, IF-MIB, engine ID and start count kept.
- `internal/sigstatus`: calls being set up, the state of each trunk address, calls of the trunks with a limit.
- `internal/config` (section `snmp`), `internal/configdoc`, `internal/render` (the agent's file, the firewall rules), `internal/deploy`, `internal/cfgstore` (set up last, never undoes a commit), `cmd/osbc-apply` (reads the passwords), the file area `snmp`.
- `internal/api`: the state for the agent every 5 seconds, the alarms `snmp.status.unknown`, `snmp.address.unavailable`, `snmp.users.missing`, `snmp.auth.failed`, the metrics `osbc_snmp_*`; `snmp.setup.failed`; a password file that is uploaded is taken without a commit, by an operation of the apply helper that sets up the agent alone (`internal/applyspool`, `internal/cfgstore/snmp.go`).
- Limits of the agent per user and, apart from them, per source for what nobody authenticated; the state of the engine is bound to the machine ID; passwords are checked at the upload; sources that overlap are merged in the firewall rules; `osbcCallAttemptsSince`.
- `packaging`: `osbc-snmp.service` (own user, one capability for port 161), `osbc-snmp-setup.service`, folders, user 263.
- Docs: MONITORING.md, ALARMS.md, CONFIG.md, API.md, CLI.md, GUI.md, NETWORK.md, HA-REPLICATION.md, INSTALL.md, ROADMAP.md.

## Testing Needed

- `go test ./...`; `node --test internal/gui/lib_test.mjs`.
- With Docker: `go test -tags integration ./internal/snmpagent -run TestNetSNMP` and `go test -tags integration ./internal/alarm -run 'TestSnmptrapd|TestTheMIB'`; the firewall suite of `internal/render`.
- Longer fuzzing: `go test ./internal/snmpv3 -fuzz FuzzTheAgent -fuzztime 30m`, then `FuzzTheScopedPDU`.
- On an appliance with SELinux enforcing: commit an `snmp` section, see the agent run, no denial in the audit log; walk it from an allowed address, and get no answer from another one and on the service link; remove the section and see the port closed.
- On the lab pair: walk both nodes; upload the files on one node only (alarm on the other); a takeover with and without `shared_address`; an upgrade and a rollback with the section configured (the engine ID stays).
- Trunk states with a real trunk of two addresses, one of them down; calls being set up and the calls of a trunk with `max_calls` during real calls.
- Load both modules into the monitoring system in use.
- On an appliance: upload a password file after a new password for a capture receiver was uploaded, and see that `kamailio` is not restarted. `systemctl show kamailio --timestamp=unix -p ActiveEnterTimestamp` gives `@` and a number there (without it `osbcCallAttemptsSince` is missing, and nothing else).
- A takeover: `osbc_snmp_addresses` goes down by one on the node that gave the shared address away. A machine that was copied and has a new `/etc/machine-id` has another engine ID.
- Send UDP packets with the address of the NMS and changing ports to the port of the agent: the connection table grows by 1000 a second at most, and calls go on.
- Go back to a release without the agent: `/etc/osbc-snmp/osbc.json` is gone and no `osbc-snmp` runs.
- When the number is there: change `internal/pen/pen.go` and the two copies in `docs/`, update `LAST-UPDATED`, and build a release (it is refused until then).

## Text for the User's Manual (chapter 13)

### Monitoring the SBC with SNMPv3

Your monitoring system can read the state of the SBC: whether it takes calls, how many are up, its trunks, alarms, certificates, disks and network interfaces. It can only read. Nothing on the SBC can be changed with SNMP.

**What you need.** The address of your monitoring system, and two passwords of 12 characters or more that are not the same: one for the authentication and one for the encryption. Put each into a text file of its own, for example `nms-auth.secret` and `nms-priv.secret`: one line, with no space before or after the password.

**Switch it on.**

1. Open **Configuration** and add the section **SNMP**.
2. Under **Allowed sources**, enter the address of your monitoring system. Only the addresses in this list get an answer.
3. Under **Users**, add a user, for example `nms`. Upload the two password files with the buttons beside the fields.
4. Save, then commit.
5. **If you have a pair of SBCs**, log in to the other node and upload the same two files there. The section itself is copied to the other node; the passwords are not.

**Load the MIB files.** In the same section, press the download button for `OSBC-STATUS-MIB` and for `OSBC-ALARM-MIB`, and import both files into your monitoring system. The first describes the values, the second the alarms that the SBC sends by itself if you set up an SNMPv3 alarm channel. On the command line:

```
osbc-cli show mib OSBC-STATUS-MIB
```

**Add the SBC to your monitoring system** with these settings:

| Setting | Value |
|---|---|
| Address | the management address of the SBC. For a pair, add both nodes, each with its own address |
| Port | 161 (UDP) |
| Version | SNMPv3 |
| Security level | authPriv (authentication and privacy) |
| Authentication | SHA-256, with the first password |
| Privacy | AES-128, with the second password |
| Interval | 60 seconds |

**What to watch.** If you watch only one value, watch `osbcHealth`: good, warning or critical. We also recommend alerts for: no answer from a node, `osbcTrunkState` down, `osbcPeerState` offline, `osbcTakingCalls` = no on the active node, `osbcDiskPercent` over 85, and `osbcCertificateDaysLeft` under 30.

**For a pair, monitor both nodes, not the shared address.** Behind the shared address your monitoring system cannot see whether the standby is well, and after a takeover it meets another SNMP engine there and can report errors until it discovers the device again.

**Change a password.** Upload the new file under the same name, on each node. The SBC takes it within a minute, and no call notices. If you have a commit that waits for your confirmation, confirm it first. Then change it in your monitoring system.

**If there is no answer:**

| What you see | What to do |
|---|---|
| Timeout | Check that the address of the monitoring system is under Allowed sources, and that the port is the same on both sides |
| Unknown user, wrong digest, decryption error | Check the user name, the protocols and both passwords |
| Unsupported security level | Choose authPriv |
| Not in time window, again and again | Remove the device from the monitoring system and discover it again |
| Alarm "A user of the SNMPv3 agent has no usable password files on this node" | Upload both password files on that node |
