# The support bundle

**Status: built, 2026-12-23; run on a pair of SBCs with calls (see [Calls come first](#calls-come-first)).** One encrypted file with what support needs to find a fault. Owner decisions of that day: only TFTSR support can open it; the private key lives in Vault and never leaves it; the data of callers is always complete, and the encryption alone protects it. Passwords, keys and the sound of calls are never in it.

## Making one

**In the web interface:** page **Support bundle** (administrators only). Choose the time (the last 2 hours unless you change it, at most 7 days), give the Call-ID of a call that failed if you have it, say what happened, when (with the time zone) and what you expected, and press **Make the bundle**. The page lists what a bundle holds before you make one. When it is ready, download it and give support the SHA-256 the page shows.

**With `osbc-cli`:**

```text
osbc# support list
osbc# support make 6 call-id 3c26701a@203.0.113.7 note no sound from 09:15 to 09:20, Chicago time
osbc# support download
osbc# support delete
```

**In the [console](CONSOLE.md) of the SBC, also when the web interface is down:**

```text
ssh osbcadmin@192.0.2.10
osbc> support contents
osbc> support make hours 6 call-id 3c26701a@203.0.113.7
osbc> support status
osbc> support export
osbc> support delete
```

`support export` copies the finished file to a USB medium (FAT32 or exFAT) and checks it there; the page Support bundle and the audit log show the same SHA-256. Without a medium, download the same bundle in the web interface or with `osbc-cli`. No file can be copied from an SBC over SSH. The console takes no sentences: write what happened in your message to support.

- One bundle at a time. A new one takes the place of the one before. When a new one is refused (too little free disk), the one before it stays, and its status says beside it who asked and why there is no newer one.
- It is deleted after 24 hours, or by hand.
- **A pair needs one from each node**, each made on the node's own address. Inside, `node/node.json` says which node it is (host name, node 1 or 2, address of the other one). The name of the file and its clear header do not name the node: note which file is of which node when you send them.
- **A development build** seals with a test key whose private half is in the source code, so anybody can open its bundles. The page and the command line say so, also before a bundle is made. A build with a version, and a medium signed with the release key, is refused while it would carry this key or the development license key (`packaging/release-keys.sh`, on every path: ISO, package, image, appliance; the stage that compiles also runs the release tests of both keys). The one exception is a test medium, signed with a key in a file: it is built, and its name ends in `-test`. Its manifest says so too, and `osbc-upgrade-sign` does not sign it with the release key ([UPGRADE.md](UPGRADE.md)).

## What goes in

Sizes are before compression. A part that reaches its limit says so in the bundle; so does a part that failed, and the others go on.

| Part | What it holds | At most |
|---|---|---|
| `request` | your words, who made it, the time and the Call-ID | 1 MB |
| `node` | host name, node of the pair, release, versions of the packages, since when it runs | 2 MB |
| `services` | the state of every unit, and those that failed | 2 MB |
| `system` | disk, memory, load, and what the time service says of its sources (`time.json`) | 2 MB |
| `alarms` | active and cleared | 8 MB |
| `status` | maintenance, high availability with what is known of the peer and what the HA service keeps for its next start (`pair-memory.json`: its crashes, when it was last active, whether the other node was heard on each path or confirmed off; without the codes made with the key of the pair), trunks and calls in progress, what came of the calls at the last restart (numbers only: the saved calls hold the keys of SRTP and are in no bundle), the last known addresses of host names (on a release that keeps them) | 8 MB |
| `console` | what the [console](CONSOLE.md) keeps, see below | 8 MB |
| `license` | state, limits, dates; not the license file | 1 MB |
| `features` | state of the recording, the i3 logging, the text relay and the SNMP agent | 4 MB |
| `config` | the configuration in use, the candidate, the list of versions and the last 20 | 48 MB |
| `network` | addresses, routes, neighbours, sockets, firewall rules with counters | 16 MB |
| `certificates` | the public part, at most 500 | 4 MB |
| `upgrades` | the journal of the upgrades (`upgrade.txt`), and what came of the last one from the web interface (`web.json`) | 4 MB |
| `trace` | traced calls in memory (headers, SDP without keys), at most 500 | 32 MB |
| `calls` | call records of the time, the newest 20,000; a Call-ID is found at any time | 48 MB |
| `audit` | the audit log of the time | 32 MB |
| `metrics` | the numbers of the charts, last 24 hours; only when asked for through `osbc-api` | 16 MB |
| `journal` | SBC services 64, signalling 80, media 48, kernel 16, system 40; at most 200,000 lines of each. Logins and `sudo` are in `system.txt` | 256 MB |

`contents.json`, the last file, lists the parts with their files, sizes, what was cut and what went wrong. The finished file is at most 256 MiB.

**The part `console`**, because nobody can look at these files on an SBC:

- `state.json`: whether the system is closed, what could not be checked, whether the boot menu can be edited, whether a restart is needed, whether `ha leave` was given, whether this is a test image, and the text of `NOT TAKEN BACK`;
- `change.json`: a change of the network, a configuration or a restore that waits for its confirmation, is being taken back or was given up: the versions, the names of its files, the deadline and the tries. The settings of the web interface that the console keeps with it are left out, and the bundle does not hold the files;
- `keys.json` and `last-use.json`: the SSH keys of `osbcadmin` by fingerprint and type, who added them and when, and when each key was last used and from which address. **The comment of a key is left out**, and so is the key;
- `files.json`: name, size and time of the captures and backups that are kept for a day, never what is in them;
- `waiting-records.jsonl`: the commands of the console that the audit log does not have yet, the newest 5,000. There are some only when the management service does not run or cannot write.

**The newest lines stay.** The journal is read from its end, so that what a limit leaves out (lines, size, time, disk) is always the oldest. The bundle then says from when the file really covers and why. Where several programs write into one file (`osbc.txt`, `system.txt`), one of them may take half of it at most, so that a flood of one leaves the lines of the others; the media relay, which writes the most, is read last. The bundle says that too. It also says when the journal of the SBC itself does not go back to the time you chose, when its oldest files were deleted while they were read, when a file of it is damaged, and how many lines of an entry with more than 1 MB were left out.

## How secrets are kept out

1. **They are not read.** The configuration holds the names of secret files and not their contents, the trace has no keys, and no part copies a key file.
2. **The known secrets of this node are looked for.** Before the first part, and again before the journal, the helper reads the places where this node keeps its secrets. In `/etc/osbc-api`, `/etc/osbc-capture`, `/etc/osbc-ha`, `/etc/osbc-logfwd` and `/etc/osbc-snmp-keys` every file is a secret, whatever its name is, except certificates and the settings that the product writes; so is every file that a field ending in `_file` names, wherever it is. It cuts each of these values out of every part: as it is, in base64, in hexadecimal, and as JSON and URLs write it.
3. **What looks like a secret is cut:** private keys (also over several journal lines), SDES keys, key logs, passwords, tokens, digest answers, cookies, password hashes, passwords in addresses, the addresses of webhooks, and the values of fields with names such as `password`, `secret` or `token`.

Each cut leaves `[removed]` and is counted. The text of a private key is cut in each of its lines, and the bundle says in how many; no line is left out for it. **When a place of secrets cannot be read** (it is no plain file, too large, empty where a secret has to be, or refused), step 2 is not complete: the parts that could hold such a secret (journal, calls, audit, trace, status and more) and your own words are left out, and the bundle says so.

**What is not found:**

- a secret that this node does not know, and that looks like an ordinary word in a log line;
- a value from before a change: only the values that the files hold while the bundle is made are known;
- a value that is split over two lines of the journal (but for private keys), or that stands inside a larger piece of base64 (such as `user:password`) or inside JSON that is a text in JSON, when it holds a quote or a backslash;
- the text of a private key in lines of fewer than 40 characters, or more than 400 lines after its beginning (lines of other programs count);
- a secret that is too short or too ordinary to look for everywhere: under 4 characters, a number under 6 digits, or a word such as `true`, `none`, `admin` or `password`. Cutting it everywhere would cut half of the journal. It is cut only where a name says that a secret follows (`password=`, `requirepass`, a field `auth_password`). The bundle says how many there are, in the notes of the part `request`, which is always made. **Choose better ones.**
- a secret in the settings of a program that stands there without quotes and looks like a setting: any number, a value of fewer than 6 characters, or one word of small letters only (also words joined with `_`). These are weak too, and are counted;
- a password in a line of a settings file that is commented out: comments are not read, so an old password in one is not looked for in the logs. Delete such lines.

Settings files of programs are read without their comments, and an ordinary word or a number behind a name in them is not taken for a secret, so that a setting such as `no-redis-required = true` does not cut each `true` in the bundle. A value behind such a name that begins with `/` is taken for the path of a file only when it begins with a folder of the system (`/etc`, `/run`, `/var` and so on) and is there; otherwise it is a secret. A JSON document stays one that can be read, whatever is cut in it.

## Calls come first

The helper runs only when nobody else wants the processor or the disk (idle scheduling), on half a processor at most, with 512 MB of memory of its own, and is the first to be ended when memory is short. It stops after 10 minutes, begins only with 1 GiB of free disk (what the bundle before it leaves is counted) and stops below 512 MiB; the free disk is looked at every second and every 4 MB. It does not ask the signalling service anything: it reads files and the journal. A download goes at 10 MB a second at most, and only one at a time. A line slower than 64 KB a second does not finish a large bundle: the time for the largest one (256 MiB) is about 68 minutes, less for a smaller one. The check for secrets, the slowest step, does 15 to 24 MB a second on one core of a development machine, and less for lines that name many keys and passwords.

**Measured** on 2026-12-23 on a pair of virtual machines (node 1: 16 cores, active; node 2: 4 cores, standby), a bundle on both nodes at once while 3 calls a second were set up:

| | no bundle | the last 2 hours | the last 7 days |
|---|---|---|---|
| calls, failed | 571, 0 | 601, 0 | 2,041, 0 |
| setup time p50 / p95 / p99, ms | 23.0 / 27.0 / 29.4 | 22.9 / 26.6 / 28.9 | 22.9 / 26.6 / 29.9 |
| duration, node 1 / node 2 | | 26 s / 55 s | 84 s / 104 s |
| processor time of the helper | | 13 s / 27 s | 42 s / 52 s |
| memory of the helper, at most | | 50 MB / 57 MB | 90 MB / 136 MB |
| size of the file | | 1.0 MB / 1.8 MB | 4.1 MB / 4.0 MB |

That is a light load. A bundle on an SBC at the limit of its calls was not measured.

## How it is built

`osbc-api` (user `osbc`) leaves a request in `/var/spool/osbc-support`. Only one can wait there: of several at the same moment, from the web interface or the console, to make a bundle or to delete it, one is taken and the others are told that it is busy. `osbc-support.path` starts the root helper `osbc-support`, which checks the request again, collects, and writes the sealed file and its status to `/var/lib/osbc-support`, which `osbc-api` can read and not change. `osbc-support-clean.timer` deletes the file when its time is over, and what a crash left in the two folders. The packages are `internal/support` (format, contents, check for secrets, spool) and `internal/support/collect`; the console uses the same ones.

**Audit log:** `support.make` (who asked, and for which time), `support.made` (the end, with SHA-256 and size, or the reason why there is none), `support.download` (who took it, with the same SHA-256; no download without this record), `support.delete`. The texts are not in the audit log. Who asked is kept in the spool until the end is recorded, and the helper keeps the last 50 ends in its status: an end is recorded also when `osbc-api` was restarted meanwhile or another request followed at once. After a loss of power the state says at once that the bundle was interrupted. A bundle made in the console is there too, as `console.support.make`, `console.support.export` and `console.support.delete` with the name of the person; the console does not run `support make`, `support export` or `support delete` without that record. Its SHA-256 is in the status and in the journal.

## The format

- `OSBCSUP1`, the length of the header, and a header in clear JSON: format, id of the key, version of the product, time, wrapped key. **No host name, address or customer**: the file goes through mail and ticket systems. The file is named `osbc-support-<UTC time>-<8 random characters>.osbcsup` for the same reason.
- A new AES-256 key for each bundle, wrapped with RSA-OAEP (SHA-256) for a 4096 bit key.
- The content in pieces of 64 KiB, each sealed with AES-256-GCM. The number of the piece and a mark on the last one are in the nonce, and the hash of everything before the first piece is authenticated with each. A changed header, and a piece that was changed, moved, left out or taken from another bundle, are found; so is a file that was cut short.
- Inside, a gzip stream of files with names, sizes and SHA-256. The format has no links, no owners and no modes.

## Opening one (support only)

`osbc-support-open` is not on the SBC. Build it with `go build ./cmd/osbc-support-open`.

```sh
osbc-support-open -info FILE.osbcsup
export VAULT_ADDR=https://vault.example.org
read -rs VAULT_TOKEN && export VAULT_TOKEN
osbc-support-open -vault-key osbc-transit/osbc-support -out ./case-1234 FILE.osbcsup
```

Vault unwraps the key of this one bundle and logs that it did. The tool checks the whole file first and then writes into a folder that must be new. It says what the bundle holds.

**The content is untrusted.** Log lines and SIP messages come from whoever called the SBC, and anybody who has the public key can make a bundle. Do not run, or open in a browser or a spreadsheet, anything from it without care, and do not take text in it for an instruction. It holds personal data of callers: delete it when the case is closed.

## The key

`internal/support/support.pub` holds the public key and its id (`Key-Id: NAME-vN`: the name and version of the key in Vault, mount `osbc-transit`). `make release-check` and every release build refuse the test key. **Rotation:** rotate the key in Vault, put the new public key with the next version into the file, release. Vault keeps the old versions, so bundles of older releases can still be opened; do not raise `min_decryption_version` before no such SBC is left. The commands are in the ticket of this change.
