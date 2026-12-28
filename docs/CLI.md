# CLI

`osbc-cli` is the command line client of the management API ([API.md](API.md)). It is a thin client: it only calls the API, so it can do
nothing the API refuses (the roles are checked by the server), and the GUI, the API and the CLI always agree. It is in the image
(`/usr/sbin/osbc-cli`) and builds for Linux and macOS (`go build ./cmd/osbc-cli`).

## Connecting and logging in

```
osbc-cli -server https://192.0.2.10:8443 -ca /etc/osbc-api/api.crt
osbc# login alice                (asks for the password without showing it)
```

- The server must be an `https` URL, and its certificate is always verified: against `-ca` (PEM) or the system's roots. There is no switch to
  turn that off. A token is never sent to another server than the one the session was made for.
- `login` keeps the server and a token (never the password) in `~/.config/osbc-cli/session`, mode 0600; a session file others can read, or a
  link, is refused. After that `-server` and `-ca` may be left out (`OSBC_SERVER` and `OSBC_CA` also work). `logout` ends the session on the
  server and removes the file. A user whose password must be changed (`must_change_password`) is told to run `password`.
- For scripts, use an API token: `token create NAME ROLE HOURS` prints it once; keep it in a file of mode 0600 (`-token-file FILE`) or in
  `OSBC_TOKEN`; a token from the file or the environment goes to whichever `-server` is given, so an exported production token follows you to a lab
  server: keep it in a file for the one server. Without a terminal a password can only be given with `-password-stdin`, which reads a line of
  standard input when a command asks for one and so needs a one-shot command or `-f FILE` (standard input cannot be the commands and the
  passwords at once).

## Running commands

- `osbc-cli show status` runs one command (exit status 1 if it fails).
- `osbc-cli -f setup.osbc` runs the commands in a file, one per line (`#` starts a comment), in order, and **stops at the first failure**
  (`-f -` reads standard input). With no command and no `-f`, a terminal gets an interactive shell (prompt `osbc# `, `osbc(config)# `, and
  `osbc(config)* # ` while there are edits that are not stored) and a pipe is run as a script.
- `-json` makes `show` print the API's answers as JSON. Words may be shortened while they are not ambiguous (`sh st` is `show status`); `?`
  or `help` lists the commands, `show config ?` those under `show config`. Everything the server sends is cleaned of control characters
  before it is printed (JSON output shows them as \\uXXXX), so it cannot move the cursor or forge a line. Commands that restart the signalling
  service, drop data or change who can get in (`commit`, `rollback`, `discard`, `load running`, `config import`, `user role|reset|delete`, `token revoke`, `license ack-clock`) must be
  typed in full, and at a terminal `commit` and `rollback` show the change and the price and ask for `yes`. Ctrl-C cancels the command that is
  running, not the shell; a line over 64 KiB is refused.

## Commands

| Command | What it does | Needs |
|---|---|---|
| `show whoami` / `show status` | who you are and your permissions / version, time, license, audit forwarding and rotation, and the warnings of the running configuration | any / `status.read` |
| `show config running [PATH]` | the configuration that runs, or a part of it | `config.read` |
| `show config candidate [PATH]` | the stored candidate | `config.read` |
| `show config diff` / `show config versions` | what a commit would change / the history, with a commit that waits for confirmation | `config.read` |
| `config export FILE\|- [running\|candidate] [SECTIONS]` | write the configuration (or `SECTIONS`, a comma list such as `trunks,routes`) as a versioned document to a **new** file of mode 0600 (never over an existing file, and the file itself is never a link; `-` prints it); the file is made only after the server has answered | `config.read` |
| `config import FILE [dry-run] [host-bound]` | load a document into the candidate and show the change against the running configuration; `dry-run` stores nothing; the host-bound sections `listen`, `rtpengine` and `interfaces` are left alone unless `host-bound` is given; sections the document leaves empty that have content now are named (`empties:`). The file must be a regular file (not a link) of at most 2 MiB. At a terminal it shows the change and asks for `yes` first, and says so if what is stored differs from what was shown. It never commits: `configure`, `diff`, `commit` follow. Must be typed in full; not available in the configuration mode | `config.edit` |
| `show version` | this client's version, license and source URL (printed first), then the server's, from a route that needs no login (AGPL-3.0-only, section 13); a source URL from the server is shown only when it is a valid offer (`(the server sent no valid source URL)` otherwise); `-json` gives `{"client":...,"server":...}`, with only `client` when the server cannot be reached; fails when the server cannot be reached | nothing |
| `show users` / `show tokens` | the users and the API tokens | `users.manage` |
| `show mib [NAME [CHANNEL]]` | the SNMP MIB modules of the SBC / one as text, with the enterprise number this SBC uses, to save and load into a monitoring system (`osbc-cli ... show mib OSBC-ALARM-MIB > OSBC-ALARM-MIB.txt`); with CHANNEL for an SNMPv3 channel that has an `enterprise` of its own | `status.read` |
| `show alarms [HISTORY]` / `alarm ack NUMBER` | the active alarms and the newest cleared ones / say you have seen an alarm (it stays active until its condition goes); `show status` counts them by severity | `status.read` / `alarms.ack` |
| `show audit [COUNT]` / `show audit verify` | the newest audit records / check the whole log | `audit.read` |
| `user key list NAME`, `user key add NAME FILE [LABEL]`, `user key remove NAME FINGERPRINT` | the SSH keys with which a user opens the [console](CONSOLE.md) of the SBC; FILE is the public key (`.pub`), a private key is refused before anything is sent; your own password is asked for when it is your own account | your own, or `users.manage` |
| `user create NAME ROLE`, `user role NAME ROLE`, `user reset NAME`, `user delete NAME` | manage users (the first password is asked twice) | `users.manage` |
| `token create NAME ROLE HOURS`, `token revoke ID` | API tokens | `users.manage` |
| `support list` / `support show` | what an encrypted support bundle holds / the one of this node, with its SHA-256 ([SUPPORT-BUNDLE.md](SUPPORT-BUNDLE.md)) | `support.manage` |
| `media sessions` | the sessions of the media relay without a call that stay ([MAINTENANCE.md](MAINTENANCE.md#releasing-a-media-session-without-a-call)) | `maintenance.read` |
| `media release CALL-ID` | release one, which cuts its audio if it is in use; at a terminal, after the phrase; typed in full; the last packet time shown is as of the list | `maintenance.manage` |
| `support make [HOURS] [call-id ID] [note TEXT]` | make one (the last 2 hours unless `HOURS` says otherwise, at most 168) and wait for it | `support.manage` |
| `support download [FILE]` / `support delete` | write it to a **new** file of mode 0600 and compare its SHA-256 / delete it | `support.manage` |
| `password` | change your own password (the session is renewed) | any |
| `configure` | enter the configuration mode | `config.read` |

## The generated `api` tree

Every operation the server publishes in its OpenAPI document (`GET /v1/openapi.json`, which needs no login) is also a command, named after its
operation id: `users.update` is `api users update`, `audit.verify` is `api audit verify`. The tree is read from the server the first time an `api`
command is used (and again by `api list`), so a route a newer server has is in the CLI without a new client; the dedicated commands above are still
the way to do what they do (they format the answer, ask for passwords and confirm).

```
osbc# api list                                   the operations, what they call and the permission they need
osbc# api users list
osbc# api audit list ?limit=20                   a query is ?name=value&name=value
osbc# api users update bob {"role":"operator"}   path parameters first, then the query, then the body as JSON
osbc# api ha takeover {"confirm":"THE OTHER NODE IS POWERED OFF"}   on a standby whose dead partner is off (OPERATIONS.md)
```

- The answer is printed as JSON, cleaned of control characters like everything else. An answer with no body prints `done`.
- A command that writes (`POST`, `PUT`, `PATCH`, `DELETE`) must be typed in full and, at a terminal, asks for `yes` first; a read may be shortened (`api us li`).
- A value typed for a path parameter is `A-Z a-z 0-9 . _ @ -` (up to 128 characters, never `.` or `..`) and is escaped; the body must be one JSON object or list
  and nothing after it. These are checked before any request is made. The roles are the server's: a viewer who types `api users list` is refused with
  `forbidden`.
- **The document is not trusted.** It is read strictly: a path must be `/v1/` and plain steps (no host, query, fragment or dot step), the host is always the
  one of the session, ids and parameters must match a fixed shape, at most 500 operations are read, and a document that does not fit gives no commands
  at all (the error is `cannot load the operations of the server`). Texts from it are cleaned before they are shown.
- **Operations that carry a secret are withheld**: `login`, `logout`, `password.change` and every operation whose request body names a property like a
  password, secret, token or key (a property that cannot be followed counts too), or whose schema cannot be fully checked (a free-form object, an unknown keyword, a reference that cannot be followed); a typed body or query with such a name is refused too, because a command line is kept in the history and in process listings.
  `api list` names them; use `login`, `password`, `user create` and `user reset`, which ask without echo.

## The configuration mode

`configure` loads the stored candidate, or a copy of the running configuration when there is none, as a JSON document. Edit it by path;
the server validates what is stored (strictly: an unknown field at any depth or a value the configuration refuses is rejected with the
reason), so the CLI needs no copy of the schema.

| Command | What it does |
|---|---|
| `show [PATH]` | the document, or a part |
| `set PATH VALUE` | set a value; `5`, `true`, `null`, `"text"`, `[..]`, `{..}` are JSON, anything else is text (so is a number with a leading zero) |
| `unset PATH` | remove a key or a list element |
| `append PATH VALUE` | add to a list (made if absent) |
| `save` | store the edits as the candidate (needs `config.edit`), and show its warnings |
| `diff` | what a commit would change (stores first) |
| `commit [confirm SECONDS]` | make it live (stores first; needs `config.commit`). Before the question it says what the change does to the calls and how many there are, and after it how many go on ([KEEP-CALLS.md](KEEP-CALLS.md)). With `confirm` (10 to 3600 s) it reverts by itself unless confirmed. The warnings of the candidate are shown before the question (without a terminal, after the commit); they never refuse it While a call to 911 rings, a change that restarts the signalling service is refused; at a terminal the phrase `CUT THE RINGING 911 CALL` is asked for ([KEEP-CALLS.md](KEEP-CALLS.md#while-a-911-call-rings)). A change of the HA settings that would cut live audio is refused; at a terminal the phrase that the refusal names is asked for, a script is only told ([HA-REPLICATION.md](HA-REPLICATION.md#actions-that-would-cut-audio)). The same for `rollback` |
| `confirm` | keep a commit that waits |
| `rollback VERSION` | make an earlier version the running configuration again |
| `license ack-clock` | say that the clock is right after a rollback was found (administrator; asks for `yes` at a terminal; typed in full) |
| `discard`, `load running`, `versions`, `exit` / `end` | drop the candidate / start again from the running configuration / the history / leave |

Paths: `listen.address`, `trunks[0].host`, `trunks[name=carrier-a].port` (the list element whose `name` is `carrier-a`),
`security.allowed_sources[1]`. Example script:

```
configure
set listen.address 192.0.2.10
set listen.udp_port 5060
set rtpengine.socket udp:127.0.0.1:22222
set rtpengine.media_addresses ["127.0.0.1"]
append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}
append routes {"name":"us","prefix":"1","trunk":"carrier-a"}
diff
commit confirm 120
```

A commit needs every trunk to say where its audio comes from: `media_from_sip_addresses` (its SIP addresses) or `media_networks` (the list of addresses and
networks); callers that are no trunk need the same under `security`, for example `set security.media_from_sip_addresses true`.

A save while someone else changed the candidate is refused (`conflict`); leave and `configure` again to read it. If a commit is refused (the
check of Kamailio, a feature the license does not carry) the reason is shown and the candidate stays.

## Line editing, completion and history (at a terminal)

At a terminal the shell has its own line editor (`internal/cli`, no dependency). Keys: the left and right arrows, Home and End (also Ctrl-A and
Ctrl-E), Backspace, Delete (also Ctrl-D on a non-empty line), Ctrl-K (delete to the end), Ctrl-U (delete to the start), Ctrl-W (delete a word),
Up and Down (also Ctrl-P and Ctrl-N) through the history, Ctrl-D on an empty line ends the shell, and **Tab** to complete. **Ctrl-C clears the
line** and shows a new prompt: nothing that was typed is run by the Enter that follows. (While a line is edited the terminal's own signal keys are
off; Ctrl-Z and Ctrl-\ do nothing. A command runs with the terminal back in its normal mode, so Ctrl-C interrupts it as always.) A line longer than
the terminal scrolls sideways. A line over 64 KiB is refused as a whole, never run in part. A lone Escape key does not swallow the next key. If the
terminal cannot be put in the editor's mode, plain lines are read and the shell says so once.

**What is typed or pasted is never sent back to the terminal as it came.** The editor writes only its own sequences (erase to the end of the line,
cursor right, and the switches of bracketed paste and focus reports). A control character, an escape sequence it does not know (operating-system commands and the
like are read to their end and dropped), and every character that is invisible, changes the direction of the text, combines with the one before
it, takes two columns or is a space other than the plain one is dropped: so a paste cannot move the cursor, forge a line, hide text or put the display
out of step with the line. The characters kept are ASCII, the Latin, Greek and Cyrillic letters, and the punctuation, currency signs, arrows and mathematical operators of one column; everything else (wide and fullwidth characters, emoji, right-to-left scripts, which a terminal may show in another order than the line is in, combining and invisible characters, other spaces, code points that are not assigned) is refused. A line that is wider than the terminal scrolls, with a `<` in front when text is hidden on the left and a `>` behind when it is hidden on the right, so that nothing is hidden without a mark. While a line is edited the terminal's own extensions (Ctrl-V, Ctrl-O, flow control with Ctrl-S) and focus reports are off. The terminal is put back when the
shell ends or is ended by `SIGTERM`, `SIGHUP` or `SIGQUIT` (the exit is forced after half a second even if the terminal does not take the
restore, for instance because its output is stopped); a process killed by `SIGKILL` cannot put anything back, and `reset` does.

**Behind a question.** After `yes` and after a password the shell looks for a moment whether more comes (0.3 seconds, and 1 second behind a password). When it does, the command is cancelled and what came is thrown away. The next line at the prompt is not run by an Enter that comes together with it: it stays there, the shell says why, and Enter runs it or Ctrl-C drops it. A program that types into the shell, such as an `expect` script, better uses `osbc-cli COMMAND` or `osbc-cli -f FILE`, which do not ask for `yes`. At the prompt it has to send the first command after a question without its end and Enter on its own, at least 0.1 seconds later.

**Pastes.** (A paste made while a command is running is not marked by the terminal, because the terminal is then back in its normal mode: its lines are typed-ahead input, as in any shell.) Where the terminal supports *bracketed paste* (almost every one), what lies between its marks is text and nothing else: no key in
it is acted on, only the **first line** of it is kept (at its first line break the rest is dropped and the bell rings once, so a password pasted
after a command, `login admin` and the password on the next line, never reaches the command line), and the line waits for your own Enter, so you
see what you are about to run. **Use a terminal that also strips escape sequences and control characters from pastes** (xterm, kitty, iTerm2,
VTE-based terminals and most others do): then nothing hostile can be in a paste at all. For one that does not, a hostile text can hold the end mark,
a control code or an escape sequence itself, and time cannot tell a slow paste from a person, so the editor takes these as **proof that the paste
is hostile**: a control code (Ctrl-C included, whoever pressed it), an escape sequence, or an end mark with no paste open, and any byte but Enter less than
0.1 s behind a paste's end mark (a terminal sends nothing there; a person is slower; an Enter there, as a paste-and-Enter macro or a fast key sends it, is only refused with the bell). It then drops the line, flushes the terminal's input queue,
tells you (without a word of what was pasted) and **throws away everything that arrives until the input has been quiet for a second**. Leaving a
paste that never ends is the same: press Ctrl-C, wait a second. If the rest of a hostile paste comes after a stall of a second or more, it is no
longer thrown away, but it cannot run anything on its own: **on a line that holds pasted text, or in which a key was ignored or an escape key came in a burst (a line that held a
hostile paste is one), an Enter that arrives in a burst (less than 0.1 s after the editor was ready for it) is not honoured**: the bell rings, and you press Enter
yourself, after a pause, and see what runs. **What remains** (a terminal that does not strip escapes, and an attacker who also controls a delivery
stall of 0.1 s or more between the bytes being read, placed exactly before the Enter): the lines of such a paste, each placed after a stall, are shown on your command line and could be run by an Enter that
looks like yours; that is why you should use a terminal that strips them. Where bracketed paste is not supported nothing marks a paste, and the same
timing is all there is, a best effort: keys that follow the one before in under 0.1 s (a person's keys do not, except a key held down; a fast typist
or a slow link can bunch them) are ignored if they are the control keys Ctrl-A, B, D, E, F, K, N, P, U, W or Tab (the bell says so: press the key again); a burst that holds an arrow,
Home, End or Delete acts but makes the line untrusted (so does anything that follows a control or escape key at once, and a line that starts with what a
previous line of the same burst left behind: **the lines of a multi-line paste after the first** are untrusted, whatever the terminal, when they are already queued when the line before them ends, or arrive less than 0.1 s after the prompt is ready (what arrives after a longer gap, a network stall for one, is taken as typing and can be run by its own Enter, as the first line can; a paste without bracketed paste is as exposed as ever): so is what is queued while the first prompt is drawn; typed-ahead input behind a line that ended in a burst or was untrusted, or that is queued when a line ends, needs one Enter after a pause; so does a new line after Ctrl-C on a line that was untrusted), so an Enter in the same burst is not honoured; and a paste that ends in a line break ends the line, as in any shell without
bracketed paste, so on such a terminal paste with care. A terminal whose Enter key sends carriage return and line feed (the terminal driver turns each into an Enter) is not supported: the second Enter counts as a line queued behind the first, so each line needs a second Enter after a pause. What was typed ahead or pasted after a command is **never** the answer to a question the
command then asks: the `yes` of `commit`, `rollback`, `config import` and the like is read only after what had already arrived is thrown away (it is
typed with the terminal's echo on), and the password of `login` is read from the same reader as the commands, so a password typed ahead goes to the
password prompt, not to the shell, the screen or the history.

**Completion** offers the next word of a command (words may be shortened before it: `sh co ru<Tab>` is `show config running`), the roles after
`user create NAME`, `user role NAME` and `token create NAME`, `confirm` after `commit`, `dry-run` and `host-bound` after `config import FILE`, `running`,
`candidate` and the sections (a comma list goes on from its last section) after `config export FILE`, and, in the configuration mode, the path
of `show`, `set`, `unset` and `append`: the keys of the document being edited (a dot after one that holds an object, a bracket after a list),
and inside a bracket the indexes and the names (`trunks[name=carrier-a]`). One candidate is put in; several are extended to what they share, and
when there is nothing more to add they are listed (at most 200, with the rest counted). A name that cannot be typed (control or invisible
characters, which could come from the server's document) is never offered.

**History** is kept in `osbc-cli/history` in the user's configuration directory (`~/.config` on Linux, `~/Library/Application Support` on
macOS): mode 0600 in a directory that others cannot write, the last 1000 lines. The file and the directory are checked when it is read and at every
write: it is refused (and the history kept in memory only, with a message) if it is a link, not a regular file, owned by another user or readable
by others, or if the directory is writable by group or others. A line is kept only if it is plain text typed by a person of at most 4096 bytes; a
line that starts with a space, an empty one and a repeat of the last are not kept; lines of the file that are not plain text are skipped when it is
read, and only the end of a file over 4 MiB is read. **A line that may hold a secret is not kept**: `login`, `password`, `user create` and
`user reset` (they ask for a password), and any other line that has pass (password, passphrase, passwd), pwd, pin, secret, token, key, psk,
credential, private or auth in it (except `show`, `token` and `help` lines). That list is a best effort, not a promise: **the sure way to keep a
line out of the history is to start it with a space.** Everything else you type is kept. `-no-history` (or `OSBC_NO_HISTORY` set to any non-empty
value) keeps nothing in a file.

Not done yet: a command tree generated from the OpenAPI document.
