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
  service, drop data or change who can get in (`commit`, `rollback`, `discard`, `load running`, `config import`, `user role|reset|delete`, `token revoke`) must be
  typed in full, and at a terminal `commit` and `rollback` show the change and the price and ask for `yes`. Ctrl-C cancels the command that is
  running, not the shell; a line over 64 KiB is refused.

## Commands

| Command | What it does | Needs |
|---|---|---|
| `show whoami` / `show status` | who you are and your permissions / version, time, license, audit forwarding and rotation | any / `status.read` |
| `show config running [PATH]` | the configuration that runs, or a part of it | `config.read` |
| `show config candidate [PATH]` | the stored candidate | `config.read` |
| `show config diff` / `show config versions` | what a commit would change / the history, with a commit that waits for confirmation | `config.read` |
| `config export FILE\|- [running\|candidate] [SECTIONS]` | write the configuration (or `SECTIONS`, a comma list such as `trunks,routes`) as a versioned document to a **new** file of mode 0600 (never over an existing file, and the file itself is never a link; `-` prints it); the file is made only after the server has answered | `config.read` |
| `config import FILE [dry-run] [host-bound]` | load a document into the candidate and show the change against the running configuration; `dry-run` stores nothing; the host-bound sections `listen` and `rtpengine` are left alone unless `host-bound` is given; sections the document leaves empty that have content now are named (`empties:`). The file must be a regular file (not a link) of at most 2 MiB. At a terminal it shows the change and asks for `yes` first, and says so if what is stored differs from what was shown. It never commits: `configure`, `diff`, `commit` follow. Must be typed in full; not available in the configuration mode | `config.edit` |
| `show version` | this client's version, license and source URL (printed first), then the server's, from a route that needs no login (AGPL-3.0-only, section 13); a source URL from the server is shown only when it is a valid offer (`(the server sent no valid source URL)` otherwise); `-json` gives `{"client":...,"server":...}`, with only `client` when the server cannot be reached; fails when the server cannot be reached | nothing |
| `show users` / `show tokens` | the users and the API tokens | `users.manage` |
| `show audit [COUNT]` / `show audit verify` | the newest audit records / check the whole log | `audit.read` |
| `user create NAME ROLE`, `user role NAME ROLE`, `user reset NAME`, `user delete NAME` | manage users (the first password is asked twice) | `users.manage` |
| `token create NAME ROLE HOURS`, `token revoke ID` | API tokens | `users.manage` |
| `password` | change your own password (the session is renewed) | any |
| `configure` | enter the configuration mode | `config.read` |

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
| `save` | store the edits as the candidate (needs `config.edit`) |
| `diff` | what a commit would change (stores first) |
| `commit [confirm SECONDS]` | make it live (stores first; needs `config.commit`). It restarts the signalling service and drops the calls in progress. With `confirm` (10 to 3600 s) it reverts by itself unless confirmed |
| `confirm` | keep a commit that waits |
| `rollback VERSION` | make an earlier version the running configuration again |
| `discard`, `load running`, `versions`, `exit` / `end` | drop the candidate / start again from the running configuration / the history / leave |

Paths: `listen.address`, `trunks[0].host`, `trunks[name=carrier-a].port` (the list element whose `name` is `carrier-a`),
`security.allowed_sources[1]`. Example script:

```
configure
set listen.address 192.0.2.10
set listen.udp_port 5060
set rtpengine.socket udp:127.0.0.1:22222
set rtpengine.media_addresses ["127.0.0.1"]
append trunks {"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp"}
append routes {"name":"us","prefix":"1","trunk":"carrier-a"}
diff
commit confirm 120
```

A save while someone else changed the candidate is refused (`conflict`); leave and `configure` again to read it. If a commit is refused (the
check of Kamailio, a feature the license does not carry) the reason is shown and the candidate stays.

Not done yet: tab completion and command history in the interactive shell (needs a line editor, which this repository does not
depend on), and a command tree generated from the OpenAPI document.
