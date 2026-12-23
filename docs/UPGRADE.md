# Upgrading from a mounted ISO (M5)

There is **no internet-based upgrade**: the SBC never reaches out for software. A new OSBC ISO is mounted on the host and read from there. This page says what is built (slice 1: the trust in the medium) and what is not.

## The medium

An unpacked ISO has `repo/` (the packages), `manifest.json` and `manifest.json.sig`. The manifest (format 1, product `osbc`) names the version, the oldest version it can be upgraded from (`min_from`), the architecture and every file under `repo/` with its size and SHA-256. The signature is Ed25519 over `osbc-upgrade-manifest-v1\n` and the manifest bytes.

## Built: `osbc-upgrade verify -iso DIR [-keys DIR]`

Read-only. It changes nothing on the host. In this order, and each step refuses the medium:

1. The host's trusted keys are read from `/etc/osbc/upgrade-keys/*.pub` (64 hex digits each, not all zero). The folder and every file must be owned by root, plain files, and not writable by group or others; a folder that is not, or cannot be read, gives no key, a bad key file is said and skipped, and with no key at all nothing is verified. The keys are part of the installed image and are never fetched; more than one is allowed for a rotation.
2. The signature is checked against the manifest **before the manifest is read as data**.
3. The manifest is read strictly: one document, known fields only, a numeric `major.minor.patch` version, a path under `repo/` that is clean and relative, a lower-case SHA-256, at most 2000 files, `min_from` not above the version.
4. The layout comes before any package is read: anything in `repo/` that the manifest does not list (a package `dnf` would install), anything that is not a plain file or folder, more than 2000 entries (plus 100 folders) or nesting deeper than 8 refuses the medium. Everything is opened relative to the mounted root and never leaves it.
5. Every listed package is looked at without following links, opened without blocking (a pipe or device node on the medium must not hang or trigger the host), checked to be the very file that was looked at, and read once: its size and hash must be exactly as listed. A listed package that is missing, changed, swapped meanwhile or not a plain file refuses the medium.
6. It may upgrade this host only if the architecture is the same, the medium is **newer** than the host (no downgrade, no same version), and the host is not older than `min_from`. A development build (`dev`) is not upgraded.

A manifest is also read without parser differences: keys must be spelled exactly as defined, none twice, valid UTF-8, no unknown field.

## Built: `Stage` (what the install must use)

A medium can change under the reader (a virtual CD or USB stick served from elsewhere), so a package that was verified must not be read from the medium again. `upgrade.Stage(root, keys, dest)` verifies the medium and copies every package into a new folder (mode 0700, must not exist) while hashing it in the same pass; the copy is the bytes that were hashed, and a medium that fails leaves nothing behind. The install slice gives `dnf` that folder only (no network), and never reads or runs anything of the medium that the signed manifest does not list. It also refuses a medium that is not mounted read-only with `nodev,nosuid,noexec`, and should write an audit record (manifest hash, version, which key matched, result).

## Built: `osbc-upgrade-sign` (the release pipeline's tool, never on an SBC)

`genkey` makes the key pair (the private key mode 0600, never overwritten, no half file left on a failure), `manifest` lists `repo/` of an unpacked ISO (streaming the hashes) and writes `manifest.json` (a manifest a host would refuse is not written), `sign` signs it: it refuses a key file that others can read, and checks the tree as a host would before it leaves the signature (a tree that does not match its manifest gets none). The private key stays in the release environment; the production key should live in an HSM or an offline, encrypted store (the plain seed file is for the pipeline's own use only), and the upgrade key is used for upgrades only. Revocation or a minimum-version floor for a signed medium is not built.

## Built: the run (`upgrade.Apply`, `upgrade.Recover`; M5 slice 2)

Everything the run does to the host is injected (`Env`), so the order and every way back are tested with a fake host that keeps what dnf and rpm would. Not wired to a command yet.

1. One upgrade at a time (a lock); the state folder (`StageRoot`, `/var/lib/osbc-upgrade`) must be root-owned, mode 0700, under folders nobody else can change; an unfinished upgrade (a journal) refuses a new one until `Recover` has run.
2. The medium must be its own mount point, mounted read-only with `nodev`, `nosuid` and `noexec` (read from `/proc/self/mountinfo`, a bind of a writable file system is refused).
3. The medium is verified and copied (`Stage`) into `staging/`, after the check that it is for this host (newer, not below `min_from`, same architecture) and that there is room (3 times its size).
4. **The way back must exist and be the release that runs:** `previous/` holds a verified copy of the release that runs now. Its version and architecture must be the host's, and its package versions (read from the rpm file names) must be the installed ones, else nothing is touched. A copy that this host accepted is verified later by the hash of the manifest it was accepted with (`accepted-sha256`), so a signing key that was rotated out never locks the host out of its way back; a copy that came with the image is verified by the signature. Every package is hashed either way. The image must ship `previous/` from its own signed medium.
5. The node is quiesced (this refuses the active node of a pair: decision 5) and drained (calls that do not end in time: the node is resumed and nothing was changed), the configuration saved, and a **journal** is made durable.
6. `dnf upgrade` from the staged repository only (`--disablerepo=*`, one `--repofrompath`, `--disableexcludes=all`, `--noplugins`, `--refresh`, no network), with `SYSTEMD_OFFLINE=1` so no scriptlet restarts a service. The installed versions are then compared with the ones in the staged copy (an exclude or a version lock that left a package behind fails the upgrade). The configuration is checked with the new binaries before any restart, then the services are restarted and the health checked.
7. Any failure from step 6 on takes the way back: `dnf distro-sync` from `previous/` (it converges from any mix of versions, in either direction), a check of the versions, the saved configuration imported, restart, health, and only then the node is resumed. A way back that fails leaves the node quiesced, the journal in place and a critical record: nothing resumes a node that is not healthy.
8. After the new release is healthy, the journal says so, `staging/` replaces `previous/` (an order that can be finished after a power loss at any point), and the node is resumed.
9. **Power loss:** `Recover` reads the journal. Before the new release was found healthy it takes the way back; after, it finishes keeping the new release and resumes the node.

Every refusal and stop is on record (`upgrade-refused reason=...`, with the manifest hash and the key that signed it when known; no paths or command output), as are the installed versions after the transaction, the rollback and its failure.

## Built: the command and the host side (M5 slice 3)

`osbc-upgrade apply -iso DIR [-keys DIR] [-state-dir DIR] [-drain-wait 10m] [-drop-calls]` and `osbc-upgrade recover` (both root only; `verify` as before). The host side (`cmd/osbc-upgrade/env.go`, `internal/upgrade/host.go`):

- **Programs** run only from a fixed list by absolute path (rpm, env, dnf, systemctl, kamcmd, kamailio, osbc-render), never through a shell, with an environment of their own (`PATH`, `LC_ALL`, and `SYSTEMD_OFFLINE=1` for dnf only), a time limit and an output limit, in a process group that is ended whole on a timeout; what a program prints to its error output reaches the journal only as clean lines with the program's name in front. `env` is accepted only as `env SYSTEMD_OFFLINE=1 dnf ...`.
- **Lock:** `flock` on `<state-dir>/lock` (released when the process ends, whatever the way); the state folder must be root-owned 0700 under folders nobody else can change.
- **Quiesce and resume** go through the maintenance helper (`internal/maint`: the code is a 503; the active node of a pair is refused, the standby is kept from taking over). **Drain** waits for the dialogs to end up to `-drain-wait`; if they do not, the upgrade stops and the node is resumed, unless the operator asked for `-drop-calls`; a number of calls that cannot be read is never taken for none.
- **Configuration:** the store folder belongs to the service user, who can change it at any moment, so root never builds into it or follows a link in it. The save walks the folder through its opened handle and takes only plain files and folders owned by the folder's owner with no other name elsewhere (a pipe, a link or a foreign file refuses the save). The restore builds the saved copy in the state folder (which must be on the same file system) and puts it in place with renames (a rename replaces a link, it does not follow it); what was added since is gone; then the release installed at that moment renders it again. **Check** reads the running document through the opened store folder and gives it to `osbc-render -config - -root /` on its standard input (the renderer never opens a path of the service user's folder), then runs `kamailio -c` on the result before anything is restarted.
- **A node quiesced on purpose** (by an operator) is not upgraded: the upgrade would end by lifting their quiesce.
- **Restart:** systemd reads the units again first; the timers and paths of the release are restarted and its sockets and services started at the end, so that what a release brings new runs without a reboot (a changed socket, and a service that runs once at boot, wait for the next boot). every active `osbc-*.service` (the helpers that run as one-shots from path units and the recovery unit are left out; names are matched strictly) with `rtpengine` in one command, then `kamailio` in a command of its own (systemd orders the jobs of one command by the units' dependencies, not by the order of the names). **Health:** the services that were restarted are active (a service that was already failed before is not one of them, so it cannot roll back a good upgrade), the control socket answers `core.uptime` and the dialog counts; it is tried for 90 s.
- **Audit:** every event is one clean line (printable ASCII, cut) in the journal, `osbc-upgrade: <event> key="value" ...`, with every value quoted. A terminal that drops does not end an upgrade (SIGHUP is ignored).
- **Recovery at boot:** `osbc-upgrade-recover.service` (ordered after the services it restarts; without `NoNewPrivileges` and the address-family restriction, which the package manager and its scriptlets need under SELinux) runs `osbc-upgrade recover` only when `/var/lib/osbc-upgrade/upgrade.journal` exists. The image creates `/var/lib/osbc-upgrade` (0700) and `/etc/osbc/upgrade-keys`; the image build must place the first `previous/` (the signed medium of the release installed, staged) and the public key there.

## Built: the package `osbc`

Everything of this repository that an SBC has is one RPM, `osbc-X.Y.Z-1.x86_64`: the programs, the units, the drop-ins of the units of other packages, the settings of the host and the license texts. The image installs it in one transaction with the signalling service, the media relay and the other packages, so an image and an upgraded host hold the same files. `make osbc-rpm OSBC_VERSION=X.Y.Z OSBC_RELEASE_DATE=YYYY-MM-DD` makes it alone.

- **`packaging/osbc/files.list`** says what is in it (mode, source, target), and `units-enabled` which units start at boot. A new file of `packaging/sbc` that is not in the list fails a test.
- **The users** have fixed ids and are made before the files are put in place; one that is there is left alone.
- **`/usr/libexec/osbc-settle`** runs when a transaction has ended, after the scripts of every other package, and puts back what an upgrade of the signalling service, the session database or the time service undoes: `/etc/kamailio` and `/etc/valkey` belong to root, the time sources are the two the license requires, the units are enabled. It changes only what the service users own there, restarts nothing, and can be run by hand. `osbc-upgrade` runs it again as a step of its own after every transaction, on the way back too, because the package manager does not say when it failed and does not run it when `osbc` itself was not moved. A unit that an operator masked stays masked; one that was only disabled is enabled again.
- An upgrade moves `osbc`, `kamailio`, `kamailio-tls`, `kamailio-http_client`, `ngcp-rtpengine` and `ngcp-rtpengine-kmod-src`. A medium, and the kept release, must hold all of them, and `osbc` must have the version of the manifest. A build without a version is `0.0.0-0.dev`, older than every release.
- **An SBC made before this has no package `osbc`**, and `osbc-upgrade` refuses it: it is installed again from the new image.

Open: the boot layer of the appliance (kernel, GRUB, the journal and log drive scripts) is not in a package yet, and the kernel module of the relay is built for one kernel, so an upgrade that changes the relay's kernel interface falls back to userspace forwarding.

## Not built yet

- The ISO itself (Kickstart, the same medium installs a new SBC), signing the RPMs (the manifest hash covers them meanwhile), and placing the public key and `osbc-upgrade` in the image.
- Checked on the real host only (the lab pair, once the image carries the tool): a live test on Rocky 9 dnf (the `--setopt=osbc-upgrade.gpgcheck=0` on a `--repofrompath` repository, the cache under a reused repository id, `SYSTEMD_OFFLINE=1` keeping the service process unchanged, `distro-sync` from the kept repository, a power loss during the transaction).
- From the review of the command, to settle on the lab pair: `osbc-render` runs as root with no sandbox here (the same input reaches it through `osbc-apply.service`, which is sandboxed): run it in a scope with the same restrictions; an enforcing SELinux Rocky 9 host with a power cut during the transaction; whether restarting `osbc-firewall.service` reloads the rules atomically; an audit line when the HA peer is lost during the run.
- The self-test calls: the health check is the services up, none failed, and the control socket answering about the dialogs. A self-test OPTIONS needs the listen address of the SBC, and a self-test INVITE cannot pass while the node is quiesced (it refuses new calls): both belong to the lab test, and the INVITE is made after the resume by the operator's own check.
- The license check. The mount flags should also be taken from `fstatvfs` of the opened medium and its device number, not from the path alone.
- RPM signing: then `gpgcheck=1` with a key file that is already on the host (never a key from the medium or the staged copy; `-y` would import it), and the repository metadata must be checked to point only inside the tree.
- Reaching it from the CLI, the API and the GUI.

## Built: the rolling upgrade of a pair (M4.8g)

Each node is upgraded from **its own** mounted ISO (a node never installs from its peer), one after the other, with no switch back:

1. On the **standby**: `osbc-upgrade apply -iso <dir>`. It quiesces the standby (the active node of a pair is refused, MAINTENANCE.md decision 5), installs, checks, restarts, tests health, and resumes it.
2. On the active node: `POST /v1/ha/switchover` (or `osbc-cli`): the upgraded node takes the role. There is no switch back, so the pair has one glitch only.
3. On the **former active node**, now the standby: `osbc-upgrade apply -iso <dir>`.

The pair is on two releases between steps 1 and 3, and no more than that. The active node tells its standby its release with every offer of the shared configuration (`release` in the offer), and the standby **refuses an offer from a release more than one release away** (the same major number and minor numbers at most one apart; an offer without a release is from before this check, and a development build says none). The refusal is the existing replication alarm `replica.refused`, with the reason "release: ... upgrade the nodes one after the other", so a pair left half way for long shows it. A predecessor that does not know the field refuses the offer outright ("not a replication request"): the active node then offers again without the release and goes on doing so while it is active, so the first roll to the first release with the field works (that one roll is not checked, because the older standby cannot check it); from then on every roll is checked. The version of a release build is three numbers (`X.Y.Z`; the image build refuses another).

The second node is not upgraded by the first: finishing step 1 and then waiting is safe (the pair works on two releases), and a failed step 1 rolls itself back and leaves that node quiesced (STOPPED, with the journal), so the active node keeps the calls.

### The configuration is frozen during the roll

Owner decision, 2026-12-22: changes of the configuration are refused from the start of the upgrade of the first node until both nodes run the same release, and an administrator can lift that for an urgent change.

- **Refused** (409 `frozen`): saving or importing a candidate, a commit, a roll back, by anyone and on both nodes. Not refused: reading, a trial import, the confirmation of a commit that waits (and its automatic revert), throwing the candidate away, and what the standby takes from the active node.
- **While a node is upgraded** `osbc-upgrade` keeps the file `/var/lib/osbc-upgrading` there, from before the quiesce until the node is upgraded or back on its release. It stays when an upgrade did not end (a rollback that failed, a power loss) until `osbc-upgrade recover` has done its work, which it does at boot by itself. An upgrade that is stopped (Ctrl-C, a stop of its service) while it waits for the calls resumes the node; one that was killed there is cleared by `osbc-upgrade recover` too. A single SBC is frozen for that time too, so that what is saved for a rollback is what runs.
- **Between the two upgrades** the nodes know each other's release from the replication: the active node tells its own with an offer, and the standby answers every request with its own and whether it is being upgraded. What a node last heard stays true while the other is not reached. The management service keeps what it heard (`peer-release.json` in its state folder), so that a restart does not end the freeze. Development builds have no release and freeze nothing. A standby of the release before this does not tell its own: in the first roll to a release with the freeze, the upgraded node knows the other's release from the next offer only, up to five minutes after its upgrade; hand the role over after that, or the first roll is not frozen.
- **Lifting it:** `POST /v1/config/freeze/lift` with the typed words `CHANGE DURING UPGRADE`, on the page Configuration, administrators only, audited. It lasts an hour on that node, or until its management service starts again. A change made then goes to the other node as always: a node that does not know a field of the newer release refuses it (`replica.refused`), and what is changed on a node while it is upgraded is lost if that upgrade is undone.
- `GET /v1/config/freeze` says whether it is frozen and why.

## Built: from the web interface

An administrator (`upgrade.manage`, admin role only) can stage a release ISO on the Upgrade page, have it checked, and install it. Nothing about the trust changes: the SBC never fetches software, and the release's signature is judged by `osbc-upgrade` against `/etc/osbc/upgrade-keys`.

- **Staging.** The page sends the ISO in pieces (at most 8 MiB each, 4 GiB in all) to the management service, which writes it into `/var/spool/osbc-upgrade` (owned by the service user). The service never runs anything as root.
- **The root helper** `osbc-upgrade-web` (started by `osbc-upgrade-web.path` when a request file appears; a one-shot, never running otherwise) takes the request, refuses an image over the cap or without room for its copy, copies the image into `/var/lib/osbc-upgrade-web` (root only) while hashing it, checks the hash is the one the request names, mounts the copy read-only with `nodev,nosuid,noexec` and runs `osbc-upgrade verify` or `apply` on it. The status (`status.json`) says what happened; a run that never ended (power loss) is shown as interrupted after 27 hours and does not block the page.
- **Rules of the service.** Applying needs the typed words `UPGRADE THIS NODE` (or `UPGRADE THIS NODE AND END CALLS` when calls are to be ended); the active node of a pair is refused (upgrade the standby, hand over, then the other), and so is a node whose role cannot be read. Every request is audited with the image hash and the request id.
- **Open (owner decision / M5):** the helper mounts the image before `osbc-upgrade` can check its signature, because the signature is inside the ISO. A detached signature over the ISO's hash, published by the release pipeline and checked by the helper before the mount, would close that; it needs the M5 release pipeline. Until then an admin token can make root mount an image it chose (`ro,nodev,nosuid,noexec`; nothing is installed unless the signature checks out). Also open: the role is checked when the request is made, not again while `osbc-upgrade` waits for calls to drain; and uploads use the user's shared write allowance.
