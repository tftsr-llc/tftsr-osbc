# OSBC: configuration transactions through the API (candidate, diff, commit, confirm, rollback)

## Description

The SBC's configuration could only be rendered and installed by running `osbc-render` by hand. The management plane now owns it:
operators edit a candidate, see what a commit would change, commit it (the SBC checks it and restarts the signalling service, and goes back
to the old files if the check or the restart fails), can make a commit that reverts by itself unless confirmed, and can roll back to
an earlier version. Everything is permission-checked and audited.

## Acceptance Criteria

- A candidate is validated strictly (no unknown field at any depth, the configuration's own validation) and carries a revision: an edit
  or a commit based on a stale revision is refused (409), and only one of several parallel edits wins.
- The diff is a unified diff against the running configuration; equal documents give an empty diff.
- A commit applies the candidate through the applier; if it fails, nothing changes (running, candidate, history) and the answer is 422 with
  the reason; a configuration that needs a missing license is 402; one commit at a time; a commit that changes no file restarts nothing.
- A commit with `confirm_seconds` (10 to 3600) is reverted by itself, as a new version, unless confirmed in time; across a restart of the
  API too; a failing revert is retried and visible; no commit or rollback is accepted while one waits.
- Rollback makes an earlier version the running configuration again as a new version and leaves the candidate alone; the history keeps 20
  versions and their files.
- Viewers read, operators edit, administrators commit, confirm and roll back (the route table walk tests prove it for every route).
- Every change is an audit record naming who, the document digests, the revision, the version and the number of changed lines.
- The files are private (0700/0600), content-addressed and checked against their digest when read, one process owns the store.
- The system applier installs all or nothing, runs `kamailio -c`, restarts the service, puts the previous files back (and restarts on them)
  when either fails, and runs its commands as argument lists, never through a shell, with their output bounded.

## Work Implemented

- `internal/cfgstore` (store, unified diff, system applier), `internal/deploy` (`Installed`), `internal/api/configroutes.go`
  (`ConfigRoutes`, the error mapping), `cmd/osbc-api` (`-config-dir`, `-root`, the revert loop), `docs/API.md`, `docs/ROADMAP.md`.
- Tests: the store and the diff, the system applier (fake commands and real ones), the routes (roles, flows, failures, audit records,
  OpenAPI), the whole service over HTTPS including a commit through the real applier that fails cleanly where Kamailio is absent.

- Security review (13 findings) fixed: a candidate too large to read back is refused; an edit during a commit no longer deletes the committed document; a confirmation during a revert is refused (409 busy); command output captured race-free; the first commit on a fresh machine is undone exactly (`deploy.Snapshot`/`Restore`); revert retries capped at 3 and audited; the intent is saved before applying and reconciled after a crash; a missing old version only shortens the history; files are deleted only after the state is saved; Close waits for a change being applied; duplicate keys in a candidate refused; revert errors hidden from readers; commit/rollback have a 5 minute write deadline; absolute command paths. Open (roadmap): unprivileged API with a root helper, license loading, check on a staged copy.

## Testing Needed

- `make test lint` and `go test -count=1 -timeout 90m -tags integration ./...` (about 27 minutes).
- On a real SBC: edit and commit a configuration (calls in progress are dropped by the restart), commit with a confirmation and let it
  revert, break the configuration so that `kamailio -c` refuses it and check that the old files come back, roll back, restart the API
  during a pending confirmation.
- Open (`docs/ROADMAP.md`): a change that does not drop calls (it needs the high-availability standby), rtpengine's configuration is not
  part of the transaction yet.
