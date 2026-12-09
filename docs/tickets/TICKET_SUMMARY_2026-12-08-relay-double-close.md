# Media relay closes control connections twice (one-way audio, crash)

## Description

RTPEngine mr26.3.1.5 can close a TCP ng control connection twice when two
poller threads handle its closing at once. The second `close()` lands on
whatever reused that descriptor number, which can be a media socket. Load tests
showed calls with no audio in one direction (8 of 126,572 in a 15-minute run)
together with `Failed to add stream_fd to poller` errors. The same race also
crashes the unpatched relay when a local client hangs up before reading its
reply. The session reaper opened one TCP connection per command, about a
thousand per run.

## Acceptance Criteria

- The relay never closes a control connection twice, and clients that close
  early or reset do not crash it.
- The reaper uses one control connection per run and can never credit a reply
  to the wrong request.
- The package is documented as patched, with the upstream commit ids.

## Work Implemented

- Backport of seven upstream commits (master only, in no release) applied by the
  RPM spec; release raised to `-2`. One further upstream commit is left out
  because it adds a lock-order cycle.
- Reaper client reuses one connection, drops it after any unreadable answer and
  never resends a command.
- Connection-storm integration test and its load tool.
- Build script removes old RPMs before building.

## Testing Needed

- `make integration` on the branch.
- Build and storm test of the x86-64 package: the reproduction and fix were
  shown on an arm64 build only.
- Long load run with the patched relay and the reaper enabled: no one-way
  streams and no `Failed to add stream_fd to poller`. Until then, the link
  between this race and the observed one-way audio is not proven.
- Reply of a full `list` at 6,000+ sessions on one connection.
