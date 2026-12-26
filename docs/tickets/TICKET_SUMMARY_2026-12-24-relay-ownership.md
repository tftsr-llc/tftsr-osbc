# The media relay follows the role of the node

## Description

After a takeover the relay still held the calls it had loaded from the other node as that node's: it never released them, their ports leaked, and a leftover
could keep a later call from being loaded. A standby that was restarted did not get the calls that were already up.

## Acceptance Criteria

- The relay of the active node owns every session; the standby's owns none.
- The standby has every session of a call that is up, or an alarm says how many are missing.
- A planned switchover that would cost audio is refused until a person confirms it, in the web interface, the API and the console. A takeover after a failure
  never waits.
- A session is released only when its call is proven to be ended.

## Work Implemented

- `ha.MediaOwner` tells the relay `active` or `standby`; `delete-delay = 0`; a relay patch keeps a session when a new version cannot be loaded.
- `ha.SessionSync` compares the two nodes every 5 s, loads what is missing, releases only what is proven ended, and raises alarms.
- The reaper releases a session without a dialog only when it was made while the signalling service here would have held its dialog.
- Console: `ha switchover anyway` asks for the phrase that the refusal of `ha switchover` named, and records it as the API does.
- The description size limits of `TICKET_SUMMARY_2026-12-24-sdp-limits.md` are part of this branch.

Known limits: sessions that nothing proves ended keep their ports until the relay's timeouts (`ha.sessions.unproven`, `media.sessions.unproven`). A call that
was taken over is now under the relay's `timeout` and `silent-timeout` (3600 s) like any other call of the node. (Merged with the
no-call-drops change: both timeouts are ten years, and nothing releases an unproven session by time.)

`TestAParallelRuleOfTrunksWithNames` fails now and then, on main too. Its late `180` is sent the moment the caller has the `200`, inside a window of Kamailio
6.1.5: the transaction goes on wait before the other branches are marked as cancelled, a reply in between is dropped, and no CANCEL follows. Measured: 7 of 50
calls with no delay, 0 of 50 with 300 ms. Neither the test nor the behaviour is changed here.

## Testing Needed

- Full `make integration` on the merged head.
- On the lab pair: calls with audio through a switchover, a crash and the loss of power of both nodes in turn; `ha switchover anyway` on a real console.
