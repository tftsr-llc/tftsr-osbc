# No-progress timer for destinations that send only 100 Trying

## Description
A destination that answered an INVITE with `100 Trying` and nothing more kept the call until `ring_seconds` (300 s by default) ran out, so the next name of a routing rule, the next alternate address of a trunk, or the default trunk of a location overflow was never tried.

## Acceptance Criteria
- `timers.no_progress_seconds` (0 = off, else 2..20 and under `ring_seconds`) limits the time a destination may send only `100 Trying`.
- When it runs out the call moves on exactly as it does for a destination that never answered: routing lists, trunk alternates and the LoST overflow.
- A destination that sent `180` or `183` keeps the call; the ring time is its limit again.
- With the setting off, every rendered file is byte-identical to before.

## Work Implemented
- `internal/config`: `Timers.NoProgressSeconds`, validation, `NoProgress()`.
- `internal/render/kamailio.go`: the INVITE timer of a moving call is the no-progress time until a provisional reply other than 100; the failure route no longer requires that no reply came; the reply route restores the ring time on `180`/`183`.
- `test/siprobe`: answers `trying` and `ringing`.
- Docs: CONFIG.md, ROADMAP.md.

## Testing Needed
- Unit: config bounds, rendered script with the setting on and off.
- Live: `list:trying,ok,ok` moves to the second trunk in about 3 s; `list:ringing,ok,ok` leaves the call alone for longer than the limit (a mutation that drops the ring-time restore makes it fail); with the setting off a 100 Trying keeps the call.
- Full VM suite.
