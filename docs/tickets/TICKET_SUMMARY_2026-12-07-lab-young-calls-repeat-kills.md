# Lab: young calls, repeat kill runs and alarms by name on the pair

## Description
More live scenarios of M4.7 on the two-node lab pair with the three callgens, plus a script for the young-call case.

## Acceptance Criteria
- Calls younger than about a second survive a power-off of the active node, or the loss is shown by an alarm with the count.
- The media stall stays stable over repeated kill runs.
- The `ha.*` alarms are seen by name.
- What the lab cannot do is written down with the reason.

## Work Implemented
- `test/lab/fo_young.py`: places calls, powers off the active node the moment the last one answers, reports the survivors 26 s later.
- `docs/TESTING.md`, `docs/ROADMAP.md`: results and what stays open.

## Testing Needed
- Run `OSBC_LAB_USER=NAME python3 -I test/lab/fo_young.py 121 3` on the lab with the callgen port-forward up.
- Gitea CI (docs and a lab script only).
