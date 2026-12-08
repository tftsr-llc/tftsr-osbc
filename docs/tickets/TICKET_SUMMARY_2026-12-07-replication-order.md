# A pair lost dialog updates on the other node

## Description

`TestACallThroughOneNodeIsHeldByTheOtherToo` failed in a full integration run: the other node never held the confirmed dialog ("dialog not found"). The cause is replication applied out of order. It became frequent with #137 (the workers poll instead of sleeping on a lock). Over 600 calls per setting, the other node lost 0 updates before #137, 12 after it, and 0 with one worker. With one worker alone, a longer run still lost 2: several processes read the replication port and could queue the copies out of order.

## Acceptance Criteria

- The other node applies every dialog update of calls made in quick succession.
- The workers do not go back to sleeping on a lock.

## Work Implemented

- One replication worker (`num_workers` 1) and one process reading the replication port (`socket_workers=1` before its `listen` line).
- Tests: the settings, and 400 calls through a pair with no update lost on the other node (20 runs, 8,000 calls, none lost; the old settings failed it 2 times in 3 at half the length).

## Testing Needed

- `make integration` (whole suite).
- On the lab pair: calls under load, then a switchover with calls up.
- Not covered: a copy lost on the HA link and sent again can still arrive after a later one, and the sending node can send events very close together out of order.
- Security review: no High or Medium. Corrected an explanation of `socket_workers`.
- The replication queue has no size limit (open before this change); one worker drains it at least as often as it is filled in these tests, which are far below a loaded SBC.
- Also: the CI job limit is raised from 40 to 60 minutes (recent runs took 22 to 40 minutes, two were cancelled at 40).
