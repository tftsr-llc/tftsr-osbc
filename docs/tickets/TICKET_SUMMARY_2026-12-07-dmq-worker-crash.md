# A paired node could crash on aarch64: the DMQ workers now poll

## Description

In one integration run a node of the test pair went down: a Kamailio child aborted with `pthread_mutex_lock.c:95: assertion failed: mutex->__data.__owner == 0`. The child was a DMQ worker. Cause and numbers: [HA-REPLICATION.md](../HA-REPLICATION.md), "The DMQ workers poll".

## Acceptance Criteria

- The DMQ workers of a node of a pair do not wait on a lock that another process releases.
- The load that ended an unchanged node leaves a changed one running.

## Work Implemented

- `modparam("dmq", "worker_usleep", 1000)` in the rendered configuration of a pair, on every architecture (owner, 2026-12-07).
- A unit test, and a live test that both workers of both nodes sleep on a timer.
- The reproduction (a flood tool and a temporary test) was run by hand and is not in the repository: it takes minutes and depends on chance.
- Not covered: the x86_64 package was read for its lock type, not run. Not reported upstream.

## Testing Needed

- `make integration` (whole suite).
- Security review: no blocking findings. Polling removes every use of the worker lock; no lost job or starvation found; a pattern search of the loaded modules and the core found the same hazard nowhere else (not a check of every lock pair). One Low finding, fixed: the live test could fail by chance when a polling worker waits for its queue's lock. Noted: two processes now wake a thousand times a second each; the job queue has no size limit (as before).
- The full `make integration` run passed (the live test's assertion was tightened afterwards and run again alone, ten times).
