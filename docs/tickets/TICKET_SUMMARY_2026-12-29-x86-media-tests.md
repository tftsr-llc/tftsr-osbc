# Integration tests that failed on a native x86-64 test VM

## Description

On a native x86-64 test VM (16 vCPU, Rocky 9 kernel 5.14) tests of `internal/relay`, `internal/siprec` and `internal/ha` failed that passed on an arm64 Mac
(Docker under emulation). Two causes, one in the test rigs and one in the media relay.

1. **Test rigs.** `TestRepeatedPacketsOfAnEncryptedParty`, `TestMediaSourceAtTheRelay` and `TestACallTakenOverIsRecordedAndItsAudioIsNotTouched` read a UDP
   socket only after everything had been sent. A socket that nobody reads keeps 167 packets of 172 bytes on the VM's kernel and 222 on the Mac's (both with a
   receive buffer of 212992 bytes); the tests send 220 to 800.
2. **Media relay (a product defect).** The command `active` (a takeover, and the second write when a peer's database comes back) writes every session to the
   peer's database, each write under the lock that every offer and answer needs. The loop took the lock again before a waiting thread had woken, so calls waited
   for the whole command: 1.6 to 3.7 s for 6,000 sessions on the VM. The signalling service waits 2 s for the relay.
   `TestManySessionsAreTakenOverInAFewSecondsAndCallsGoOn` failed for this: "too slow", and in its setup "no answer from the relay".

## Acceptance Criteria

- The tests named above pass on the x86-64 VM. No assertion and no time limit is weakened.
- Offers are answered while the relay writes every session to the peer.

## Work Implemented

- The relay rig reads every party's socket while a test sends; `TestTheRigKeepsEveryPacketOfALongListen` holds it (167 of 800 before).
- The recording rig's sockets get a larger receive buffer. A test there still fails on any packet that does not come.
- Relay patch `rtpengine-mr26.3.1.5-active-lets-calls-in.patch` (release `-10`): the lock is left free for a moment after each write.
  `TestOffersGoOnWhileEverySessionIsWrittenToThePeer`: the slowest offer was 1.6 and 2.6 s of a 3 s command, and is about 4 ms now.
- The cost: the command takes longer (6,000 sessions: 3 to 3.5 s before, 4.4 to 5.9 s now while calls are set up). Media is forwarded meanwhile.

## Testing Needed

- Full `make integration` on the VM.
- A takeover with calls up, on the lab pair, with the hardware of production.

## Security review (own)

The patch adds a sleep of 50 microseconds after each write of the `active` command, which only the control command line of the relay (loopback) can start; it
reads no input and changes no lock order. The other changes are in tests.

## Also found by the full suite

- `TestRoutingRulesPickTheTrunkBySourceAndNumber`, the case of a rule that names 911: the probe listened for 3 s, and a 911 call moves on from a silent trunk after 3 s, so the result depended on milliseconds. The case now looks within 1 s (`first-invite-911`). The product behaviour is unchanged.
- The relay test now fails when `active` answers with an error or writes nothing to the peer.
