# Testing

## Layers

1. **Unit tests**: `make test` (hermetic, run in CI).
2. **Smoke tests** (`test/smoke`): drive a deployed SBC with [callgen](https://gogs.tftsr.com/sarman/tftsr-callgen).
   They skip unless pointed at real endpoints, so `make test` stays hermetic.

## Integration tests (`make integration`)

Need Docker. `make sbc-image` builds the pinned Kamailio image, our RTPEngine RPM and the combined `osbc-sbc:dev`
image. The tests then run the **real** Kamailio and RTPEngine inside a container with a config rendered by
`internal/render`, and a small SIP harness (`test/siprobe`) plays the caller, the trunk and a "victim" third party:

- `kamailio -c` accepts the rendered config (IPv4 and IPv6), and rejects a deliberately broken one.
- A normal call (INVITE, 200, ACK, BYE, 200) works end to end and the media address is anchored.
- Abuse is blocked:
  - in-dialog requests for unknown dialogs get 404, and only the call's methods are relayed (MESSAGE, REFER, NOTIFY...
    get 405);
  - a confirmed dialog and an early dialog (invented To-tag) cannot be steered to a third party: the next hop is pinned
    to the peers stored when the dialog was created;
  - a third party at another source address cannot end or hijack a live call (forged BYE, forged callee re-INVITE: 403,
    and the call survives);
  - a new INVITE reusing a live call's Call-ID and From-tag is refused (482) and cannot rebind its peers or media;
  - a request for another host gets 403; an unroutable number gets 404;
  - with the media relay down, an INVITE gets 503 instead of being relayed unanchored.
- Resources are released on the paths that are tested: the dialog is confirmed (state 4) after the ACK and ended after the BYE;
  the call-slot table is empty after a BYE, a trunk rejection, a CANCEL, the 503 path, and a malformed INVITE (no From-tag,
  empty Call-ID, which take no slot at all); a refused re-INVITE keeps the slot and the media; a caller's own retransmission
  is absorbed and never answered 482. Each of these has a mutation test. Not tested by the suite: a request timeout (408; a one-off review run confirmed that all slots are freed), `t_relay`
  failure, the slot expiry timers themselves (the unit tests pin the configured values and ordering, no test waits
  minutes), shared-memory exhaustion and Kamailio restarts (see the roadmap). (The first version of these
  tests only looked at SIP messages, so a dialog that never saw the ACK and a slot leak both passed. They are asserted
  through `kamcmd dlg.list` and `htable.dump`.)
- A final reply that could not be anchored never carries the trunk's media address.
- Correct behaviour is kept: a trunk-initiated BYE reaches the caller, a multipart (SDP + PIDF) INVITE is anchored with the
  PIDF part intact, and a refused re-INVITE does not delete the established call's media.
- **The probes must be able to fail.** For each guard above, a test removes it from the rendered config and requires the
  matching probe to notice (`TestProbeDetects*`), and `TestRTPEngineQueryDistinguishesUnknownCalls` checks that the media
  query can say "gone". RTPEngine runs with `--delete-delay=0` in tests, otherwise a deleted session lingers for 30 s and
  media-deletion bugs are invisible.

Coverage limits, stated plainly: the "other source address" is 127.0.0.1 inside the container (the SBC sees a different
address, but there is no real second host); the IPv6 listener is only checked with `kamailio -c`, there is no IPv6 call
flow; there are no TCP or TLS flows; the allowed in-dialog methods PRACK, UPDATE and INFO, the ACK drop when media
cannot be processed, 481 for a stray CANCEL, and the "unroutable number is 404" guard have unit-level checks of the
generated config but no behavioural probe or mutation test yet; and the concurrent Call-ID check (two simultaneous
INVITEs) is covered only by the lock being present in the config, not by a race test.

They are tagged `integration`, so `make test` and CI stay hermetic (CI has no Docker). The fixture directories are created
under the package directory because VM-backed Docker (Colima, Docker Desktop) only shares the home directory.

### What the sixth security review added

- Retransmitted 200s (a lost UDP packet) reach the caller with their media anchored and a late ACK reaches the trunk;
  a forged 200 for a live call from another address is dropped; a forged reply matching no transaction is dropped.
- From and Via validation is tested with illegal variants (second tag with spaces, tabs, folding; lower-case branch cookie;
  missing Contact; control character and NUL byte in Call-ID) and with legal ones that must keep working (a display name
  containing `;tag=`, an upper-case `TAG=`, a tag parameter on the From URI).
- An unresolvable trunk releases the offer's RTPEngine session and the call slot; an SDP in OPTIONS is refused (415) and an
  SDP in the reply to OPTIONS is replaced; ring time and the INVITE timer units are exercised with real waits (10 s answer
  succeeds, 38 s answer after a 30 s limit is ended; 6 s answer works with the default); the media relay recovers within
  8 s of a restart.
- Still not exercised: a hung (not dead) RTPEngine blocking workers, TCP and TLS flows, shared-memory exhaustion, Kamailio
  restarts, and anything that needs waiting for the 12 h call cap.

## Smoke topology

```
callgen A (caller)  -->  SBC  -->  callgen B (callee, CALLGEN_AUTO_ANSWER=true)
   API :3100                         SIP 5060, RTP block
```

Both callgens are reachable from the SBC. A's API is the only one the tests talk to.

## Running

```bash
OSBC_SMOKE_CALLER_URL=http://callgen-a:3100 \
OSBC_SMOKE_REQUEST_URI=sip:5550101@sbc.example:5060 \
go test ./test/smoke -count=1 -v
```

| Variable | Meaning |
|----------|---------|
| `OSBC_SMOKE_CALLER_URL` | callgen API that places the call (required) |
| `OSBC_SMOKE_REQUEST_URI` | SIP URI dialed through the SBC (required) |
| `OSBC_SMOKE_CALLING` | calling number, default `5550100` |
| `OSBC_SMOKE_UNROUTABLE_URI` | enables the "no route is rejected" test |
| `OSBC_SMOKE_REQUIRED` | `1` makes a missing variable fail instead of skip. **Set it in CI**, or a typo gives a green, empty run |

Setting only one of the two required variables always fails. `TestUnroutableCallFails` passes only on a SIP
rejection, never on a network error or timeout.

## Scenarios

- `TestBasicCall`: INVITE answered, two-way RTP, BYE ends the call.
- `TestUnroutableCallFails`: a number with no route is rejected, not left hanging.

More (TLS, SRTP, NENA i3 headers, SIPREC, license cap) arrive with their milestones.

## Known limits

- A single callgen calling **itself** (loopback) does not validate two-way RTP: both legs share one RTP engine, and
  the caller saw `rxPackets=0` while the answering leg stayed "ringing". Use two instances or the SBC path.
- callgen's SIP listener is fixed at 5060 unless changed in its System > Connection settings, so two instances need
  two hosts (or pods). In k3s, deploy two callgen pods and point the SBC trunk at B.
- `internal/callgen` is covered by unit tests against a fake server; the real-callgen two-way RTP check is still
  pending the first SBC deployment (M1 baseline).
