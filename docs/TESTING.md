# Testing

## Layers

1. **Unit tests**: `make test` (hermetic, run in CI).
2. **Smoke tests** (`test/smoke`): drive a deployed SBC with [callgen](https://gogs.tftsr.com/sarman/tftsr-callgen).
   They skip unless pointed at real endpoints, so `make test` stays hermetic.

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
