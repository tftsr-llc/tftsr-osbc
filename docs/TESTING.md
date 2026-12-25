# Testing

## Layers

1. **Unit tests**: `make test` (hermetic, run in CI).
2. **Smoke tests** (`test/smoke`): drive a deployed SBC with callgen (the project's internal call generator).
   They skip unless pointed at real endpoints, so `make test` stays hermetic.

## Tests against other people's programs (`make integration-external`)

Need Docker and the Internet (public images and packages, so they are not in `make integration`, whose strict run takes nothing from outside).
`internal/sso/real_integration_test.go` signs in through the code `osbc-api` uses at a real **Keycloak** (the login page and its form as a browser
does it: RS256 and ES256 tokens, a public client, groups and realm roles; refused: HS256, a wrong client secret, a wrong password, a disabled user, a
user with no mapped group, another browser, a login that was used up) and at a real **Active Directory** domain (a Samba domain controller: LDAPS and StartTLS, groups by
`memberOf` and by a search, a DN with a comma and brackets, a search from the root of the domain; refused: a wrong password, a disabled account, `*` in
a name, a nested group, an unencrypted address). The Samba container runs with `SYS_ADMIN` (it needs it to make the
domain); all ports are on the loopback address. The image `osbc-samba-ad:test` is kept for the next run. A run that is killed can leave its containers:
`docker rm -f -v $(docker ps -aq --filter label=osbc-test=sso)`.

## Integration tests (`make integration`)

Need Docker. `make sbc-image` builds the pinned Kamailio image, our RTPEngine RPM and the combined `osbc-sbc:dev`
image. The tests then run the **real** Kamailio and RTPEngine inside a container with a config rendered by
`internal/render`, and a small SIP harness (`test/siprobe`) plays the caller, the trunk and a "victim" third party:

- `kamailio -c` accepts the rendered config (IPv4 and IPv6), and rejects a deliberately broken one.
- A normal call (INVITE, 200, ACK, BYE, 200) works end to end and the media address is anchored.
- Abuse is blocked:
  - session descriptions that the media relay could not answer are refused, the relay's process goes on and a call beside it keeps its audio (`TestAnSDPTooLarge…`, and a
    test with calls at random: [SDP-LIMITS.md](SDP-LIMITS.md#tests));
  - in-dialog requests for unknown dialogs get 404, and only the call's methods are relayed (REFER and NOTIFY only for a trunk with `refer: "pass"`; MESSAGE...
    get 405);
  - a confirmed dialog and an early dialog (invented To-tag) cannot be steered to a third party: the next hop is pinned
    to the peers stored when the dialog was created;
  - a third party at another source address cannot end or hijack a live call (forged BYE, forged callee re-INVITE: 403,
    and the call survives);
  - a new INVITE reusing a live call's Call-ID, with any From-tag, is refused (482) and cannot touch its peers or media;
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

The media relay on its own (`internal/relay`): tens of thousands of short TCP control connections must each be closed
exactly once and leave the relay running (the package carries a fix for that, [RTPENGINE-BUILD.md](RTPENGINE-BUILD.md)), and a
run of the reaper must use one connection. No calls are made. `OSBC_SBC_IMAGE` selects an image other than `osbc-sbc:dev`, here and in every other integration test, so that the image of a branch can be tried under a tag of its own; an image that is named there and missing is a failure, not a skip:

    go test -count=1 -tags integration -run ControlConnection ./internal/relay/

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
- A name server that does not answer (`silent_dns_integration_test.go`, container with `--dns 192.0.2.1`): 20 calls for a name hold nobody up, the last
  known address is used through the outage and a restart, a peer's own name is never looked up, a call stays where it is
  when the name moves, calls for 911 go through a start, a call from the last known address is taken at hour 23 and refused at hour 25, TLS and IPv6 trunks with a
  name, 1,000 named trunks. A name that moved shortly before the outage: a call goes to the new address, then to the old one, for every kind of failure (a call to 911 after each refusal but busy and cancelled, a demand for a password that reaches the caller, a caller who hangs up), over TLS and in
  a parallel rule, and its record and its BYE have the address that took it. One test weakens the configuration to what it was and must see the workers wait.
- Still not exercised: a hung (not dead) RTPEngine blocking workers, TCP and TLS flows, shared-memory exhaustion, Kamailio
  restarts, and anything that needs waiting for the 12 h call cap.

**Load testing** (capacity, on a lab SBC from another machine): [LOADTEST.md](LOADTEST.md).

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
| `OSBC_SMOKE_UNROUTABLE_URI` | enables the "no route is rejected" test (the refusal must be the SBC's 404) |
| `OSBC_SMOKE_CALLEE_URL` | callgen API of the answering side; enables the "callee hangs up" test |
| `OSBC_SMOKE_CONCURRENT` | calls placed at once by the concurrency test, 1 to 100, default 10 |
| `OSBC_SMOKE_REQUIRED` | `1` makes a missing variable fail instead of skip. **Set it in CI**, or a typo gives a green, empty run |

Setting only one of the two required variables always fails. `TestUnroutableCallFails` passes only on a SIP
rejection, never on a network error or timeout.

## Scenarios

- `TestBasicCall`: INVITE answered, two-way RTP, BYE ends the call.
- `TestUnroutableCallFails`: a number with no route is rejected with the SBC's 404, not left hanging.
- `TestConcurrentCalls`: several calls at once, each answered with at least 25 RTP packets each way, all ended.
- `TestCalleeHangupEndsTheCallersCall`: the callee's BYE crosses the SBC and ends the caller's call.

More (TLS, SRTP, NENA i3 headers, SIPREC, license cap) arrive with their milestones.

## Known limits

- A single callgen calling **itself** (loopback) does not validate two-way RTP: both legs share one RTP engine, and
  the caller saw `rxPackets=0` while the answering leg stayed "ringing". Use two instances or the SBC path.

## The lab capture feed (opt-in)

`OSBC_IT_CAPTURE=host:port` gives every SBC container of the integration suite a capture feed to that receiver (TCP, HEP v3, no bodies, SIP and RTCP, 20 a second). Without it no copy is sent
anywhere. A TCP probe skips the feed silently (one log line) when the receiver does not answer. The feed is headers only (`include_bodies` needs TLS). Load and flood tests are exempt. See [CAPTURE.md](CAPTURE.md#the-lab-feed-off-unless-you-name-a-receiver).

## LoST lab test (opt-in)

`OSBC_LOST_LAB=on go test -count=1 -tags integration -run TestLoSTLab ./internal/render` runs the SBC image against the call generator's LoST simulator (`http://172.0.0.92:3100/lost`,
`OSBC_LOST_LAB_URL` for another). Without `OSBC_LOST_LAB=on` it is skipped: `172.0.0.0/16` is the lab's own network but publicly routable address space, so off the lab the test must not
query it. The health body must be `{"service":"LoST Simulator"}` before any query is sent. See [LOST.md](LOST.md#lab-run-the-call-generators-lost-simulator). `TestLoSTLoad` runs only with `OSBC_LOST_LOAD=1`.

## The lab run (done 2026-12-06)

(The lab's network is `172.0.0.0/16`, as the lab uses it; the addresses below are the lab's, not an example.)

The three callgens of the lab run in k3s (A `172.0.0.90`, B `.91`, C `.92`, see `tftsr-infra` docs/runbooks/callgen*.md; their
APIs are reached with `kubectl -n callgen[-b|-c] port-forward svc/callgen PORT:3100`). The SBC runs on `sbc-1`
(`172.0.0.121`) and `sbc-2` (`.122`): the `osbc-sbc` image built for x86_64 on `tftsr-build-01` (`make sbc-image`), loaded into
podman, run with host networking; the configuration is rendered inside it by `osbc-render` and the relay and Kamailio started
as the units would start them.

What the lab teaches about the configuration:

- A pod's SIP leaves the cluster **from its node's address** (SNAT), not from the VIP: callgen A's INVITE reached the SBC from
  `172.0.0.131`, and was refused (403, "not a trunk or an allowed source"). A trunk of such an endpoint needs `sources` with
  the VIP **and** the addresses of the nodes it may run on. The VIP must be in the list too: with `sources` given, the host is
  not trusted on its own, and the callee's BYE (from the VIP) was refused until it was added.
- The Request-URI of a call to the SBC is rewritten to the trunk's address, and the callee sees the caller's Contact unchanged
  (unless `topology_hiding` is on, see [TOPOLOGY.md](TOPOLOGY.md); `OSBC_IT_TOPOLOGY=1` runs the whole render suite with it on, and the tests that read the far side's Contact or weaken a check the hiding has a second one of are left out in that run).

Run: `OSBC_SMOKE_REQUIRED=1 OSBC_SMOKE_CALLER_URL=http://localhost:13100 OSBC_SMOKE_CALLEE_URL=http://localhost:13101
OSBC_SMOKE_REQUEST_URI=sip:5550101@172.0.0.121:5060 OSBC_SMOKE_UNROUTABLE_URI=sip:9990101@172.0.0.121:5060 go test ./test/smoke -count=1 -v`
(route prefix `5` to callgen B, `6` to callgen A). Result without HA: all four scenarios pass; a single call carried
310 packets one way and 309 the other in six seconds, through the relay on the VM.

## The lab run with the pair (HA), 2026-12-06

The same lab, with the full product instead of the two bare processes: on each VM the image runs under systemd in a podman container
(`podman run --systemd=always --network lab`), `osbc-api` takes the configuration through its REST API (a commit with `confirm_seconds`,
because the configuration changes `interfaces`), the helper `osbc-apply` renders it, the host network (NetworkManager), the firewall, `osbc-ha`,
Valkey, the relay and Kamailio start from it. The scripts are in `test/lab`; the order is in the header of each.

**The scripts in `test/lab` change the network of the machine they run on.** Copy the whole directory to the VM (they read `lab_guard.sh` and `links.sh` next to themselves); the scripts that run on the VM refuse to run unless the machine has `/etc/osbc-lab` or `OSBC_LAB=1` is set, as root, and check the node number (`links.sh` and `setup.sh` run inside the container and check that instead). Their working files are in a root-only directory `/run/osbc-lab`, the passwords and the token never appear in a command line, and the vxlan ports are opened to the peer VM only. `fo.py` and `fo10.py` need `OSBC_LAB_USER`, a user that may sudo on the VMs.

What the lab needed, and why:

- NetworkManager takes a veth for an ethernet NIC and refuses a macvlan or a vxlan device (`hostnet: nmcli ... No suitable device`). So each VM
  has a bridge `br0` that holds its NIC and the address (`bridge.sh`, with a timer that puts the network back by itself: a bridge cannot take a
  NIC that has macvlan children, which the first attempt had), the container's `eth0` is a veth on it, and the HA link `ha0` and the second path
  `mg0` are veth ends in a bridge with a vxlan to the other VM. The vxlan devices are made on the VM and moved into the container
  (`hostlinks.sh`), so that their encapsulation does not meet the container's firewall (which rightly lets only the service ports in on `eth0`).
- A license with the `ha` feature is needed to commit a pair (`osbc-license-sign` with the development key, for each node's own host id).
- `net.ipv4.ip_nonlocal_bind` is set on the VM side of the container's namespace (the image sets it for a real host; a container cannot).
- The first commit of a node has no running configuration to go back to, so it is made without confirmation (a plain configuration); the pair's
  configuration then goes with `confirm_seconds` and is confirmed.

Results (a call from callgen A to callgen B through the virtual address `172.0.0.120`, RTP both ways, the active node taken away two seconds in;
`test/lab/fo.py`):

| Active node taken away | Call | Longest stall of the caller's RTP | Hang-up from the caller afterwards |
|---|---|---|---|
| power off (container killed), node 1 | stays connected | 3.37 s | ends the call cleanly |
| power off (container killed), node 1 | stays connected | 2.99 s | ends the call cleanly |
| planned stop of `osbc-ha` (graceful hand-over), node 2 | stays connected | 0.48 s | ends the call cleanly |

With ten calls up (`test/lab/fo10.py`) a power-off of the active node left all ten connected with media flowing 23 s later (the standby held ten dialogs before it).

More live runs on the pair (2026-12-06/07, `osbc-sbc:dev` under systemd, `main` binaries copied in, `on_fence_failure: promote`, no BMC):

- **A call younger than a second** (`test/lab/fo_young.py`, three calls, the active node powered off 0.5 s after the last one answered, which is the delay of the ssh command): all three were still connected with media flowing 26 s later, none lost, no `ha.calls.lost` alarm. The one-second window of the replication delay was not hit in this run, so the best-effort rule is not shown to lose a call here; it is not shown to hold either.
- **Repeat kill runs** (`fo.py kill`, one call, the active node alternating, the killed node brought back as standby each time): longest media stall 2.65, 2.65, 2.50 and 2.77 s (four runs; the first two runs of the day gave 3.4 and 3.0 s). The ten-call run was repeated (10 of 10 connected, standby held ten dialogs).
- **Calls over TCP** (`;transport=tcp` in the request URI) connect with media both ways (302 packets each way at 6 s, 452 at 9 s, none lost).
- **Alarms by name**, read from `alarms.json` on both nodes after the runs (the management service must be running for them to be evaluated; it was not started in the lab by default): `ha.peer.lost` (raised on the survivor about 30 s after the kill, cleared a minute after the node came back), `ha.failover` ("the peer is silent and could not be fenced: the site chose to take over", kept for about two minutes), `ha.replica.behind` (when the standby was away for more than a minute), `media.reaper.stalled` while the reaper was failing (see above). `ha.split.brain` was seen only in the earlier isolation runs. `ha.sessions.unwritable` (2026-12-07): with the database stopped on the active node, the standby raised it after about 48 s (three probes of 15 s) with the reason "connect: connection refused", and it cleared within 12 s of the database starting again. The lab nodes ran the new `osbc-ha` copied into the containers, not a rebuilt image.
- **Not possible with the lab as it is:** TLS and SRTP calls, because callgen sends a `sips:` request over plain TCP and has no SRTP; this needs another test UA (it is not a gap of the SBC that was seen). The fence needs a BMC (none in the lab; the case with `hold` and a failed fence is covered by unit tests only). An acknowledged alarm after failover needs a login to the API on the lab nodes.

Other cases seen (`ha.*` alarms by name): the HA link cut at the standby only, with the second path up: no promotion, `ha.path.lost` on both nodes, gone when the link was back. Both nodes cut off from each other and from the gateway for 20 s: the active node stayed active and the standby did not promote (`ha.peer.lost`, `ha.gateway.lost`); **after the heal the roles swapped** (the standby got the gateway back before the first heartbeat and took the role): a defect found here and fixed in the arbiter (`GatewayRecent`, see the ticket on the gateway return); the live repeat with the fixed `osbc-ha` (2026-12-06, both nodes, three rounds of 20 s with the HA link, the second path and the gateway all cut at once) kept the roles every time: the active node stayed active at the same term and the standby stayed standby, with no `ha.split.brain` alarm.

The reaper on an idle node (2026-12-06, found on the pair): `osbc-reaper` had failed every minute, because `osbc-sigstatus` could not publish a listing of the dialogs. Kamailio 6.1.5 answers `kamcmd dlg.briefing` with the error "expected string type but end of packet encountered" when it holds no dialog, and the collector took that for a refusal, so the one moment the reaper is for (nothing is up, sessions are left over) was the one moment it did nothing. Fixed in `CollectDialogs` (that exact output is an empty listing when the service's own count says no dialog before and after; with a count above zero or any other error it is still refused). With the fixed binary on the node the next run read 13 relay sessions, 12 without a dialog, and released the 2 that had been idle for an hour.

The gateway cases (2026-12-06, same pair): the gateway cut at the active node only (a blackhole route to it) made the active node hand over at once (`ha.gateway.lost` on it, `ha.failover` on the other, VIP moved), and with the gateway back the old active stayed standby (no failback). The gateway cut at both nodes for 20 s left the active node active and the standby standby, both with `ha.gateway.lost`; nothing moved when it came back.

At the start both nodes said "active" for a moment (neither had heard the other): the higher term, then the lower id, stayed active and the other
dropped the virtual address and became standby (alarm `ha.split.brain`). A node that comes back after being killed is standby (no failback). The
smoke suite passes against the virtual address with either node active. The target of the roadmap (media gap 2 to 3 s or less) is met by the
hand-over and, narrowly, by the power-off; the first power-off was over it by 0.4 s. Not tested: the fence (there is no BMC: the site's choice is
`promote`), a failure of the link between the nodes with both alive, a standby that cannot reach the gateway, a call younger than one second at the
failover, calls through the pair with transcoding, SRTP or TLS.

On a host whose processor differs from the image's (an ARM Mac running the
x86_64 image), the systemd test sets `ProcSubset=all` inside its
container, because the emulator reads parts of `/proc` that the unit hides. Run it on an x86_64 host to
test the units as shipped.
