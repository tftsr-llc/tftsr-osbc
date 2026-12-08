# Load testing the SBC

`test/loadgen` is a lab tool that finds out what an SBC carries. It is not part of the SBC image. Run it only against
an SBC of your own, in a lab: it uses call capacity, and on a production SBC it would take that from real calls.

One process plays both ends. The **caller** sends INVITEs to the SBC; the **trunk** receives them back from the SBC and
answers. With media on, both send G.711 µ-law (20 ms packets) through the SBC. So the SBC needs the generator host
configured as a trunk, and nothing else.

## Run it

Build on any machine with Go, then copy the binary to the generator host (a separate machine from the SBC):

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o loadgen ./test/loadgen

In this example the SBC listens on 192.0.2.10 and the generator host is 192.0.2.20. Start small, then raise:

    ./loadgen -sbc 192.0.2.10 -local 192.0.2.20 -number 15551234567 -cps 5 -concurrent 50 -calls 100 -hold 10s

    ./loadgen -sbc 192.0.2.10 -local 192.0.2.20 -number 15551234567 \
        -cps 135 -concurrent 6000 -hold 45s -jitter 10s -duration 10m -json > run.json

| Flag | Meaning |
|---|---|
| `-sbc` | Address the SBC listens on, `IP` or `IP:port` (5060). It must be the listen address: the SBC refuses a Request-URI naming another. |
| `-local` | The generator host's address, as the SBC's trunk names it. |
| `-sbc-also` | Other addresses of the SBC, comma separated. **Needed when its media address is not the `-sbc` address**: audio is only sent to, and accepted from, addresses of the SBC. |
| `-caller-port`, `-trunk-port` | 5070 and 5080. |
| `-number` | A number the SBC routes to the generator's trunk. |
| `-cps`, `-concurrent` | New calls per second, and the most calls at once. To reach the target, `cps × hold` must be at least that. |
| `-hold`, `-jitter` | Length of a call, varied by up to `-jitter` either way. |
| `-calls`, `-duration` | Stop starting calls after this many, or this long. The calls that are up then run out their hold time. |
| `-media=false` | Signalling only. |
| `-json` | The report as JSON. |
| `-drain`, `-t1`, `-setup-timeout`, `-senders` | Silence before a BYE (500 ms), SIP timer T1, longest ringing, sending goroutines. |

Ctrl-C stops new calls, hangs up the ones that are up and prints the report. A second Ctrl-C ends it at once, and the
SBC then holds the calls until its own timers end them.

Exit status: 0 every call worked and every stream heard something; 1 a call failed, no call was made, or a stream
received nothing; 2 the generator could not start.

## What the SBC needs

In its configuration ([CONFIG.md](CONFIG.md)):

    "trunks":   [{"name": "loadgen", "host": "192.0.2.20", "port": 5080, "transport": "udp"}],
    "routes":   [{"name": "loadgen", "prefix": "1555", "trunk": "loadgen"}],
    "security": {"limits": {"trusted_invite_per_sec": 500, "global_invite_per_sec": 500, "shared_memory_mb": 256}}

- **Rate limits.** The defaults are 50 INVITEs a second from one source and 200 from all. Set both well above `-cps`:
  the excess is answered 503. The caller needs no entry of its own, as it shares the trunk's address.
- **License.** It must allow at least `-concurrent` calls. **An unlicensed SBC holds 5**; the rest get 503.
- **Shared memory.** Keep `shared_memory_mb` at 256 (the default) or more. With 64 MB it runs out between 4000 and 5000
  calls: new calls get 500, BYEs fail and calls stay behind. The generated `kamailio.sysconfig` must be the one
  installed, and Kamailio restarted, for the value to apply.
- **Trunk cap.** Leave `max_calls` unset on this trunk, or at least `-concurrent`.

While a run goes, on the SBC: `kamcmd core.shmmem m` (memory), `kamcmd htable.dump stats` (`rate_refused_*`,
`license_refused`), CPU of `kamailio` and `rtpengine`, and `nstat -az UdpRcvbufErrors`. Media is forwarded in userspace
([RTPENGINE-BUILD.md](RTPENGINE-BUILD.md)), so watch CPU with audio on.

## Generator host

- **CPU and RAM.** It sends and receives as many packets as the SBC relays (600,000 each way a second at 6000 calls).
  Use 8 cores or more for that; 1 GB of memory is enough.
- **Open files.** Two sockets a call with media. The hard limit must be above that (`ulimit -Hn`, 20000 or more for
  6000 calls); the program raises its soft limit to the hard one.
- **Socket buffers and queues**:

      sysctl -w net.core.rmem_max=26214400 net.core.wmem_max=26214400 net.core.netdev_max_backlog=10000
      sysctl -w net.core.rmem_default=1048576

- **Ports.** Media uses ephemeral ports: keep the default range (`net.ipv4.ip_local_port_range`) or a wider one.
- **Firewall.** Let in UDP from the SBC to the caller port, the trunk port and the ephemeral range. If the host tracks
  connections, raise `net.netfilter.nf_conntrack_max` (524288 is plenty).
- SIP is accepted only from the SBC's addresses. UDP sources can be forged, so use an isolated lab network.

## The link: 1 GbE carries about 5200 calls

One G.711 stream is 238 bytes on Ethernet, 50 times a second: 95 kbit/s. For each call the SBC's interface receives two
streams and sends two, 190 kbit/s each way, so **1 GbE is full at about 5200 calls** (a little less with VLAN tags).
6000 calls need 1.14 Gbit/s each way. On 1 GbE, test media up to about 5000 calls and use `-media=false` to test 6000
calls of signalling; media at 6000 needs 10 GbE. The generator's link carries the same load as the SBC's.

## Reading the report

- **calls failed** counts each failed call once: a SIP status, a timeout, an end by the far side, or an unanswered BYE.
- **setup time** is from the first INVITE to the 200. The trunk answers at once, so this is the SBC plus the network.
- **RTP lost** is what was sent and did not arrive at the other end. **foreign** is audio that arrived on the wrong
  stream or from the wrong address. **one-way audio** counts streams that received nothing.
- **generator FELL BEHIND** means packets or calls left late: the rate and the loss of that run say nothing about the
  SBC. Use a bigger host or a smaller load.
- **receive buffer errors** are datagrams this host's own kernel dropped. Loss with this above 0 may be the
  generator's. Drops in its send queue are not in the report: check `ip -s link` and `tc -s qdisc`.
- **unexpected** lists what should not have happened. "media address that is not the SBC's" means `-sbc-also` is
  missing, or the SBC did not anchor the media.

## What it does not test

- **Transcoding cannot be load tested**: the SBC is built without it ([RTPENGINE-BUILD.md](RTPENGINE-BUILD.md)).
- TCP, TLS, SRTP, IPv6 under load, re-INVITE, hold and transfer, registration, RTCP and codecs other than PCMU.
- Several generators at once against one SBC have not been tried.

The integration test `TestLoadGeneratorCarriesCallsWithMediaThroughTheSBC` (`internal/render`) runs 50 calls with
audio through the real Kamailio and RTPEngine.
