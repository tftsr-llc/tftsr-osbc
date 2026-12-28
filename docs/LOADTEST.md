# Load testing the SBC

`test/loadgen` is a lab tool that finds out what an SBC carries. It is not part of the SBC image. Run it only against
an SBC of your own, in a lab: it uses call capacity, and on a production SBC it would take that from real calls.

One process plays both ends. The **caller** sends INVITEs to the SBC; the **trunk** receives them back from the SBC and
answers. With media on, both send G.711 µ-law (20 ms packets) through the SBC, as RTP or as SRTP ([below](#srtp)). So
the SBC needs the generator host configured as a trunk, and nothing else.

## Run it

Build on any machine with Go, then copy the binary to the generator host (a separate machine from the SBC):

    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o loadgen ./test/loadgen

On the generator host, let it batch the audio ([below](#batched-audio)): run it with `sudo`, or once after each copy:

    sudo setcap cap_net_raw,cap_net_admin+ep ./loadgen

The program keeps these capabilities while it runs, and anyone who can execute the file gets them: on a shared host,
limit it (`sudo chown root:GROUP loadgen && sudo chmod 0750 loadgen`, **before** `setcap`, which `chown` would undo).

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
| `-io` | How audio is carried: `auto` (default: `batch` if the host allows it, else `socket` with a note), `batch`, `socket`. |
| `-srtp` | `off` (default), `caller` (SRTP on the caller leg only) or `both`. See [SRTP](#srtp). |
| `-srtp-trunk-suite` | With `-srtp both`, the suite the trunk answers with: `AES_CM_128_HMAC_SHA1_80` (default) or `AES_CM_128_HMAC_SHA1_32`. |
| `-json` | The report as JSON. |
| `-drain`, `-t1`, `-setup-timeout` | Silence before a BYE (500 ms), SIP timer T1, longest ringing. |
| `-senders` | Goroutines that send the audio; batched, as many receive it. 0 (default) chooses: batched, one per 500 calls of `-concurrent`, from 2 to 16 and never over the CPUs (`GOMAXPROCS`); otherwise the CPUs up to 8. Raise it if the generator falls behind with CPUs to spare. Batched, each can hold up to about 80 MiB of kernel buffers when the generator falls behind: 1.3 GiB at 16. |

Ctrl-C stops new calls, hangs up the ones that are up and prints the report. A second Ctrl-C ends it at once, and the
SBC then holds the calls until its own timers end them.

Exit status: 0 every call worked, every stream heard something and all SRTP was authentic; 1 a call failed, no call
was made, a stream received nothing or a packet failed authentication; 2 the generator could not start.

## What the SBC needs

In its configuration ([CONFIG.md](CONFIG.md)):

    "trunks":   [{"name": "loadgen", "host": "192.0.2.20", "port": 5080, "transport": "udp", "media_from_sip_addresses": true}],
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

## 10,000 calls

The SBC's relay has 40,960 ports on one media address, four a call: 10,240 calls, and an ended call keeps its ports for
5 more seconds ([CONFIG.md](CONFIG.md)). At 10,000 calls up there is room for under 48 new calls a second, so hold them
long enough, or give the SBC a second media address:

    ./loadgen -sbc 192.0.2.10 -local 192.0.2.20 -number 15551234567 \
        -cps 40 -concurrent 10000 -hold 300s -duration 15m -json > run.json

The generator host needs 20,000 media ports and open files (below), and the link 2 Gbit/s each way. This load has not
been run.

## Batched audio

With one socket a stream, every packet is a system call on the way out and wakes a goroutine on the way in. On Linux
(amd64 and arm64, IPv4) with `CAP_NET_RAW` the generator batches both:

- **Out:** raw sockets with its own IP and UDP headers and `sendmmsg`. The kernel still routes, filters and queues.
- **In:** packet sockets with `recvmmsg` that see every UDP datagram to `-local`, shared out by flow. Each call's own
  socket stays bound, so no ICMP errors go back, with a filter that queues nothing on it.

`CAP_NET_ADMIN` is not required, but without it the capture buffer is limited by `net.core.rmem_max` (set it as below).
The report names the path used (`audio I/O`) and counts what the capture dropped for want of buffer (`capture drops`,
included in `receive buffer errors`; it counts any UDP datagram to `-local` that the capture lost, SIP included). It
also counts streams closed before the capture had caught up, and then reports that the generator fell behind. Loss, duplicates, foreign packets, one-way audio, send errors and the send
schedule are counted the same way on both paths, and a datagram with a wrong UDP checksum is not counted as received.
Differences from the socket path:

- A packet socket sees a datagram before the generator host's firewall and reverse path filter. A packet they would
  drop counts as received.
- The host's `Udp InErrors` counter rises by one for every audio packet (the filter on the call's socket), and its
  `Udp OutDatagrams` does not count raw sends.

On a 6-vCPU arm64 Linux VM, with both ends talking to each other over loopback at 7000 calls (700,000 packets a second
each way), the batched path used 2.6 to 3.0 µs of CPU for a packet sent and received (1.8 to 2.1 cores) against 4.6 to
5.3 µs (3.3 to 3.7 cores) for one socket a stream. Most of what is left is the kernel's network stack. The VM was shared
with other work and some runs of both paths ran late, so this is not a capacity figure. Real network interfaces and
another CPU will give other numbers: compare `-io socket` and `-io batch` on your host.

## SRTP

`-srtp` makes the generator offer `RTP/SAVP` with SDES keys (`AES_CM_128_HMAC_SHA1_80`), encrypt what it sends and
check what it receives. A packet that fails authentication is counted as `authentication failures`, not as lost. No
RTCP is sent. SIP stays on UDP, so the keys are readable on the wire: lab networks only.

**What the SBC does with it depends on the suites.** RTPEngine passes a caller's SDES key on to the far end, and the far
end's key back to the caller, when both legs use the same suite. It then forwards the audio **without decrypting it**.
It decrypts and encrypts only when the legs differ. The report's `SRTP keys` line says which happened.

| To measure | Generator | `media_security` of the SBC's trunk | The relay |
|---|---|---|---|
| **Both legs decrypted and encrypted (worst case)** | `-srtp both -srtp-trunk-suite AES_CM_128_HMAC_SHA1_32` | left out | checks and decrypts what arrives, encrypts and signs what leaves, on both legs |
| Both legs SRTP, keys passed through | `-srtp both` | left out | forwards RTP unchanged: no cipher work |
| Caller SRTP, far end plain | `-srtp caller` | `"off"` | decrypts one direction, encrypts the other |
| Plain | `-srtp off` | left out or `"off"` | forwards |

The two suites cost the same to compute (the 32-bit tag is the 80-bit one cut short); the far leg's packets are 6 bytes
smaller. The SBC's trunk stays on `"transport": "udp"`, and no TLS is needed for any row.

A far end that is not offered what the run asks for refuses the call with 488 and says why under `unexpected`.

**Not covered:** SRTP on the far leg only, and `media_security: "required"`. The SBC allows that only on a `tls` trunk,
and the generator speaks SIP over UDP only.

## Generator host

- **CPU and RAM.** It sends and receives as many packets as the SBC relays (600,000 each way a second at 6000 calls).
  Use 8 cores or more for that; 1 GB of memory is enough. SRTP on both legs added about 0.9 cores at 7000 calls on the
  arm64 VM above (0.3 µs to protect or check a packet in a benchmark, about 0.6 µs in a run).
- **Open files.** Two sockets a call with media. The hard limit must be above that (`ulimit -Hn`, 20000 or more for
  6000 calls); the program raises its soft limit to the hard one.
- **Socket buffers and queues**:

      sysctl -w net.core.rmem_max=26214400 net.core.wmem_max=26214400 net.core.netdev_max_backlog=10000
      sysctl -w net.core.rmem_default=1048576

- **Ports.** Media uses ephemeral ports, one a stream. The default range (`net.ipv4.ip_local_port_range`) has about
  28,000: widen it for 10,000 calls or more (`sysctl -w net.ipv4.ip_local_port_range="10000 65535"`).
- **Firewall.** Let in UDP from the SBC to the caller port, the trunk port and the ephemeral range. If the host tracks
  connections, raise `net.netfilter.nf_conntrack_max` (524288 is plenty).
- SIP is accepted only from the SBC's addresses. UDP sources can be forged, so use an isolated lab network.

## The link: 1 GbE carries about 5200 calls

One G.711 stream is 238 bytes on Ethernet, 50 times a second: 95 kbit/s (SRTP: 99 kbit/s, so 1 GbE is full at about
5000 calls and 10,000 calls need 2 Gbit/s each way). For each call the SBC's interface receives two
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
- **authentication failures** are SRTP packets that arrived but did not authenticate.
- **send errors** are packets the generator's own kernel refused; **send causes** names the system errors. They are
  not in `sent`, so not in the loss. A send refused with `operation not permitted` or `no buffer space available` is
  tried once more, and counted under **sends retried**. On a host with NAT in its connection tracking (Docker,
  Kubernetes) a few retries of `operation not permitted` are normal: when both ends of a stream send their first packet
  at the same moment, the kernel drops one. Many send errors with that cause mean a firewall rule. The batched path
  does not see every such refusal: one in the middle of a batch is resent without being counted.
- **receive buffer errors** are datagrams this host's own kernel dropped. Loss with this above 0 may be the
  generator's. Drops in its send queue are not in the report: check `ip -s link` and `tc -s qdisc`.
- **unexpected** lists what should not have happened. "media address that is not the SBC's" means `-sbc-also` is
  missing, or the SBC did not anchor the media.

## What it does not test

- **Transcoding cannot be load tested yet**: the relay is built with it, but the SBC has no setting that asks for it ([RTPENGINE-BUILD.md](RTPENGINE-BUILD.md)).
- TCP, TLS, DTLS-SRTP, SRTP suites other than the two above, IPv6 under load, re-INVITE, hold and transfer, registration, RTCP and codecs other than PCMU.
- Several generators at once against one SBC have not been tried.

The integration tests `TestLoadGenerator...` (`internal/render`) run 50 calls with audio through the real Kamailio and
RTPEngine: both audio paths, and each SRTP row of the table above.
