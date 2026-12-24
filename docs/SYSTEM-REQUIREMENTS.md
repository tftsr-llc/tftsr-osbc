# OSBC system requirements

From lab load tests on 2026-12-08 and 2026-12-09. Figures are measured unless
marked **proposed** (planning figures with about 25% headroom, to be confirmed on
physical network cards) or **calculated**.

Kernel forwarding is merged (PR #158) but not in a released build yet.

## Test conditions

- Appliance VM on Proxmox (`cpu=host`), Intel Xeon E5-2690 v4 hosts.
- G.711, 20 ms packets, SIP over UDP, calls of 45 s +/- 10 s.
- **Encrypted** means SRTP on both sides with different suites, so the SBC
  decrypts and re-encrypts every packet (worst case). With the same suite on
  both sides the relay passes the audio through.
- Each load step lasted about two minutes. Two 30-minute holds at 6,000 plain
  calls (16 vCPU): about 237,000 calls each, no failures, no lost packets, no
  one-way audio.
- Load generator on the same physical host as the SBC: no physical network card
  was involved.
- Not measured: HA pair, TLS signalling, transcoding, recording, long soak.

## Concurrent calls, kernel forwarding

Highest load with no meaningful loss or failed calls:

| vCPU | Plain audio | Encrypted (SRTP) |
|---|---|---|
| 2 | 1,000 | 500 (59% CPU) |
| 4 | 2,000 | 1,000 (71% CPU) |
| 8 | 5,000 | 2,000 (81% CPU) |
| 16 | 10,000 (83% CPU) | 6,000 (91% CPU) |
| 32 | 10,000 not valid | 6,000 (56% CPU); 8,000 not valid |

"Not valid" means the load generator fell behind, so the SBC's limit is unknown.

**Proposed** planning figures for encrypted audio, leaving about 25% headroom
for an emergency traffic surge:

| Required concurrent calls | vCPU | RAM |
|---|---|---|
| up to 350 | 2 | 4 GB |
| up to 750 | 4 | 4 GB |
| up to 1,500 | 8 | 8 GB |
| up to 4,500 | 16 | 8 GB |

## Without kernel forwarding (userspace fallback)

Size for this if a lost kernel module must not reduce capacity. Plain audio:
2 vCPU 500, 4 vCPU 1,500, 8 vCPU 2,000, 16 vCPU 4,000.

## Signalling only

6,000 concurrent calls at about 140 new calls per second ran with no failures on
4 vCPUs at about 50% CPU, with 2, 4 or 8 GB of RAM.

## Memory

The most in use during any run was 2.9 GB. SIP shared memory peaked at 154 MB of
the 256 MB shipped.

The signalling service with the largest usual configuration (1,000 trunks, the longest
lists of rules, every feature, 8 listen addresses) had 0.9 GB resident without load, with
its shared memory. The sizes above have room for it. Its processes reserve much more than
they use (192 MB each), so `vm.overcommit_memory` must not be 2
([CONFIG.md](CONFIG.md#how-large-a-configuration-may-be)).

## Media ports

**Calculated:** UDP 16384-65535 allows 12,288 concurrent calls per
media address; the released range 16384-57343 allows 10,240. Ended calls hold
their ports for 5 s, so high call rates use part of that. Outside firewalls must
allow the whole range.

## Network

About 0.17 Mbit/s per plain call in each direction (3,000 calls: 507 Mbit/s).

| Link | Result |
|---|---|
| 1 GbE | 3,000 calls (userspace relay): 0.037% loss with the host tuning below. **Calculated** ceiling about 5,200. |
| 10 GbE | No valid run. **Calculated:** 10,000 calls use about 1.7 Gbit/s, so CPU is the limit, not the link. |

## Logging

The media relay logs warnings and errors only (`log-level = 4`). At its earlier
default (info) it wrote thousands of lines a second at 6,000 calls, and an
in-memory journal held about five minutes and discarded over 100,000 messages
every 30 seconds. The appliance keeps its journal on disk, capped at 1 GB and
always leaving 2 GB of the disk free, so plan for a root disk of at least 20 GB.

For a longer retention add a second disk for the journal (`osbc-logdisk`, see
`packaging/appliance/README.md`): the journal then uses 90% of it. How long it is
kept is `logging.retention_days` (default 30, 7 to 3650; `docs/CONFIG.md`) with or
without the drive, and whichever limit is reached first, the age or the size, removes
the oldest entries. Size it for the retention the
deployment must keep: a busy SBC at warning level wrote about 7 relay lines in
10 minutes under 500 calls, and the signalling log is the larger part. The journal
is readable by root only (an administrator uses `show logs` in the console) and sealed against changes after the fact; the operator keeps the verification key
off the machine.

To keep the logs off the machine as well, ship the journal to an OpenTelemetry collector
(`osbc-logfwd`, see [MONITORING.md](MONITORING.md#shipping-the-journal-opentelemetry-elasticsearchkibana-loki)).
It needs an HTTPS path from the SBC to the collector (the SBC's own firewall does not filter outbound traffic),
is limited to 256 MiB of memory by its unit (it holds one batch, at most 1 MiB), and catches up after an
outage only as far back as the journal still holds (the journal's size and age limits above): a longer outage needs
the log drive or a larger cap.

## Virtual machine settings

- Virtio network queues equal to the vCPU count, up to 16.
- Secure Boot off: the kernel module is unsigned.
- Keep the media relay's thread count at its default.

## Hypervisor changes

Needed on the lab's Intel ixgbe hosts when media crosses the physical
network. Neither survives a host reboot unless made persistent.

| Change | Why |
|---|---|
| `ethtool -G <nic> rx 4096` | the default ring of 512 dropped media packets |
| `ethtool -N <nic> rx-flow-hash udp4 sdfn` | by default all media landed on one receive queue |

Do not carry a cluster heartbeat on the same network as high media volume: in
the lab it dropped before the SBC reached its limit.
