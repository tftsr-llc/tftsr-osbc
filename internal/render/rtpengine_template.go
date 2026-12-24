// SPDX-License-Identifier: AGPL-3.0-only

package render

// rtpengineTemplate is packaging/rtpengine/rtpengine.conf (a test keeps the two equal).
const rtpengineTemplate = `# /etc/rtpengine/rtpengine.conf -- SBC-specific RTPEngine configuration.
#
# This replaces upstream's example file. The SBC config engine renders this
# file from the configuration (the interface line, marked CONFIG-ENGINE below,
# and the ng port) every time a configuration is applied, so a local edit does
# not last: change the configuration, not this file.
[rtpengine]

# The default is userspace forwarding (-1). The forwarding mode is chosen when
# the daemon starts, not here: rtpengine-forwarding loads the kernel module
# (nft_rtpengine) when it can, and /usr/libexec/rtpengine/start passes
# --table=0 on the command line, which overrides this line. Without the module
# the daemon runs with --table=-1 (see docs/RTPENGINE-BUILD.md).
table = -1

# CONFIG-ENGINE: replaced with the media addresses of the configuration
# (rtpengine.media_addresses), all on ONE line separated by ";" (the daemon
# keeps only the last of several "interface" lines). Syntax:
#   interface = <ip>[;<ip>...]
#   interface = <name>/<local-ip>!<advertised-ip>;<name2>/...
# 127.0.0.1 is a safe loopback default so the daemon can start unconfigured;
# it will not relay real media until rendered.
interface = 127.0.0.1

# CONFIG-ENGINE: the port of rtpengine.socket (udp:127.0.0.1:<port>, default
# 22222), which is the one in modparam("rtpengine", "rtpengine_sock", ...).
# Loopback only; the ng protocol has no authentication.
listen-ng = 127.0.0.1:22222
# The same address on TCP, for the release of sessions that nothing holds (osbc-reaper): the list of sessions of a busy relay is larger than a
# datagram, and over UDP the relay then does not answer.
listen-tcp-ng = 127.0.0.1:22222

# CLI (listen-cli) and HTTP/WS/Prometheus (listen-http, listen-https) are not
# set, so they are disabled.

# Relay RTP port range (open these in the firewall).
port-min = 16384
port-max = 65535

# Seconds without media before a call leg is torn down (no RTP at all), and
# before a leg with only silence/hold is torn down. Long on purpose: an
# answered emergency call can legitimately carry no RTP for a long time
# (inactive hold, silence with no comfort noise, an open line; the call taker
# interrogates a silent call, the network does not release it), and the default
# 60 s deleted the session while the call stayed up. The relay takes no timeout
# per call, so the SBC renders these two as the longest call it allows
# (timers.max_call_seconds, 12 h by default) plus five minutes, and adds a hard
# final-timeout on the life of a session (docs/CONFIG.md). The values below are
# what a relay that is not managed by the SBC gets. A call that really ends is
# released by its BYE or failure.
timeout = 3600
silent-timeout = 3600

# An ended call is released at once. With a delay the relay only notes the end
# and a timer does the work, and that timer leaves out every session that was
# loaded from the session database of a pair: after a takeover such calls kept
# their ports for half a day. The delay is of no other use here: a port that is
# given back goes to the end of the queue, behind every free one.
delete-delay = 0

# Warnings and errors only. At the default level (info) the relay writes a line for every call event, thousands a second at 6,000
# calls, and the journal discards most of them.
log-level = 4

# The answer to the end of a call names no RTP source (SSRC) and no quality
# figures: up to 20 sources a direction could make it larger than a datagram, it
# would never arrive, and Kamailio would take the relay for dead
# (docs/SDP-LIMITS.md). Nothing in the SBC reads them.
ssrc-reporting = none

# DSCP EF for media.
tos = 184

# No transcoding (compiled out), no recording, no Redis, no templates.
`
