#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Installed as /usr/libexec/rtpengine/start: the ExecStart of rtpengine.service. It runs the daemon in the forwarding mode that
# forwarding.sh decided (the state file), with the daemon's own arguments.
#
#   kernel mode     exec the daemon with --table=0, --xtables and an empty --nftables-chain=: the module forwards the media, and the daemon runs no
#                   nftables command at all (the root step forwarding.sh made the rules). The daemon needs no CAP_NET_ADMIN.
#   userspace mode  exec the daemon with --table=-1: the media is relayed by the daemon. The command line wins over the table of the
#                   configuration file, which is -1. Any other state, or none, is userspace too: the daemon always starts.
#
# exec keeps the daemon the main process of the unit (Type=notify). Without a state file the daemon runs in userspace.
# The paths are fixed (see forwarding.sh).
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

state_dir=/run/rtpengine-forwarding
state=$state_dir/forwarding.env
bin=/usr/bin/rtpengine

# read_key KEY: the value of KEY in the state file (nothing when it is not there).
read_key() {
    [ -r "$state" ] || return 0
    while IFS='=' read -r k v; do
        if [ "$k" = "$1" ]; then
            printf '%s\n' "$v"
            return 0
        fi
    done < "$state"
}

if [ -e "$state" ] && [ ! -r "$state" ]; then
    # the daemon reads this file as its own user: unreadable, it cannot tell the mode, and it runs in userspace (the journal says why)
    echo "start: $state cannot be read by the daemon: it runs in userspace" >&2
fi
mode=$(read_key RTPENGINE_FORWARDING)
table=$(read_key RTPENGINE_TABLE)

if [ "$mode" = kernel ] && [ "$table" = 0 ]; then
    # --xtables only makes the daemon create kernel table 0 itself (kernel_create_table): the daemon deletes the table at its start, and
    # without a rule nothing else creates it. It does not change the rules: the empty chain makes the daemon run no nftables command, and
    # forwarding.sh make-rules makes the rules with the nftables expression.
    exec "$bin" "$@" --table=0 --xtables --nftables-chain=
fi
exec "$bin" "$@" --table=-1
