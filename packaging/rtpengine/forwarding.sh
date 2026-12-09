#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Installed as /usr/libexec/rtpengine/forwarding. Decides how the RTPEngine daemon forwards media: in the kernel, with the nft_rtpengine
# module (table 0), or in userspace (table -1). It runs as root, and it makes the module's nftables rules itself, so that the daemon needs no
# CAP_NET_ADMIN. Nothing here blocks the daemon, and nothing here signals a process: systemd stops the daemon. docs/RTPENGINE-BUILD.md has
# the whole picture.
#
#   forwarding.sh start         clear what an earlier kernel mode left behind, then decide and write the state file. A userspace decision
#                               that is already there stands until reset or a boot
#   forwarding.sh fallback      rtpengine.service ExecStopPost, after every stop (systemd sets SERVICE_RESULT): the kernel state is cleared, and
#                               after a failure a kernel mode becomes userspace
#   forwarding.sh reset         operator: clear the kernel state and forget the decision
#   forwarding.sh clear-rules   rtpengine.service ExecStartPre (failure ignored) and ExecStop: removes the module's rules; nothing to do when
#                               there are none
#   forwarding.sh make-rules    rtpengine.service ExecStartPost, once the daemon is ready: in kernel mode, makes the rules
#
# Every run has one overall deadline (budget): each command gets what is left of it, so that no run outlasts its unit's timeout.
# The paths are fixed. The daemon's unit reads /etc/sysconfig/rtpengine, so nothing here may take a path from the environment.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

module=nft_rtpengine
user=ngcp-rtpengine
state_dir=/run/rtpengine-forwarding
state=$state_dir/forwarding.env
proc_tree=/proc/rtpengine
sys_module=/sys/module/nft_rtpengine
config=/etc/rtpengine/rtpengine.conf
modprobe=/usr/sbin/modprobe
rmmod=/usr/sbin/rmmod
nft=/usr/sbin/nft
timeout=/usr/bin/timeout
date=/usr/bin/date
id=/usr/bin/id
logger=/usr/bin/logger
bin=/usr/bin/rtpengine
chain=rtpengine_0
deadline=0
why=

# say PRIORITY MESSAGE: to the journal, or to stderr when there is no logger.
say() {
    if [ -x "$logger" ] && "$logger" -t rtpengine-forwarding -p "daemon.$1" -- "$2" 2>/dev/null; then
        return 0
    fi
    echo "$2" >&2
}

# budget SECONDS: the overall deadline of this run.
budget() {
    deadline=$(($("$date" +%s) + $1))
}

# run_t COMMAND...: runs a command of this run, under the time left of the run's deadline. Exit 124 when there is none left.
run_t() {
    left=$((deadline - $("$date" +%s)))
    [ "$left" -gt 0 ] || return 124
    "$timeout" "$left" "$@"
}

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

# write_state MODE TABLE: the state file, replaced in one step so that start.sh never reads half of it.
write_state() {
    mkdir -p "$state_dir" || return 1
    tmp="$state.tmp.$$"
    # the daemon (its own user, not root) reads this file, and the unit's umask would make it private: it holds two words, so 0644
    {
        echo "RTPENGINE_FORWARDING=$1"
        echo "RTPENGINE_TABLE=$2"
    } > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$state"
}

# userspace REASON: the userspace mode, and the reason for it in the journal.
userspace() {
    write_state userspace -1 || say err "cannot write $state: the media relay starts in userspace without it"
    say warning "KERNEL FORWARDING NOT USED: $1; media is relayed in userspace"
}

# table_refs: the module's reference count of table 0 (its status file): "none" when there is no table 0, "unknown" when it cannot be read.
table_refs() {
    status=$proc_tree/0/status
    [ -e "$status" ] || { echo none; return 0; }
    while read -r key n _; do
        if [ "$key" = "Refcount:" ]; then
            echo "$n"
            return 0
        fi
    done < "$status" 2>/dev/null
    echo unknown
}

# rules_left: succeeds while the module's chain is in the ip or the ip6 filter table, or when that cannot be told (a timeout): the rules of
# the module refer to table 0. Only "no such chain" (exit 1) says there are none.
rules_left() {
    for fam in ip ip6; do
        run_t "$nft" list chain "$fam" filter "$chain" >/dev/null 2>&1
        case $? in
        1) ;;
        *) return 0 ;;
        esac
    done
    return 1
}

# flush_rules: empties the chain, where it is still there. An empty chain forwards nothing, and the references of the rules go with them.
flush_rules() {
    for fam in ip ip6; do
        run_t "$nft" flush chain "$fam" filter "$chain" >/dev/null 2>&1 || :
    done
}

# remove_jump: removes the module's jump rule from the INPUT chains, by handle. The jump is the rule whose comment is exactly rtpengine-media and
# whose line ends in its handle. A listing that fails is a failure, not the absence of a jump. The chain of the rules cannot go while a jump
# refers to it.
remove_jump() {
    for fam in ip ip6; do
        listing=$(run_t "$nft" -a list chain "$fam" filter INPUT 2>/dev/null) || return 1
        handles=$(printf '%s\n' "$listing" | awk '/comment "rtpengine-media" # handle [0-9]+$/ { print $NF }')
        for h in $handles; do
            case "$h" in
                ''|*[!0-9]*) return 1 ;;
            esac
            run_t "$nft" delete rule "$fam" filter INPUT handle "$h" >/dev/null 2>&1 || return 1
        done
    done
    return 0
}

# kill_table REASON: kills table 0 whatever its references ("kill 0" to the control file): its targets, the peers of an earlier call, go
# with it. Logged at crit, because rules that cannot be removed are a serious fault on a relay that carries calls.
kill_table() {
    if printf 'kill 0\n' 2>/dev/null > "$proc_tree/control"; then
        say crit "$1: table 0 is killed, so that no target of an earlier call forwards media"
    else
        say crit "$1, and table 0 could not be killed: targets of an earlier call may forward media until a boot"
    fi
}

# media_range: the RTP port range of the daemon's configuration, as LO and HI; the daemon's own defaults when the file does not set it.
config_value() {
    awk -F= -v k="$1" '{ key = $1; gsub(/[ \t]/, "", key); if (key == k) { val = $2; gsub(/[ \t]/, "", val); print val; exit } }' \
        "$config" 2>/dev/null
}
media_range() {
    lo=$(config_value port-min)
    hi=$(config_value port-max)
    lo=${lo:-30000}
    hi=${hi:-39999}
    case "$lo$hi" in
    *[!0-9]*) return 1 ;;
    esac
    [ "$lo" -ge 1 ] && [ "$hi" -le 65535 ] && [ "$lo" -le "$hi" ]
}

# clear_kernel: unloads the module, with its table 0, when that is safe. The result: 0 when the module is not loaded any more (or was not
# loaded); 1 when it stays, and why says so. The jump and the rules go first. A rule that survives the flush is killed with its table. The
# table is deleted only when it has the two references of a table without rules: the module refuses to delete a table that has rules, and
# every refused delete leaks one of its references, which only a boot clears.
clear_kernel() {
    [ -d "$sys_module" ] || return 0
    remove_jump || say warning "the module's jump rule could not be removed"
    run_t "$bin" --table=0 --nftables-chain="$chain" --nftables-base-chain=none --nftables-stop >/dev/null 2>&1 \
        || say warning "the daemon could not remove the nftables rules of the module"
    if rules_left; then
        flush_rules
    fi
    if rules_left; then
        kill_table "the nftables rules of the module stay in place"
        why="the nftables rules of the module stay in place: table 0 is killed, and the relay runs in userspace"
        return 1
    fi
    refs=$(table_refs)
    if [ "$refs" = 2 ]; then
        # the control file belongs to the daemon's user and is group-writable: the root step joins that group (SupplementaryGroups=)
        if ! printf 'del 0\n' 2>/dev/null > "$proc_tree/control"; then
            say warning "table 0 could not be deleted: the control file of the module refused the text command"
        fi
    fi
    if run_t "$rmmod" "$module" >/dev/null 2>&1; then
        return 0
    fi
    why="the module $module stays loaded (table 0 references: $refs): forwarding stays in userspace until a boot clears it"
    return 1
}

# fail_kernel REASON: a kernel mode that cannot be made. The kernel state is cleared as far as it can be, and the mode is userspace.
fail_kernel() {
    if clear_kernel; then
        userspace "$1"
    else
        userspace "$1; $why"
    fi
    return 0
}

# clear_rules: removes the module's rules (ExecStartPre, and the stop). The daemon deletes its kernel table at startup and at exit, and a
# rule that refers to the table makes that fail with EBUSY, which leaks module references. Nothing is done when there are no rules. Rules
# that cannot be removed are flushed, and when they survive, killed; the start is userspace in either case. It never fails the unit.
clear_rules() {
    budget 8
    [ -d "$sys_module" ] || return 0
    rules_left || return 0
    failed=0
    remove_jump || failed=1
    run_t "$bin" --table=0 --nftables-chain="$chain" --nftables-base-chain=none --nftables-stop >/dev/null 2>&1 || failed=1
    if rules_left; then
        flush_rules
    fi
    if rules_left; then
        kill_table "the nftables rules of the module could not be removed"
        userspace "the nftables rules of the module could not be removed: table 0 is killed"
        return 0
    fi
    if [ "$failed" = 1 ]; then
        userspace "the daemon's stop of the module's rules failed (the rules are gone)"
    fi
    return 0
}

# make_rules: makes the rules once the daemon is ready (ExecStartPost), in kernel mode. Refused unless the module's procfs tree belongs to
# the daemon's user (the daemon is the only process that may write table 0). The module's rules are reached only through a jump from the
# INPUT chain that is limited to the media port range of the configuration, so that no other UDP port (5060, DNS) is taken. A failure
# fails the unit: the fallback then runs, and the next start is userspace.
make_rules() {
    budget 8
    [ "$(read_key RTPENGINE_FORWARDING)" = kernel ] || return 0
    uid=$("$id" -u "$user") || { say err "the rules are not made: there is no user $user"; return 1; }
    # the owner column of the directory itself: one entry, so ls is safe here
# shellcheck disable=SC2012
    owner=$(ls -ldn "$proc_tree" 2>/dev/null | awk '{ print $3 }')
    if [ -z "$owner" ] || [ "$owner" != "$uid" ]; then
        say err "the rules are not made: $proc_tree is not owned by $user; the next start forwards in userspace"
        return 1
    fi
    if ! media_range; then
        say err "the rules are not made: the RTP port range in $config is not valid"
        return 1
    fi
    if ! run_t "$nft" add chain ip filter INPUT '{ type filter hook input priority 0 ; }' >/dev/null 2>&1 \
        || ! run_t "$nft" add chain ip6 filter INPUT '{ type filter hook input priority 0 ; }' >/dev/null 2>&1; then
        say err "the rules are not made: the INPUT chains cannot be made; the next start forwards in userspace"
        return 1
    fi
    remove_jump || { say err "the rules are not made: an old jump rule cannot be removed"; return 1; }
    if ! run_t "$bin" --table=0 --nftables-chain="$chain" --nftables-base-chain=none --nftables-start >/dev/null 2>&1; then
        say err "the nftables rules of the module cannot be made: the next start forwards in userspace"
        return 1
    fi
    for fam in ip ip6; do
        if ! run_t "$nft" insert rule "$fam" filter INPUT udp dport "$lo-$hi" jump "$chain" comment rtpengine-media >/dev/null 2>&1; then
            say err "the jump of the module's rules cannot be made ($fam, ports $lo-$hi): the next start forwards in userspace"
            return 1
        fi
    done
    return 0
}

start() {
    budget 20
    previous=$(read_key RTPENGINE_FORWARDING)
    if ! clear_kernel; then
        userspace "$why"
        return 0
    fi
    if [ "$previous" = userspace ]; then
        # the decision of an earlier start stands (a crash in kernel mode is not tried again in kernel mode): reset clears it, and so does a boot
        userspace "the userspace decision of an earlier start stands (forwarding reset clears it)"
        return 0
    fi
    if [ ! -d "$sys_module" ]; then
        uid=$("$id" -u "$user") || { userspace "there is no user $user"; return 0; }
        gid=$("$id" -g "$user") || { userspace "there is no group of $user"; return 0; }
        # the module's procfs tree belongs to the daemon's user: the daemon opens its control file as that user
        if ! run_t "$modprobe" "$module" "proc_uid=$uid" "proc_gid=$gid" >/dev/null 2>&1; then
            userspace "the module $module does not load"
            return 0
        fi
    fi
    if [ ! -d "$proc_tree" ]; then
        fail_kernel "the module $module is loaded but its procfs tree is missing ($proc_tree)"
        return $?
    fi
    # the daemon adds its rules to the "filter" tables, which it does not create itself; an empty table filters nothing
    if ! { run_t "$nft" add table ip filter && run_t "$nft" add table ip6 filter; } >/dev/null 2>&1; then
        fail_kernel "the nftables tables of the module's rules cannot be made"
        return $?
    fi
    write_state kernel 0 || { fail_kernel "cannot write $state"; return $?; }
    say info "media is forwarded in the kernel (module $module, table 0)"
    return 0
}

fallback() {
    budget 20
    result=${SERVICE_RESULT:-}
    mode=$(read_key RTPENGINE_FORWARDING)
    # the daemon is gone, on a clean stop too: its rules would keep forwarding media to the peers of its last calls, so they go, with the
    # table and the module when they can go. A clean stop keeps the mode choice; a failure switches a kernel mode to userspace
    if ! clear_kernel; then
        say warning "after the stop of rtpengine ($result): $why"
    fi
    if [ "$result" != success ] && [ "$mode" = kernel ]; then
        userspace "rtpengine stopped ($result) in kernel mode"
    fi
    return 0
}

reset() {
    budget 20
    status=0
    if ! clear_kernel; then
        echo "reset: $why" >&2
        status=1
    fi
    rm -f "$state"
    if [ "$status" = 0 ]; then
        say notice "forwarding reset: the next start decides the forwarding mode again"
    fi
    return "$status"
}

case "${1:-}" in
start) start ;;
fallback) fallback ;;
reset) reset ;;
clear-rules) clear_rules ;;
make-rules) make_rules ;;
*)
    echo "usage: forwarding.sh start|fallback|reset|clear-rules|make-rules" >&2
    exit 2
    ;;
esac
exit $?
