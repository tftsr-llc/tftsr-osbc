#!/bin/sh
# restore.sh NODE (on the VM, as root): after the node container was restarted, make its lab links again (the VM side, then the container's own).
set -eu
. "$(dirname "$0")/lab_guard.sh"
node_arg "${1:-}"
n=$1; here=$(dirname "$0")
pid=$(podman inspect -f '{{.State.Pid}}' node)
[ "${pid:-0}" -gt 0 ] || { echo "the container node is not running" >&2; exit 1; }
nsenter -t "$pid" -n sh -c 'echo 1 > /proc/sys/net/ipv4/ip_nonlocal_bind; echo 1 > /proc/sys/net/ipv6/ip_nonlocal_bind'
sh "$here/hostlinks.sh" "$n"
podman exec -i node sh -s "$n" < "$here/links.sh"
podman exec node sh -c "nmcli device set eth0 managed yes; nmcli connection up osbc-eth0 2>&1 | tail -1; for a in \$(ip -4 -o addr show dev eth0 | awk '{print \$4}' | grep '^10\.89\.'); do ip addr del \$a dev eth0; done; ip route replace default via 172.0.0.1 dev eth0; systemctl start osbc-firewall osbc-ha rtpengine kamailio valkey"
