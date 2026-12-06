#!/bin/sh
# hostlinks.sh NODE: the vxlan tunnels of the lab pair are made in the VM's own namespace (their sockets stay here, so the container's firewall never sees the
# encapsulation) and moved into the container; the container then bridges them to veth ends it manages (links.sh without vxlan).
set -eu
. "$(dirname "$0")/lab_guard.sh"
node_arg "${1:-}"
n=$1; p=$((3-n)); me=172.0.0.$((120+n)); peer=172.0.0.$((120+p))
pid=$(podman inspect -f '{{.State.Pid}}' node)
[ "${pid:-0}" -gt 0 ] || { echo "the container node is not running" >&2; exit 1; }
for l in ha:100:4789 mg:101:4790; do
  nm=${l%%:*}; r=${l#*:}; vni=${r%%:*}; port=${r#*:}
  nsenter -t "$pid" -n ip link del "vx$nm" 2>/dev/null || true
  ip link del "vx$nm" 2>/dev/null || true
  ip link add "vx$nm" type vxlan id "$vni" local "$me" remote "$peer" dstport "$port" dev br0 nolearning
  ip link set "vx$nm" netns "$pid"
done
# lab only: the vxlan carries no authentication, so the ports are open to the peer VM alone
if firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd -q --add-rich-rule="rule family=ipv4 source address=$peer/32 port port=4789-4790 protocol=udp accept"
  echo "firewalld opened udp 4789-4790 from $peer (runtime only)"
fi
