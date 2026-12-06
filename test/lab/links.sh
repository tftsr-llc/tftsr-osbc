#!/bin/sh
# links.sh NODE (1|2): the lab pair's links inside the container. eth0 is a veth on the VM's bridge; the HA link ha0 and the second path mg0 are veth
# ends whose other ends sit in a bridge with a vxlan to the peer container (NetworkManager takes a veth for an ethernet NIC, a vxlan it does not).
set -eu
case "${1:-}" in 1|2) ;; *) echo "usage: links.sh 1|2" >&2; exit 2;; esac
[ -e /run/.containerenv ] || { echo "refusing: this runs inside the node container (it flushes eth0)" >&2; exit 2; }
if ! { ip link show vxha >/dev/null 2>&1 && ip link show vxmg >/dev/null 2>&1; }; then echo "refusing: vxha and vxmg are not here: run hostlinks.sh on the VM first" >&2; exit 1; fi
n=$1; me=172.0.0.$((122+n))
nmcli device set eth0 managed no 2>/dev/null || true
ip addr flush dev eth0; ip addr add "$me/16" dev eth0; ip route replace default via 172.0.0.1 dev eth0
for l in ha:100:4789 mg:101:4790; do
  nm=${l%%:*}
  ip link del "${nm}0" 2>/dev/null || true; ip link del "br$nm" 2>/dev/null || true; ip link add "br$nm" type bridge stp_state 0
  ip link add "${nm}0" type veth peer name "${nm}0p"
  nmcli device set "${nm}0p" managed no 2>/dev/null || true; nmcli device set "br$nm" managed no 2>/dev/null || true; nmcli device set "vx$nm" managed no 2>/dev/null || true
  ip link set "vx$nm" master "br$nm"; ip link set "${nm}0p" master "br$nm"
  ip link set "vx$nm" mtu 1450 up; ip link set "br$nm" mtu 1450 up; ip link set "${nm}0p" mtu 1450 up; ip link set "${nm}0" mtu 1450 up
done
