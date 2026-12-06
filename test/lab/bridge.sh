#!/bin/sh
# bridge.sh IP: the bridge br0 takes eth0 and the address IP (a 172.0.0.0/16 address; no NetworkManager involved). Rolls back in 120 s unless /run/osbc-lab/br-ok exists.
set -eu
. "$(dirname "$0")/lab_guard.sh"
IP=${1:-}
echo "$IP" | grep -Eq '^172\.0\.[0-9]{1,3}\.[0-9]{1,3}$' || { echo "usage: bridge.sh 172.0.x.y" >&2; exit 2; }
IFS=. read -r _ _ c d <<EOF
$IP
EOF
{ [ "$c" -le 255 ] && [ "$d" -ge 2 ] && [ "$d" -le 254 ]; } || { echo "usage: bridge.sh 172.0.x.y (last octet 2 to 254)" >&2; exit 2; }
D=/run/osbc-lab; install -d -m 0700 $D
rm -f $D/br-ok
# the rollback puts back what was there: the address and the route of eth0 as they are now, not a connection that may have another name
OLDIPS=$(ip -4 -o addr show dev eth0 | awk '{print $4}')
OLDIP=$(echo "$OLDIPS" | head -1)
OLDGW=$(ip -4 route show default dev eth0 | awk '{print $3; exit}')
[ -n "$OLDIP" ] || { echo "eth0 has no address" >&2; exit 1; }
cat > $D/br-rollback.sh <<EOT
#!/bin/sh
[ -e $D/br-ok ] && exit 0
ip link set eth0 nomaster; ip link del br0
ip addr flush dev eth0; for a in $OLDIPS; do ip addr add \$a dev eth0; done; ip link set eth0 up; ip route replace default via ${OLDGW:-172.0.0.1} dev eth0
nmcli device set eth0 managed yes
EOT
chmod 0700 $D/br-rollback.sh
systemctl stop br-rollback.timer br-rollback.service 2>/dev/null || true
systemctl reset-failed br-rollback.timer br-rollback.service 2>/dev/null || true
systemd-run --on-active=120 --unit=br-rollback /bin/sh $D/br-rollback.sh || { echo "the rollback could not be armed: nothing changed" >&2; exit 1; }
MAC=$(cat /sys/class/net/eth0/address)
nmcli device set eth0 managed no
ip link add br0 type bridge stp_state 0
ip link set br0 address "$MAC"
ip addr flush dev eth0
ip link set eth0 master br0
ip link set br0 up
ip addr add "$IP/16" dev br0
ip route add default via 172.0.0.1 dev br0
echo "bridged; touch $D/br-ok within 120 s to keep it"
