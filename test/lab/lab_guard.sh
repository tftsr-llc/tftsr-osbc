# lab_guard.sh: sourced by every script in this directory. These scripts change the network of the machine they run on, so they refuse to run unless the
# operator says it is a lab machine (a file /etc/osbc-lab on the VM, or OSBC_LAB=1 in the environment).
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
if [ "${OSBC_LAB:-}" != 1 ] && [ ! -e /etc/osbc-lab ]; then
  echo "refusing: this is a lab script that changes the network. Create /etc/osbc-lab or set OSBC_LAB=1 on a lab machine." >&2
  exit 2
fi
# node_arg VALUE: the node number is 1 or 2
node_arg() { case "$1" in 1|2) ;; *) echo "usage: NODE is 1 or 2" >&2; exit 2;; esac; }
