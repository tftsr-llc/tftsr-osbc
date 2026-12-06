#!/bin/sh
# setup.sh CONFIG.json: first start of the management service in the container, then commit CONFIG as the configuration.
set -eu
[ -r "${1:-}" ] || { echo "usage: setup.sh CONFIG.json" >&2; exit 2; }
: "${OSBC_LAB_PASSWORD1:?set the two lab passwords (at least 15 characters each) in the environment of the container: podman exec -e OSBC_LAB_PASSWORD1 -e OSBC_LAB_PASSWORD2 (names only: the values come from your environment, never typed on the command line)}" "${OSBC_LAB_PASSWORD2:?}"
ip=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)
systemd-tmpfiles --create
if [ ! -f /etc/osbc-api/api.crt ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/osbc-api/api.key -out /etc/osbc-api/api.crt -subj /CN=osbc -addext "subjectAltName=IP:$ip,IP:127.0.0.1" -days 30 >/dev/null 2>&1
  chown osbc:osbc /etc/osbc-api/api.key; chmod 0600 /etc/osbc-api/api.key
  printf 'OSBC_API_ARGS=-listen 127.0.0.1:8443 -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow 127.0.0.1/32\n' > /etc/osbc-api/osbc-api.conf
  runuser -u osbc -- osbc-audit keygen
  printf '%s\n' "$OSBC_LAB_PASSWORD1" | runuser -u osbc -- osbc-api user create -name admin -role admin
fi
systemctl enable --now osbc-apply.path
systemctl start osbc-api
i=0; until curl -sf --cacert /etc/osbc-api/api.crt https://127.0.0.1:8443/v1/openapi.json >/dev/null; do i=$((i+1)); [ $i -le 30 ] || { echo "api does not answer"; exit 1; }; sleep 1; done
D=/run/osbc-lab; install -d -m 0700 $D; umask 077
trap 'rm -f $D/body $D/auth' EXIT; trap 'exit 1' INT TERM HUP
# the body of a request goes in on stdin and the bearer header from a file, so that neither the passwords nor the token are in a command line
api() { curl -s --cacert /etc/osbc-api/api.crt -o $D/body -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @- "$@"; }
tok() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p' $D/body; }
setauth() { printf 'Authorization: Bearer %s\n' "$1" > $D/auth; }
# json KEY VARNAME ...: a JSON object whose values are read from the named environment variables (never from the command line)
json() { python3 -c 'import json,os,sys;print(json.dumps({k:os.environ[v] for k,v in zip(sys.argv[1::2],sys.argv[2::2])}))' "$@"; }
OSBC_LAB_USER_NAME="admin"; export OSBC_LAB_USER_NAME OSBC_LAB_PASSWORD1 OSBC_LAB_PASSWORD2
code=$(json username OSBC_LAB_USER_NAME password OSBC_LAB_PASSWORD1 | api -X POST https://127.0.0.1:8443/v1/login)
[ "$code" = 200 ] || code=$(json username OSBC_LAB_USER_NAME password OSBC_LAB_PASSWORD2 | api -X POST https://127.0.0.1:8443/v1/login)
[ "$code" = 200 ] || { echo "login $code"; cat $D/body; exit 1; }
t=$(tok); setauth "$t"
if grep -q '"must_change_password":true' $D/body; then
  [ "$(json old_password OSBC_LAB_PASSWORD1 new_password OSBC_LAB_PASSWORD2 | api -X POST https://127.0.0.1:8443/v1/password -H @$D/auth)" = 200 ] || { echo "password change failed"; cat $D/body; exit 1; }
  t=$(tok); setauth "$t"
fi
rev=$(curl -s --cacert /etc/osbc-api/api.crt -H @$D/auth https://127.0.0.1:8443/v1/config/candidate | sed -n 's/.*"revision":\([0-9]*\).*/\1/p' | head -1)
rev=${rev:-0}
code=$( { printf '{"revision":%s,"config":' "$rev"; cat "$1"; printf '}'; } | api -X PUT https://127.0.0.1:8443/v1/config/candidate -H @$D/auth)
[ "$code" = 200 ] || { echo "candidate $code"; cat $D/body; exit 1; }
nrev=$(sed -n 's/.*"revision":\([0-9]*\).*/\1/p' $D/body | head -1)
case "${CONFIRM:-300}" in ''|*[!0-9]*) echo "CONFIRM must be a number of seconds" >&2; exit 2;; esac
if [ -n "${BASE:-}" ]; then cbody=$(printf '{"revision":%s}' "${nrev:-1}"); else cbody=$(printf '{"revision":%s,"confirm_seconds":%s}' "${nrev:-1}" "${CONFIRM:-300}"); fi
code=$(printf '%s' "$cbody" | api -X POST https://127.0.0.1:8443/v1/config/commit -H @$D/auth)
[ "$code" = 200 ] || { echo "commit $code"; cat $D/body; journalctl -u osbc-apply --no-pager | tail -n 15; exit 1; }
echo committed; [ -z "${NOCONFIRM:-}${BASE:-}" ] && { sleep 5; echo "confirm: $(echo '{}' | api -X POST https://127.0.0.1:8443/v1/config/confirm -H @$D/auth)"; } ; true
