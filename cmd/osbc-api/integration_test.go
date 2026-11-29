// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestTheManagementServiceRunsUnderSystemdFromTheImage starts the image with systemd as PID 1 and checks what the shipped unit, tmpfiles
// file and binaries do: the audit key survives a restart, the service answers over TLS, the state is private, a
// configuration commit goes through the real applier (check and restart of Kamailio under systemd) and the audit log verifies.
func TestTheManagementServiceRunsUnderSystemdFromTheImage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	name := fmt.Sprintf("osbc-api-systemd-%d", time.Now().UnixNano())
	if out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name, "--privileged", "--cgroupns=host", //nolint:gosec // constants
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "osbc-sbc:dev", "/sbin/init").CombinedOutput(); err != nil {
		t.Skipf("this Docker cannot run systemd in a container: %v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() }) //nolint:gosec,noctx // cleanup must run after the context ended
	ex := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", name, "sh", "-c", script).CombinedOutput() //nolint:gosec // constants
		return string(out), err
	}
	if out, err := ex(`i=0; until systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do i=$((i+1)); [ $i -le 60 ] || { systemctl is-system-running; exit 1; }; sleep 1; done`); err != nil {
		t.Skipf("systemd did not come up in the container: %v\n%s", err, out)
	}
	out, err := ex(`set -eu
ip=$(hostname -i | cut -d' ' -f1)
mkdir -p /etc/osbc
openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/osbc/api.key -out /etc/osbc/api.crt -subj /CN=osbc -addext "subjectAltName=IP:$ip" -days 2 >/dev/null 2>&1
chmod 0600 /etc/osbc/api.key
printf 'OSBC_API_ARGS=-listen '"$ip"':8443 -cert /etc/osbc/api.crt -key /etc/osbc/api.key -allow '"$ip"'/32\n' > /etc/osbc/osbc-api.conf
systemd-tmpfiles --create
osbc-audit keygen
printf 'a very long first password\n' | osbc-api user create -name admin -role admin
systemctl start osbc-api
i=0; until curl -sf --cacert /etc/osbc/api.crt https://$ip:8443/v1/openapi.json >/dev/null; do i=$((i+1)); [ $i -le 30 ] || { systemctl status osbc-api --no-pager | tail -n 20; journalctl -u osbc-api --no-pager | tail -n 20; echo "no answer"; exit 1; }; sleep 1; done
echo "api-answers"
test "$(stat -c %a /var/lib/osbc /etc/osbc/audit.key | tr '\n' ' ')" = "700 600 " && echo "state-private"
cp /etc/osbc/audit.key /tmp/key.before
systemctl restart osbc-api
i=0; until curl -sf --cacert /etc/osbc/api.crt https://$ip:8443/v1/openapi.json >/dev/null; do i=$((i+1)); [ $i -le 30 ] || { echo "no answer after restart"; exit 1; }; sleep 1; done
[ "$(sha256sum < /etc/osbc/audit.key)" = "$(sha256sum < /tmp/key.before)" ] && echo "key-kept"
api() { curl -s --cacert /etc/osbc/api.crt -o /tmp/body -w '%{http_code}' -H 'Content-Type: application/json' "$@"; }
tok() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p' /tmp/body; }
[ "$(api -X POST https://$ip:8443/v1/login -d '{"username":"admin","password":"a very long first password"}')" = 200 ]
t=$(tok)
if grep -q '"must_change_password":true' /tmp/body; then
	[ "$(api -X POST https://$ip:8443/v1/password -H "Authorization: Bearer $t" -d '{"old_password":"a very long first password","new_password":"a second very long password"}')" = 200 ]
	t=$(tok)
fi
cfg='{"listen":{"address":"'$ip'","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["127.0.0.1"]},"trunks":[{"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp"}],"routes":[{"name":"us","prefix":"1","trunk":"carrier-a"}]}'
[ "$(api -X PUT https://$ip:8443/v1/config/candidate -H "Authorization: Bearer $t" -d '{"revision":0,"config":'"$cfg"'}')" = 200 ]
code=$(api -X POST https://$ip:8443/v1/config/commit -H "Authorization: Bearer $t" -d '{"revision":1}')
[ "$code" = 200 ] || { echo "commit: $code"; cat /tmp/body; journalctl -u osbc-api --no-pager | tail -n 20; exit 1; }
echo "commit-through-systemd"
i=0; until systemctl is-active --quiet kamailio; do i=$((i+1)); [ $i -le 20 ] || { systemctl status kamailio --no-pager | tail; exit 1; }; sleep 1; done
echo "kamailio-restarted"
[ "$(api https://$ip:8443/v1/audit/verify -H "Authorization: Bearer $t")" = 200 ] && grep -q '"ok":true' /tmp/body && echo "audit-verifies"
pid=$(systemctl show osbc-api -p MainPID --value)
for f in /etc/osbc/x /etc/passwd.x /usr/sbin/x; do if nsenter -t "$pid" -m -- sh -c ": > $f" 2>/dev/null; then echo "WRITABLE: $f inside the service"; exit 1; fi; done
nsenter -t "$pid" -m -- sh -c ': > /var/lib/osbc/probe && rm /var/lib/osbc/probe' && echo "state-writable"
awk '/^Cap(Eff|Bnd|Amb):/ {print $1, $2}' /proc/$pid/status
echo "sandbox-ok"
systemctl show osbc-api -p ActiveState -p NoNewPrivileges -p ProtectSystem -p PrivateTmp -p ProtectHome
`)
	t.Logf("output:\n%s", out)
	if err != nil {
		t.Fatalf("starting the management service under systemd failed: %v", err)
	}
	for _, want := range []string{"api-answers", "state-private", "key-kept", "commit-through-systemd", "kamailio-restarted", "audit-verifies", "state-writable", "sandbox-ok", "CapEff: 0000000000000000", "CapBnd: 0000000000000000", "ActiveState=active", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "ProtectHome=yes"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
