// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// TestTheManagementServiceRunsUnderSystemdFromTheImage starts the image with systemd as PID 1 and checks what the shipped units, tmpfiles
// file and binaries do: the service runs as the unprivileged user osbc with no capabilities, answers over TLS, keeps its state private and
// its audit key over a restart; a configuration commit goes through the spool to the root helper, which the path unit starts and which
// checks and restarts Kamailio under systemd; the audit log verifies; and the service user itself can neither write the Kamailio
// configuration nor restart a service.
func TestTheManagementServiceRunsUnderSystemdFromTheImage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	name := fmt.Sprintf("osbc-api-systemd-%d", time.Now().UnixNano())
	if out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name, "--privileged", "--cgroupns=host", //nolint:gosec // constants
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", "/dev/null:/etc/systemd/system/systemd-sysctl.service", testimage.Need(t), "/sbin/init").CombinedOutput(); err != nil {
		testimage.Missing(t, "this Docker cannot run systemd in a container: %v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() }) //nolint:gosec,noctx // cleanup must run after the context ended
	ex := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", name, "sh", "-c", script).CombinedOutput() //nolint:gosec // constants
		return string(out), err
	}
	if out, err := ex(`i=0; until systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do i=$((i+1)); [ $i -le 60 ] || { systemctl is-system-running; exit 1; }; sleep 1; done`); err != nil {
		testimage.Missing(t, "systemd did not come up in the container: %v\n%s", err, out)
	}
	if emulated(ctx, testimage.Need(t)) {
		// The emulator reads parts of /proc that ProcSubset=pid hides, so
		// every program with it dies at start (SIGTRAP). It is opened here
		// only; on the image's own processor the shipped units run unchanged.
		t.Log("emulated container: ProcSubset is 'all' for this run")
		if out, err := ex(`set -e
mkdir -p /etc/systemd/system/service.d
printf '[Service]\nProcSubset=all\n' > /etc/systemd/system/service.d/zz-emulation.conf
systemctl daemon-reload`); err != nil {
			t.Fatalf("preparing the emulated container: %v\n%s", err, out)
		}
	}
	out, err := ex(`set -eu
ip=$(hostname -i | cut -d' ' -f1)
systemd-tmpfiles --create
openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/osbc-api/api.key -out /etc/osbc-api/api.crt -subj /CN=osbc -addext "subjectAltName=IP:$ip" -days 2 >/dev/null 2>&1
chown osbc:osbc /etc/osbc-api/api.key
chmod 0600 /etc/osbc-api/api.key
printf 'OSBC_API_ARGS=-listen '"$ip"':8443 -cert /etc/osbc-api/api.crt -key /etc/osbc-api/api.key -allow '"$ip"'/32\n' > /etc/osbc-api/osbc-api.conf
runuser -u osbc -- osbc-audit keygen
printf 'a very long first password\n' | runuser -u osbc -- osbc-api user create -name admin -role admin
systemctl enable --now osbc-apply.path
systemctl start osbc-api
i=0; until curl -sf --cacert /etc/osbc-api/api.crt https://$ip:8443/v1/openapi.json >/dev/null; do i=$((i+1)); [ $i -le 30 ] || { systemctl status osbc-api --no-pager | tail -n 20; journalctl -u osbc-api --no-pager | tail -n 20; echo "no answer"; exit 1; }; sleep 1; done
echo "api-answers"
test "$(stat -c %a /var/lib/osbc /var/lib/osbc/audit.key /var/spool/osbc-apply | tr '\n' ' ')" = "700 600 2770 " && echo "state-private"
cp /var/lib/osbc/audit.key /tmp/key.before
systemctl restart osbc-api
i=0; until curl -sf --cacert /etc/osbc-api/api.crt https://$ip:8443/v1/openapi.json >/dev/null; do i=$((i+1)); [ $i -le 30 ] || { echo "no answer after restart"; exit 1; }; sleep 1; done
[ "$(sha256sum < /var/lib/osbc/audit.key)" = "$(sha256sum < /tmp/key.before)" ] && echo "key-kept"
api() { curl -s --cacert /etc/osbc-api/api.crt -o /tmp/body -w '%{http_code}' -H 'Content-Type: application/json' "$@"; }
tok() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p' /tmp/body; }
[ "$(api -X POST https://$ip:8443/v1/login -d '{"username":"admin","password":"a very long first password"}')" = 200 ]
t=$(tok)
if grep -q '"must_change_password":true' /tmp/body; then
	[ "$(api -X POST https://$ip:8443/v1/password -H "Authorization: Bearer $t" -d '{"old_password":"a very long first password","new_password":"a second very long password"}')" = 200 ]
	t=$(tok)
fi
cfg='{"listen":{"address":"'$ip'","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["127.0.0.1"]},"trunks":[{"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}],"routes":[{"name":"us","prefix":"1","trunk":"carrier-a"}]}'
[ "$(api -X PUT https://$ip:8443/v1/config/candidate -H "Authorization: Bearer $t" -d '{"revision":0,"config":'"$cfg"'}')" = 200 ]
code=$(api -X POST https://$ip:8443/v1/config/commit -H "Authorization: Bearer $t" -d '{"revision":1}')
[ "$code" = 200 ] || { echo "commit: $code"; cat /tmp/body; journalctl -u osbc-api --no-pager | tail -n 20; exit 1; }
echo "commit-through-systemd"
(umask 077; echo "$t" > /tmp/token)
i=0; until systemctl is-active --quiet kamailio; do i=$((i+1)); [ $i -le 20 ] || { systemctl status kamailio --no-pager | tail; exit 1; }; sleep 1; done
echo "kamailio-restarted"
[ "$(api https://$ip:8443/v1/audit/verify -H "Authorization: Bearer $t")" = 200 ] && grep -q '"ok":true' /tmp/body && echo "audit-verifies"
systemctl start osbc-console.socket
` + askConsole + `
i=0; until [ -z "$(ls -A /var/spool/osbc-console)" ]; do i=$((i+1)); [ $i -le 20 ] || { ls -la /var/spool/osbc-console; journalctl -u osbc-api --no-pager | tail; exit 1; }; sleep 1; done
[ "$(api https://$ip:8443/v1/audit?limit=20 -H "Authorization: Bearer $t")" = 200 ] && grep -q '"console.show.version"' /tmp/body && grep -q '"console.refused"' /tmp/body && ! grep -q 'audit.console.refused' /tmp/body && echo "console-recorded"
pid=$(systemctl show osbc-api -p MainPID --value)
[ "$(awk '/^Uid:/ {print $2 }' /proc/$pid/status)" = "$(id -u osbc)" ] && echo "runs-as-osbc"
for f in /etc/osbc/x /etc/passwd.x /usr/sbin/x /etc/kamailio/x /etc/sysconfig/x; do if nsenter -t "$pid" -m -- sh -c ": > $f" 2>/dev/null; then echo "WRITABLE: $f inside the service"; exit 1; fi; done
if runuser -u osbc -- systemctl restart kamailio 2>/dev/null; then echo "the service user can restart services"; exit 1; fi
echo "no-systemd-for-the-service-user"
journalctl -u osbc-apply --no-pager | grep -Eq 'config [0-9a-f]{16} applied' && test -f /var/lib/osbc-apply/last-apply && echo "helper-applied"
nsenter -t "$pid" -m -- sh -c ': > /var/lib/osbc/probe && rm /var/lib/osbc/probe' && echo "state-writable"
awk '/^Cap(Eff|Bnd|Amb):/ {print $1, $2}' /proc/$pid/status
echo "sandbox-ok"
systemctl show osbc-api -p ActiveState -p NoNewPrivileges -p ProtectSystem -p PrivateTmp -p ProtectHome
`)
	t.Logf("output:\n%s", out)
	if err != nil {
		t.Fatalf("starting the management service under systemd failed: %v", err)
	}
	t.Run("license", func(t *testing.T) { licensePhase(t, ctx, name) })
	for _, want := range []string{"api-answers", "state-private", "key-kept", "commit-through-systemd", "kamailio-restarted", "audit-verifies", "console-recorded", "state-writable", "sandbox-ok", "runs-as-osbc", "no-systemd-for-the-service-user", "helper-applied", "CapEff: 0000000000000000", "CapBnd: 0000000000000000", "ActiveState=active", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "ProtectHome=yes"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// licensePhase checks what a license does on the running image: without one a configuration that uses a paid feature is refused with 402
// and the status says free; with a license for this host (signed with the development key, when its seed is on this machine) the same
// commit goes through and the status says active.
func licensePhase(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	sh := func(stdin, script string) (string, error) {
		cmd := exec.CommandContext(ctx, "docker", "exec", "-i", name, "sh", "-c", script) //nolint:gosec // constants
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	const prelude = `set -u
ip=$(hostname -i | cut -d' ' -f1)
t=$(cat /tmp/token)
api() { curl -s --cacert /etc/osbc-api/api.crt -o /tmp/body -w '%{http_code}' -H 'Content-Type: application/json' -H "Authorization: Bearer $t" "$@"; }
cfg='{"listen":{"address":"'$ip'","udp_port":5060},"rtpengine":{"socket":"udp:127.0.0.1:22222","media_addresses":["127.0.0.1"]},"trunks":[{"name":"carrier-a","host":"203.0.113.5","port":5060,"transport":"udp","media_from_sip_addresses":true}],"routes":[{"name":"us","prefix":"1","trunk":"carrier-a"}],"emergency":{"numbers":["911"]}}'
`
	time.Sleep(11 * time.Second) // the helper applies at most one configuration every 10 s, and one was applied just before
	out, err := sh("", prelude+`
[ "$(api -X PUT https://$ip:8443/v1/config/candidate -d '{"revision":1,"config":'"$cfg"'}')" = 200 ]
echo "commit-unlicensed: $(api -X POST https://$ip:8443/v1/config/commit -d '{"revision":2}')"
cat /tmp/body; echo
api https://$ip:8443/v1/status >/dev/null; cat /tmp/body; echo`)
	t.Logf("without a license:\n%s", out)
	if err != nil || !strings.Contains(out, "commit-unlicensed: 402") || !strings.Contains(out, `"not_licensed"`) || !strings.Contains(out, `"state":"free"`) {
		t.Fatalf("a paid feature without a license must be refused with 402 and the status must say free: %v", err)
	}
	home, herr := os.UserHomeDir()
	if herr != nil {
		t.Skip("no home directory: the development signing key cannot be found")
	}
	seed, serr := os.ReadFile(filepath.Join(home, ".config", "osbc", "dev-license-signing.seed")) //nolint:gosec // the developer's own key file
	if serr != nil {
		t.Skip("the development license signing seed is not on this machine: the licensed half is not run")
	}
	raw, derr := hex.DecodeString(strings.TrimSpace(string(seed)))
	if derr != nil || len(raw) != ed25519.SeedSize {
		t.Fatalf("the development seed is not a seed")
	}
	hostID, err := sh("", "osbc-license host-id")
	if err != nil {
		t.Fatalf("%v %s", err, hostID)
	}
	now := time.Now().UTC().Truncate(time.Second)
	blob, err := license.Sign(ed25519.NewKeyFromSeed(raw), license.Entitlements{Version: 1, ID: "itest", Edition: license.EditionEnterprise,
		HostID: license.NormalizeHostID(hostID), MaxSessions: 250, Features: []license.Feature{license.FeatureCore, license.FeatureNENA},
		IssuedAt: now.Add(-time.Hour), Expires: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := sh(blob+"\n", "cat > /etc/osbc-license/license.lic && chmod 0644 /etc/osbc-license/license.lic && systemctl start osbc-license-publish.service && osbc-license show"); err != nil || !strings.Contains(out, "state: active") {
		t.Fatalf("the license is not accepted on the host: %v\n%s", err, out)
	}
	// the helper limits applies to one in 10 s: wait out the commit of the first phase
	time.Sleep(11 * time.Second)
	out, err = sh("", prelude+`
echo "commit-licensed: $(api -X POST https://$ip:8443/v1/config/commit -d '{"revision":2}')"
cat /tmp/body; echo
api https://$ip:8443/v1/status >/dev/null; cat /tmp/body; echo
grep -c 'emergency' /etc/kamailio/routes.cfg /etc/kamailio/kamailio.cfg | head -2`)
	t.Logf("with a license:\n%s", out)
	if err != nil || !strings.Contains(out, "commit-licensed: 200") || !strings.Contains(out, `"state":"active"`) || !strings.Contains(out, `"max_sessions":250`) {
		t.Fatalf("with a license for this host the commit must go through: %v", err)
	}
}

// askConsole asks the helper of the console, as osbcadmin and under its own unit, for a command and for a line that is none.
const askConsole = `ask='
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect("/run/osbc-console/helper.sock")
s.sendall((json.dumps({"source": "console tty1", "words": sys.argv[1:]}) + "\n").encode())
while s.recv(4096):
    pass
'
runuser -u osbcadmin -- python3 -c "$ask" show version
runuser -u osbcadmin -- python3 -c "$ask" id
`

// The real helper writes a record under its own unit, and the user of the management service reads it.
func TestTheManagementServiceCanReadTheRecordsOfTheConsole(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	name := fmt.Sprintf("osbc-console-systemd-%d", time.Now().UnixNano())
	if out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name, "--privileged", "--cgroupns=host", //nolint:gosec // constants
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", "/dev/null:/etc/systemd/system/systemd-sysctl.service", testimage.Need(t), "/sbin/init").CombinedOutput(); err != nil {
		testimage.Missing(t, "this Docker cannot run systemd in a container: %v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() }) //nolint:gosec,noctx // cleanup must run after the context ended
	ex := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", name, "sh", "-c", script).CombinedOutput() //nolint:gosec // constants
		return string(out), err
	}
	if out, err := ex(`i=0; until systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do i=$((i+1)); [ $i -le 60 ] || { systemctl is-system-running; exit 1; }; sleep 1; done`); err != nil {
		testimage.Missing(t, "systemd did not come up in the container: %v\n%s", err, out)
	}
	out, err := ex(`set -eu
systemd-tmpfiles --create
systemctl start osbc-console.socket
` + askConsole + `cd /var/spool/osbc-console
stat -c '%a %U:%G %n' *.json
runuser -u osbc -- cat -- *.json
`)
	if err != nil || !strings.Contains(out, `"console.show.version"`) || !strings.Contains(out, `"console.refused"`) || strings.Contains(out, "Permission denied") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestTheImageCarriesNoMachineID: the license is bound to the host id, which comes from the machine id. An image that carries one makes every
// SBC built from it the same host, so one license would work on all of them.
func TestTheImageCarriesNoMachineID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "run", "--rm", testimage.SBC(), "sh", "-c", "test -e /etc/machine-id && ! test -s /etc/machine-id && echo empty").CombinedOutput() //nolint:gosec // constants
	if err != nil || !strings.Contains(string(out), "empty") {
		t.Fatalf("/etc/machine-id of the image is not empty: %v %s", err, out)
	}
}

// TestTheClockGuardRunsUnderSystemdAndAnAcknowledgementIsTaken starts the image with systemd and checks what the shipped units do for the clock-rollback
// guard: the publisher, sandboxed as it ships, makes its private state, asks the kernel about the clock (the adjtimex call must pass the system call
// filter), finds a rollback in a state that was planted ahead of the clock, and takes the request that the service's user leaves in the spool
// (through the path unit), recording who asked.
func TestTheClockGuardRunsUnderSystemdAndAnAcknowledgementIsTaken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	name := fmt.Sprintf("osbc-clock-systemd-%d", time.Now().UnixNano())
	if out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name, "--privileged", "--cgroupns=host", //nolint:gosec // constants
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", "/dev/null:/etc/systemd/system/systemd-sysctl.service", testimage.Need(t), "/sbin/init").CombinedOutput(); err != nil {
		testimage.Missing(t, "this Docker cannot run systemd in a container: %v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() }) //nolint:gosec,noctx // cleanup must run after the context ended
	ex := func(script string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "exec", name, "sh", "-c", script).CombinedOutput() //nolint:gosec // constants
		return string(out), err
	}
	if out, err := ex(`i=0; until systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do i=$((i+1)); [ $i -le 60 ] || { systemctl is-system-running; exit 1; }; sleep 1; done`); err != nil {
		testimage.Missing(t, "systemd did not come up in the container: %v\n%s", err, out)
	}
	out, err := ex(`set -eu
systemd-tmpfiles --create
systemctl start osbc-license-publish.service
test "$(stat -c %a /var/lib/osbc-license /var/lib/osbc-license/clock.key /var/lib/osbc-license/clock.state /var/spool/osbc-license | tr '\n' ' ')" = "700 600 600 2770 " && echo "state-private"
grep -q '"state":"free"' /run/osbc-license/status.json && ! grep -q '"clock"' /run/osbc-license/status.json && echo "fine-clock-says-nothing"`)
	t.Logf("first run:\n%s", out)
	// the time of the host: chrony takes the two required sources and no other, and starts at boot (chrony-wait, which waits without a limit, does not)
	cout, cerr := ex(`chronyd -p | tr '\n' ';'; echo; systemctl is-enabled chronyd.service; systemctl is-enabled chrony-wait.service 2>&1 | head -1; systemctl is-active chronyd.service`)
	if cerr != nil && !strings.Contains(cout, "enabled") {
		t.Fatalf("%v %s", cerr, cout)
	}
	// the whole configuration chronyd reads, in the order of the file (chronyd -p prints every directive it parsed): the two sources and nothing else
	// (chronyd is enabled and does not run here: this is a container, whose clock is the host's)
	want := "server time.google.com iburst;pool 2.rhel.pool.ntp.org iburst maxsources 3;rtcsync;makestep 1.0 -1;driftfile /var/lib/chrony/drift;logdir /var/log/chrony;port 0;bindcmdaddress 127.0.0.1;bindcmdaddress ::1;\n"
	if !strings.HasPrefix(cout, want) || !strings.HasSuffix(strings.TrimSpace(cout), "inactive") || strings.Count(cout, "enabled\n") != 1 {
		t.Fatalf("the image's time configuration: %q", cout)
	}
	// ProtectClock=yes would deny adjtimex whatever the system call filter says (a separate filter for the clock calls), and the helper could then never
	// see that the clock is synchronised
	for _, unit := range []string{"osbc-apply.service", "osbc-license-publish.service"} {
		if out, err := ex(`systemctl show -p ProtectClock ` + unit); err != nil || strings.TrimSpace(out) != "ProtectClock=no" {
			t.Fatalf("%s must not protect the clock: %q %v", unit, out, err)
		}
	}
	if out, err := ex(`systemctl show -p ProcSubset osbc-apply.service`); err != nil || strings.TrimSpace(out) != "ProcSubset=all" {
		t.Fatalf("the helper that renders the configuration reads the uptime and the boot id from /proc for the clock guard: %q %v", out, err)
	}
	if err != nil || !strings.Contains(out, "state-private") || !strings.Contains(out, "fine-clock-says-nothing") {
		t.Fatalf("the publisher must make the guard's state privately and publish a fine clock: %v", err)
	}
	// plant a state whose mark is 60 days ahead of the container's clock (made with the same code, under a key of our own, then given to the container)
	dir := t.TempDir()
	g := &license.ClockGuard{Dir: dir, Synced: func() bool { return false }}
	if _, err := g.Observe(time.Now().Add(60 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"clock.key", "clock.state"} {
		if out, err := exec.CommandContext(ctx, "docker", "cp", filepath.Join(dir, f), name+":/var/lib/osbc-license/"+f).CombinedOutput(); err != nil { //nolint:gosec // constants
			t.Fatalf("%v %s", err, out)
		}
	}
	out, err = ex(`set -eu
chown root:root /var/lib/osbc-license/clock.key /var/lib/osbc-license/clock.state
chmod 0600 /var/lib/osbc-license/clock.key /var/lib/osbc-license/clock.state
systemctl start osbc-license-publish.service
cat /run/osbc-license/status.json; echo`)
	t.Logf("with a planted mark:\n%s", out)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if strings.Contains(out, `"mode":"rollback"`) {
		// the kernel of this Docker does not call the clock synchronised: a rollback, which keeps the features
		out, err = ex(`set -eu
systemctl enable --now osbc-license-clock-ack.path
runuser -u osbc -- sh -c 'umask 007; printf "{\"by\":\"alice\",\"at\":\"%s\"}\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /var/spool/osbc-license/ack-clock.json'
i=0; until grep -q '"acked_by":"alice"' /run/osbc-license/status.json; do i=$((i+1)); [ $i -le 30 ] || { journalctl -u osbc-license-publish --no-pager | tail -n 20; ls -l /var/spool/osbc-license; echo "not taken"; exit 1; }; sleep 1; done
test ! -e /var/spool/osbc-license/ack-clock.json && echo "request-taken"
grep -q '"mode":"ok"' /run/osbc-license/status.json && echo "clock-ok-after-ack"
journalctl -u osbc-license-publish --no-pager | grep -c "acknowledged by alice"`)
		t.Logf("acknowledged:\n%s", out)
		if err != nil || !strings.Contains(out, "request-taken") || !strings.Contains(out, "clock-ok-after-ack") {
			t.Fatalf("the path unit must start the publisher, which takes the request of the service's user: %v", err)
		}
		return
	}
	// a synchronised clock is trusted: the mark was ahead, and is brought back; the request of the service's user is still taken (and refused: there
	// is nothing to acknowledge), which shows that the path unit, the group and the spool directory work
	if strings.Contains(out, `"clock"`) {
		t.Fatalf("a synchronised clock behind the mark is a correction, not a rollback")
	}
	out, err = ex(`set -eu
systemctl enable --now osbc-license-clock-ack.path
runuser -u osbc -- sh -c 'umask 007; printf "{\"by\":\"alice\",\"at\":\"%s\"}\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /var/spool/osbc-license/ack-clock.json'
i=0; until journalctl -u osbc-license-publish --no-pager | grep -q "nothing to acknowledge"; do i=$((i+1)); [ $i -le 30 ] || { journalctl -u osbc-license-publish --no-pager | tail -n 20; ls -l /var/spool/osbc-license; echo "not taken"; exit 1; }; sleep 1; done
test ! -e /var/spool/osbc-license/ack-clock.json && echo "request-taken"`)
	t.Logf("a request with nothing to acknowledge:\n%s", out)
	if err != nil || !strings.Contains(out, "request-taken") {
		t.Fatalf("the path unit must start the publisher, which takes the request of the service's user: %v", err)
	}
	// the service's user cannot make systemd give up on the path units by writing requests as fast as it can (a start limit would leave the license file
	// unwatched and the acknowledgements stale)
	out, err = ex(`set -eu
for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
	runuser -u osbc -- sh -c 'umask 007; printf "{\"by\":\"alice\",\"at\":\"%s\"}\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /var/spool/osbc-license/t.$$ && mv /var/spool/osbc-license/t.$$ /var/spool/osbc-license/ack-clock.json'
	sleep 0.4
done
sleep 3
systemctl is-active osbc-license-clock-ack.path osbc-license-publish.path | tr '\n' ' '
systemctl show osbc-license-publish.service -p Result | tr '\n' ' '`)
	t.Logf("a burst of requests:\n%s", out)
	if err != nil || strings.Count(out, "active") < 2 || strings.Contains(out, "inactive") || strings.Contains(out, "failed") || strings.Contains(out, "start-limit") {
		t.Fatalf("the path units must stay active under a burst of requests: %v", err)
	}
	t.Log("the kernel of this Docker says the clock is synchronised: the mark was corrected (the rollback half is not run)")
}

// emulated says the image is built for another processor than the Docker
// host has.
func emulated(ctx context.Context, image string) bool {
	host, herr := exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Arch}}").Output()                   //nolint:gosec // constants
	built, ierr := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Architecture}}", image).Output() //nolint:gosec // constants
	return herr == nil && ierr == nil && strings.TrimSpace(string(host)) != strings.TrimSpace(string(built))
}
