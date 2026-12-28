// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// What osbc-render installs must be what the real Kamailio loads: run the command into a temporary root and
// mount its etc/kamailio where the generated kamailio.cfg expects it. Needs `make sbc-image`.
func TestInstalledFilesPassTheRealKamailioCheck(t *testing.T) {
	// Not t.TempDir(): a VM-backed Docker (Colima, Docker Desktop) shares only the home directory.
	root, err := os.MkdirTemp(".", "osbc-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if root, err = filepath.Abs(root); err != nil {
		t.Fatal(err)
	}
	cfg := `{
  "listen": {"address": "192.0.2.10", "udp_port": 5060, "tcp_port": 5060},
  "rtpengine": {"socket": "udp:127.0.0.1:22222", "media_addresses": ["127.0.0.1"]},
  "trunks": [{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp"},
             {"name": "pbx", "host": "pbx.example.com", "port": 5070, "transport": "tcp"}],
  "routes": [{"name": "us", "prefix": "1", "trunk": "carrier-a"}, {"name": "pbx", "prefix": "2", "trunk": "pbx"}],
  "security": {"allowed_sources": ["10.0.0.0/8", "198.51.100.7", "psap.example.org"]}
}`
	if code, _, errs := run1(t, "", "-config", cfgFile(t, cfg), "-root", root); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--network=none", "--cap-drop=ALL", "--read-only", //nolint:gosec // constants and a test temp dir
		"-v", filepath.Join(root, "etc/kamailio")+":/etc/kamailio:ro", testimage.SBC(),
		"kamailio", "-M", strconv.Itoa(config.CheckMemoryMB), "-c", "-f", "/etc/kamailio/kamailio.cfg").CombinedOutput()
	if err != nil {
		t.Fatalf("kamailio -c rejected the installed files: %v\n%s", err, out)
	}
	// A second run changes nothing, so a reload is not needed.
	if _, out, _ := run1(t, "", "-config", cfgFile(t, cfg), "-root", root); out != "no change\n" {
		t.Errorf("second run output %q, want no change", out)
	}
}

// The production path end to end, inside the SBC image: osbc-render installs into the real /etc as root,
// then Kamailio is started the way the packaged unit starts it (as the unprivileged kamailio user, never as
// root), and everything the generated files need at run time has to work for that user: the config and the
// egress script are readable, the control socket answers, the resolver script runs and stores addresses,
// and the user cannot rewrite its own configuration.
func TestDeployedConfigurationRunsAsTheServiceUser(t *testing.T) {
	dir, err := os.MkdirTemp(".", "osbc-deploy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.Abs(dir); err != nil {
		t.Fatal(err)
	}
	bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer bcancel()
	arch, err := exec.CommandContext(bctx, "docker", "run", "--rm", "--platform", "linux/amd64", testimage.SBC(), "uname", "-m").Output() //nolint:gosec // constants
	if err != nil {
		t.Fatal(err)
	}
	goarch := map[string]string{"aarch64": "arm64", "x86_64": "amd64"}[strings.TrimSpace(string(arch))]
	if goarch == "" {
		t.Fatalf("unknown image architecture %q", arch)
	}
	build := exec.CommandContext(bctx, "go", "build", "-o", dir, ".", "../osbc-dns") //nolint:gosec // constants
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building osbc-render for the image: %v\n%s", err, out)
	}
	cfg := `{
  "listen": {"address": "LISTENIP", "udp_port": 5060},
  "rtpengine": {"socket": "udp:127.0.0.1:22222", "media_addresses": ["127.0.0.1"]},
  "trunks": [{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp"}],
  "routes": [{"name": "us", "prefix": "1", "trunk": "carrier-a"}],
  "security": {"allowed_sources": ["psap.example.org"]}
}`
	if err := os.WriteFile(filepath.Join(dir, "osbc.json"), []byte(cfg), 0o644); err != nil { //nolint:gosec // read by a container
		t.Fatal(err)
	}
	script := `set -eu
printf '192.0.2.77 psap.example.org\n' >> /etc/hosts
ip=$(hostname -i | cut -d' ' -f1)
sed "s/LISTENIP/$ip/" /work/osbc.json > /tmp/osbc.json
install -m 0755 /work/osbc-dns /usr/sbin/osbc-dns
/work/osbc-render -config /tmp/osbc.json -root /
kamailio -c -f /etc/kamailio/kamailio.cfg 2>&1 | tail -n 2
# Start Kamailio as the unit does: its environment from /etc/sysconfig/kamailio, and exactly the ambient
# capabilities the unit file and its drop-ins grant (the last AmbientCapabilities= wins; empty means none).
SHM_MEMORY=64; PKG_MEMORY=8; . /etc/sysconfig/kamailio
caps=$(cat /usr/lib/systemd/system/kamailio.service /usr/lib/systemd/system/kamailio.service.d/*.conf 2>/dev/null | grep '^AmbientCapabilities=' | tail -n 1 | cut -d= -f2)
echo "unit-capabilities: [$caps]"
list=$(printf '%s' "$caps" | tr 'A-Z ' 'a-z\n' | sed 's/^cap_//' | sed 's/^/+/' | paste -sd, -)
# as_svc runs a command with the service's identity and capabilities: also the checks below, so that a
# capability the unit grants is seen to work against them.
as_svc() {
	if [ -n "$caps" ]; then
		setpriv --reuid=kamailio --regid=kamailio --clear-groups --inh-caps="$list" --ambient-caps="$list" "$@"
	else
		runuser -u kamailio -- "$@"
	fi
}
# the tables of the calls, as the unit makes them before every start
install -d -o kamailio -g kamailio -m 700 /run/osbc-calls
as_svc osbc-keepcalls restore
as_svc kamailio -P /run/kamailio/kamailio.pid -f /etc/kamailio/kamailio.cfg -m "$SHM_MEMORY" -M "$PKG_MEMORY"
i=0
until as_svc kamcmd htable.get dnstrusted 192.0.2.77 2>/dev/null | grep -q 'value: 1'; do
	i=$((i + 1)); [ "$i" -le 30 ] || { echo "the resolver never stored the address"; as_svc kamcmd htable.dump dnstrusted || true; exit 1; }
	sleep 1
done
echo "resolver-ok"
for d in /proc/[0-9]*; do read -r c < "$d/comm" 2>/dev/null || continue; [ "$c" = kamailio ] || continue
	awk '/^Uid:/ {print "uid", $2} /^Cap(Eff|Prm|Amb|Inh):/ {print $1, $2}' "$d/status"; done | sort -u
# Not even the unit's capability: nothing the service user does can change who owns a file.
if as_svc chown kamailio /etc/kamailio/kamailio.cfg 2>/dev/null; then echo "CHOWN: the service user took ownership of its configuration"; exit 1; fi
for p in /etc/kamailio /etc/kamailio/kamailio.cfg /etc/kamailio/routes.cfg /etc/kamailio/osbc-egress.js /etc/kamailio/osbc-dns.json /etc/sysconfig/kamailio /etc/sysconfig /etc/hosts; do
	if as_svc test -w "$p"; then echo "WRITABLE: $p"; exit 1; fi
done
if as_svc sh -c ': > /etc/kamailio/new-file' 2>/dev/null; then echo "WRITABLE: a new file can be created in /etc/kamailio"; exit 1; fi
echo "readonly-ok"
`
	if err := os.WriteFile(filepath.Join(dir, "run.sh"), []byte(script), 0o755); err != nil { //nolint:gosec // read by a container
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "-v", dir+":/work", testimage.SBC(), "sh", "/work/run.sh").CombinedOutput() //nolint:gosec // constants and a test temp dir
	if err != nil {
		t.Fatalf("deploy and start as the service user failed: %v\n%s", err, out)
	}
	t.Logf("container output:\n%s", out)
	for _, want := range []string{"resolver-ok", "readonly-ok", "unit-capabilities: []"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if !strings.Contains(string(out), "uid 998") && !regexp.MustCompile(`uid [1-9][0-9]*`).Match(out) {
		t.Errorf("no Kamailio process was seen running as an unprivileged user:\n%s", out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.HasPrefix(f[0], "Cap") && strings.TrimRight(f[1], "0") != "" {
			t.Errorf("a Kamailio process holds capabilities (%s): the service user could chown its configuration back:\n%s", l, out)
		}
	}
	if strings.Contains(string(out), "uid 0") {
		t.Errorf("a Kamailio process runs as root:\n%s", out)
	}
}

// The same deployment under real systemd (the emulation above only models the unit's capabilities): boot the
// image with systemd as PID 1, install with osbc-render, start the packaged kamailio.service with the image's
// drop-in, and check what systemd actually applied and what the sandboxed service can do.
func TestTheHardenedServiceRunsUnderSystemd(t *testing.T) {
	dir, err := os.MkdirTemp(".", "osbc-systemd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.Abs(dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	sh := func(name string, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // constants and test temp dirs
		return string(out), err
	}
	arch, err := sh("docker", "run", "--rm", "--platform", "linux/amd64", testimage.SBC(), "uname", "-m")
	if err != nil {
		t.Fatal(arch)
	}
	// a warning about the platform of the image may stand before it
	words := strings.Fields(arch)
	goarch := map[string]string{"aarch64": "arm64", "x86_64": "amd64"}[words[len(words)-1]]
	if goarch == "" {
		t.Fatalf("unknown image architecture %q", arch)
	}
	build := exec.CommandContext(ctx, "go", "build", "-o", dir, ".", "../osbc-dns") //nolint:gosec // constants
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building osbc-render and osbc-dns: %v\n%s", err, out)
	}
	cfg := `{
  "listen": {"address": "LISTENIP", "udp_port": 5060},
  "rtpengine": {"socket": "udp:127.0.0.1:22222", "media_addresses": ["127.0.0.1"]},
  "trunks": [{"name": "carrier-a", "host": "203.0.113.5", "port": 5060, "transport": "udp"}],
  "routes": [{"name": "us", "prefix": "1", "trunk": "carrier-a"}],
  "security": {"allowed_sources": ["psap.example.org"]}
}`
	if err := os.WriteFile(filepath.Join(dir, "osbc.json"), []byte(cfg), 0o644); err != nil { //nolint:gosec // read by a container
		t.Fatal(err)
	}
	// the drop-in and the directories of this tree, not those the image was built with
	sbcDir, err := filepath.Abs("../../packaging/sbc")
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("osbc-systemd-%d", time.Now().UnixNano())
	if out, err := sh("docker", "run", "-d", "--rm", "--name", name, "--privileged", "--cgroupns=host", "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", "/dev/null:/etc/systemd/system/systemd-sysctl.service", "-v", dir+":/work",
		"-v", sbcDir+"/osbc-hardening.conf:/usr/lib/systemd/system/kamailio.service.d/osbc-hardening.conf:ro", "-v", sbcDir+"/osbc-tmpfiles.conf:/usr/lib/tmpfiles.d/osbc.conf:ro", testimage.SBC(), "/sbin/init"); err != nil {
		testimage.Missing(t, "this Docker cannot run systemd in a container: %v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = exec.Command("docker", "rm", "-f", name).CombinedOutput() }) //nolint:gosec,noctx // cleanup must run after the context ended
	ex := func(script string) (string, error) { return sh("docker", "exec", name, "sh", "-c", script) }

	if out, err := ex(`i=0; until systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do i=$((i+1)); [ $i -le 60 ] || { systemctl is-system-running; exit 1; }; sleep 1; done`); err != nil {
		testimage.Missing(t, "systemd did not come up in the container: %v\n%s", err, out)
	}
	out, err := ex(`set -eu
printf '192.0.2.77 psap.example.org\n' >> /etc/hosts
ip=$(hostname -i | cut -d' ' -f1)
sed "s/LISTENIP/$ip/" /work/osbc.json > /tmp/osbc.json
install -m 0755 /work/osbc-dns /usr/sbin/osbc-dns
/work/osbc-render -config /tmp/osbc.json -root /
systemctl start kamailio
i=0
until runuser -u kamailio -- kamcmd htable.get dnstrusted 192.0.2.77 2>/dev/null | grep -q 'value: 1'; do
	i=$((i + 1)); [ "$i" -le 30 ] || { systemctl status kamailio --no-pager | tail -n 15; echo "the resolver never stored the address"; exit 1; }
	sleep 1
done
echo "resolver-ok"
systemctl show kamailio -p ActiveState -p User -p AmbientCapabilities -p CapabilityBoundingSet -p NoNewPrivileges -p ProtectSystem -p PrivateTmp
pid=$(systemctl show kamailio -p MainPID --value)
uid=$(id -u kamailio)
for d in /proc/[0-9]*; do [ "$(awk '/^Uid:/ {print $2}' "$d/status" 2>/dev/null)" = "$uid" ] || continue; p=${d#/proc/}; awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ {print $1, $2} /^NoNewPrivs:/ {print $1, $2}' "$d/status"; done | sort -u
if nsenter -t "$pid" -m -- sh -c ': > /etc/kamailio/new-file' 2>/dev/null; then echo "WRITABLE: /etc/kamailio inside the service's namespace"; exit 1; fi
if nsenter -t "$pid" -m -- sh -c 'echo x >> /etc/kamailio/kamailio.cfg' 2>/dev/null; then echo "WRITABLE: kamailio.cfg inside the service's namespace"; exit 1; fi
nsenter -t "$pid" -m -- sh -c ': > /run/kamailio/probe' && echo "run-dir-writable"
i=0
until grep -q '"psap.example.org".*"ip":"192.0.2.77"' /var/lib/osbc-dns/addresses.json; do
	i=$((i + 1)); [ "$i" -le 10 ] || { ls -la /var/lib/osbc-dns; echo "the resolver did not keep the address"; exit 1; }
	sleep 1
done
stat -c 'dns-file %U %a' /var/lib/osbc-dns
echo "sandbox-ok"
# The folder of the calls: made by the unit, for the service alone, and still there after a stop. The copy runs beside it.
stat -c 'calls-folder %a %U:%G' /run/osbc-calls
[ "$(stat -f -c %T /run/osbc-calls)" = tmpfs ] || echo "NOT IN MEMORY: /run/osbc-calls"
systemctl start osbc-keepcalls
i=0; until [ -e /run/osbc-calls/copy ] && [ -e /run/kamailio/osbc-calls-now.json ]; do i=$((i+1)); [ $i -le 20 ] || { journalctl -u osbc-keepcalls --no-pager | tail; exit 1; }; sleep 1; done
s=$(date +%s); systemctl restart kamailio; echo "restart took $(($(date +%s) - s)) s"
systemctl is-active kamailio osbc-keepcalls
journalctl -u kamailio --no-pager | grep -F 'no call is being set up; 0 calls are up' | tail -n 1
[ -e /run/osbc-calls/loading ] && echo "NOT CONFIRMED"
systemctl kill -s KILL --kill-whom=all kamailio
i=0; until systemctl is-active --quiet kamailio && kamcmd dlg.stats_active >/dev/null 2>&1; do i=$((i+1)); [ $i -le 60 ] || { systemctl status kamailio --no-pager | tail; exit 1; }; sleep 1; done
echo "up again after a kill"
find /run/osbc-calls ! -user kamailio -o -perm /077 | sed 's/^/OPEN: /'
`)
	t.Logf("output:\n%s", out)
	if err != nil {
		t.Fatalf("deploy and start under systemd failed: %v", err)
	}
	for _, want := range []string{"resolver-ok", "ActiveState=active", "User=kamailio", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "AmbientCapabilities=\n", "run-dir-writable", "dns-file kamailio 750", "sandbox-ok", "calls-folder 700 kamailio:kamailio", "no call is being set up; 0 calls are up", "up again after a kill", "NoNewPrivs: 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"NOT IN MEMORY", "NOT CONFIRMED", "OPEN: "} {
		if strings.Contains(out, bad) {
			t.Errorf("found %q", bad)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.HasPrefix(f[0], "Cap") && strings.TrimRight(f[1], "0") != "" {
			t.Errorf("a Kamailio process holds capabilities under systemd (%s)", l)
		}
	}
}
