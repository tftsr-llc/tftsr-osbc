// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package hostnet

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// netLab is a privileged container with a real NetworkManager and four NICs (veth pairs: NetworkManager treats them as ethernet).
type netLab struct {
	t    *testing.T
	name string
	dir  string
}

func dockerRun(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	return strings.TrimSpace(string(out)), err
}

func newNetLab(t *testing.T) *netLab {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(".", "hostnet-run-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, _ = filepath.Abs(dir)
	_ = os.Chmod(dir, 0o755)                                                                                                       //nolint:gosec // a directory a container reads
	build := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(dir, "hostnetlab"), "./test/hostnetlab") //nolint:gosec // a test
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building hostnetlab: %v\n%s", err, out)
	}
	// the image has dbus-broker, which needs systemd; the classic daemon runs without it
	b := exec.CommandContext(context.Background(), "docker", "build", "-q", "--platform", "linux/amd64", "-") //nolint:gosec // a test
	b.Stdin = strings.NewReader("FROM " + testimage.Need(t) + "\nRUN dnf -y install dbus-daemon && dnf clean all\n")
	var why strings.Builder
	b.Stderr = &why
	id, err := b.Output() // by its id: another run may give a name to an image of its own at any time
	if err != nil {
		testimage.Missing(t, "no lab image: %v %s", err, why.String())
	}
	l := &netLab{t: t, name: fmt.Sprintf("osbc-hostnet-%d", time.Now().UnixNano()%1e9), dir: dir}
	if out, err := dockerRun(120*time.Second, "run", "-d", "--rm", "--privileged", "--name", l.name, "-v", dir+":/work", "--platform", "linux/amd64", strings.TrimSpace(string(id)), "sleep", "1200"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := dockerRun(30*time.Second, "exec", l.name, "sh", "-c", "tail -n 60 /tmp/nm.log")
			t.Logf("NetworkManager log:\n%s", out)
		}
		_, _ = dockerRun(30*time.Second, "rm", "-f", l.name)
	})
	l.sh(`set -e
dbus-uuidgen --ensure; mkdir -p /run/dbus; dbus-daemon --system --fork
mkdir -p /etc/NetworkManager/conf.d /run/udev/data
printf '[main]\nplugins=keyfile\nno-auto-default=*\n[keyfile]\nunmanaged-devices=interface-name:eth0;interface-name:lo\n' > /etc/NetworkManager/conf.d/99-lab.conf
for n in eno1 eno2 eno3 eno4; do ip link add $n type veth peer name p$n; ip link set p$n up; ip link set $n up; echo "I:1" > /run/udev/data/n$(cat /sys/class/net/$n/ifindex); done
nohup NetworkManager --no-daemon > /tmp/nm.log 2>&1 &
# a container has no udev: NetworkManager takes a NIC for unmanaged unless udev says it is initialised, which the record in /run/udev/data does
ok=; for i in $(seq 1 60); do nmcli -t general status >/dev/null 2>&1 && ok=1 && break; sleep 1; done
[ -n "$ok" ] || { echo NetworkManager did not come up; exit 1; }
true`)
	return l
}

func (l *netLab) sh(script string) string {
	l.t.Helper()
	out, err := dockerRun(180*time.Second, "exec", l.name, "sh", "-c", script)
	if err != nil {
		l.t.Fatalf("%v\n%s", err, out)
	}
	return out
}

func (l *netLab) try(script string) (string, error) {
	return dockerRun(180*time.Second, "exec", l.name, "sh", "-c", script)
}

func (l *netLab) tool(args ...string) (string, error) {
	return l.try("/work/hostnetlab " + strings.Join(args, " "))
}

func (l *netLab) model(name string, links []config.Interface) string {
	l.t.Helper()
	b, _ := json.Marshal(links)
	if err := os.WriteFile(filepath.Join(l.dir, name), b, 0o644); err != nil { //nolint:gosec // read by a container
		l.t.Fatal(err)
	}
	return "/work/" + name
}

func labModel(mgmt string) []config.Interface {
	return []config.Interface{
		{Name: "eno1", Kind: "ethernet"}, {Name: "eno2", Kind: "ethernet"},
		{Name: "bond0", Kind: "bond", Members: []string{"eno1", "eno2"}, BondMode: "802.3ad", Role: "management", Addresses: []string{mgmt + "/24"}, Gateway: "10.77.0.1", AllowedSources: []string{"10.77.0.0/24"}},
		{Name: "eno3", Kind: "ethernet"},
		{Name: "eno3.100", Kind: "vlan", Parent: "eno3", VLANID: 100, Role: "service", Addresses: []string{"192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64"},
			Gateway: "192.0.2.1", DefaultRoute: true, MTU: 1400},
		{Name: "eno4", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
}

// ready waits until a command's output has a string (NetworkManager brings the links up in its own time).
func (l *netLab) ready(script, want string) string {
	l.t.Helper()
	var out string
	for i := 0; i < 40; i++ {
		out, _ = l.try(script)
		if strings.Contains(out, want) {
			return out
		}
		time.Sleep(time.Second)
	}
	l.t.Fatalf("%q never appeared in the output of %s:\n%s", want, script, out)
	return ""
}

func TestTheModelBecomesTheHostsNetworkInRealNetworkManager(t *testing.T) {
	l := newNetLab(t)
	// a connection of the administrator with our prefix: never touched
	l.sh(`printf '[connection]\nid=osbc-handmade\nuuid=22222222-2222-2222-2222-222222222222\ntype=ethernet\ninterface-name=none0\n' > /etc/NetworkManager/system-connections/osbc-handmade.nmconnection; chmod 600 /etc/NetworkManager/system-connections/osbc-handmade.nmconnection`)

	// a bond member with no carrier (the cable is out) is what a bond is for: it must not fail the change
	l.sh("ip link set peno2 down")
	out, err := l.tool("apply", l.model("m1.json", labModel("10.77.0.5")), "aaaaaaaaaaaaaaaa")
	if err != nil || !strings.Contains(out, "pending:aaaaaaaaaaaaaaaa") {
		t.Fatalf("%v\n%s", err, out)
	}
	l.ready("ip -o addr show dev bond0; ip -o addr show dev eno3.100; ip -o addr show dev eno4", "172.16.0.1/30")
	addr := l.sh("ip -o addr show dev bond0; ip -o addr show dev eno3.100; ip -o addr show dev eno4")
	for _, want := range []string{"10.77.0.5/24", "192.0.2.10/24", "192.0.2.11/24", "2001:db8::11/64", "172.16.0.1/30"} {
		if !strings.Contains(addr, want) {
			t.Errorf("no %s in\n%s", want, addr)
		}
	}
	if bond := l.sh("cat /proc/net/bonding/bond0"); !strings.Contains(bond, "802.3ad") || !strings.Contains(bond, "eno1") || !strings.Contains(bond, "eno2") {
		t.Errorf("the bond:\n%s", bond)
	}
	if vl := l.sh("ip -d link show eno3.100"); !strings.Contains(vl, "vlan") || !strings.Contains(vl, "id 100") || !strings.Contains(vl, "mtu 1400") {
		t.Errorf("the vlan:\n%s", vl)
	}
	// the default route is the service link's alone, and the HA link has no IPv6 at all (a router advertisement cannot give it one)
	routes := l.sh("ip route show default; ip -6 route show default; true")
	if !strings.Contains(routes, "dev eno3.100") || strings.Contains(routes, "dev bond0") || strings.Contains(routes, "dev eno4") {
		t.Errorf("default routes:\n%s", routes)
	}
	if v6 := l.sh("ip -6 addr show dev eno4; true"); strings.Contains(v6, "inet6") {
		t.Errorf("the HA link has IPv6:\n%s", v6)
	}
	if hand := l.sh("cat /etc/NetworkManager/system-connections/osbc-handmade.nmconnection"); !strings.Contains(hand, "2222-2222") {
		t.Error("the administrator's connection was changed")
	}
	if mode := l.sh("stat -c %a /etc/NetworkManager/system-connections/osbc-bond0.nmconnection"); mode != "600" {
		t.Errorf("mode %s", mode)
	}
	if out, err := l.tool("confirm", "aaaaaaaaaaaaaaaa"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := l.sh("ls /var/lib/osbc-hostnet"); strings.Contains(got, "pending.json") {
		t.Error("the marker stays after the confirmation")
	}
}

func TestAChangeNobodyConfirmsIsRevertedByTheTimerAndByTheBootUnit(t *testing.T) {
	l := newNetLab(t)
	if out, err := l.tool("apply", l.model("m1.json", labModel("10.77.0.5")), "aaaaaaaaaaaaaaaa"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.ready("ip -o addr show dev bond0", "10.77.0.5/24")
	if out, err := l.tool("confirm", "aaaaaaaaaaaaaaaa"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// a change that cuts the management address, and nobody confirms: the timer (played here by the revert it runs) puts the old address back
	if out, err := l.tool("apply", l.model("m2.json", labModel("10.77.0.99")), "bbbbbbbbbbbbbbbb"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.ready("ip -o addr show dev bond0", "10.77.0.99/24")
	if cmds := l.sh("cat /tmp/hostnetlab.cmds"); !strings.Contains(cmds, "systemd-run --on-active=3900s --unit=osbc-hostnet-revert --collect") || !strings.Contains(cmds, "/usr/sbin/osbc-apply hostnet-revert") {
		t.Errorf("the timer was not armed as the unit expects:\n%s", cmds)
	}
	if out, err := l.tool("revert"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out := l.ready("ip -o addr show dev bond0", "10.77.0.5/24")
	if strings.Contains(out, "10.77.0.99") {
		t.Errorf("the changed address stays:\n%s", out)
	}

	// the same after a reboot inside the window: NetworkManager is stopped, the boot unit's revert puts the files back without talking to it, and
	// NetworkManager reads them when it starts again
	if out, err := l.tool("apply", l.model("m2.json", labModel("10.77.0.99")), "cccccccccccccccc"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.sh(`pkill NetworkManager; sleep 2; true`)
	if out, err := l.tool("revert", "-boot"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := l.sh("ls /var/lib/osbc-hostnet"); strings.Contains(got, "pending.json") {
		t.Error("the marker stays after the boot revert")
	}
	l.sh(`nohup NetworkManager --no-daemon > /tmp/nm2.log 2>&1 &
for i in $(seq 1 30); do nmcli -t general status >/dev/null 2>&1 && break; sleep 1; done
true`)
	l.ready("ip -o addr show dev bond0", "10.77.0.5/24")
}

func TestAModelNetworkManagerCannotActivateIsUndoneAtOnce(t *testing.T) {
	l := newNetLab(t)
	if out, err := l.tool("apply", l.model("m1.json", labModel("10.77.0.5")), "aaaaaaaaaaaaaaaa"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.ready("ip -o addr show dev bond0", "10.77.0.5/24")
	_, _ = l.tool("confirm", "aaaaaaaaaaaaaaaa")
	// a bond over a NIC the host does not have: the activation fails and the address of the bond must still be the old one
	bad := labModel("10.77.0.88")
	bad[2].Members = []string{"eno1", "eno9"}
	bad = append(bad, config.Interface{Name: "eno9", Kind: "ethernet"})
	out, err := l.tool("apply", l.model("bad.json", bad), "dddddddddddddddd")
	if err == nil {
		t.Fatalf("a model the host cannot take was accepted:\n%s", out)
	}
	if got := l.sh("ls /var/lib/osbc-hostnet"); strings.Contains(got, "pending.json") {
		t.Errorf("a marker stays for a change that was undone:\n%s\nthe error of the apply: %s", got, out)
	}
	l.ready("ip -o addr show dev bond0", "10.77.0.5/24")
	if now := l.sh("ip -o addr show dev bond0"); strings.Contains(now, "10.77.0.88") {
		t.Errorf("the failed change stays:\n%s", now)
	}
}

// A link that is not the default route routes what the SBC sends from its addresses by a table of its own: the host has one default route, and the
// carrier on the second service link is called and answered through that link's gateway.
func TestALinkThatIsNotTheDefaultRouteRoutesByItsOwnTable(t *testing.T) {
	l := newNetLab(t)
	model := []config.Interface{
		{Name: "eno1", Kind: "ethernet", Role: "management", Addresses: []string{"10.77.0.5/24"}, Gateway: "10.77.0.1", AllowedSources: []string{"10.77.0.0/24"}},
		{Name: "eno2", Kind: "ethernet", Role: "service", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
		{Name: "eno3", Kind: "ethernet", Role: "service", Addresses: []string{"198.51.100.10/24"}, Gateway: "198.51.100.1"},
		{Name: "eno4", Kind: "ethernet", Role: "ha", Addresses: []string{"172.16.0.1/30"}},
	}
	if out, err := l.tool("apply", l.model("route.json", model), "eeeeeeeeeeeeeeee"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.ready("ip -o addr show dev eno3", "198.51.100.10/24")
	rules := l.ready("ip rule show", "198.51.100.10")
	tabOf := func(src string) string {
		m := regexp.MustCompile(`from ` + regexp.QuoteMeta(src) + ` lookup (\d+)`).FindStringSubmatch(rules)
		if m == nil {
			t.Fatalf("no rule for %s in\n%s", src, rules)
		}
		return m[1]
	}
	t0, t1 := tabOf("10.77.0.5"), tabOf("198.51.100.10")
	if t0 == t1 {
		t.Errorf("one table for two links: %s", t0)
	}
	if tab := l.sh("ip route show table " + t0 + "; ip route show table " + t1); !strings.Contains(tab, "default via 10.77.0.1 dev eno1") || !strings.Contains(tab, "default via 198.51.100.1 dev eno3") ||
		!strings.Contains(tab, "198.51.100.0/24 dev eno3") || !strings.Contains(tab, "10.77.0.0/24 dev eno1") {
		t.Errorf("the tables hold the default route and the connected route of the link:\n%s", tab)
	}
	// what is sent from the second service link's address goes by its gateway, and what is for a neighbour on its network goes straight to it
	if got := l.sh("ip route get 203.0.113.5 from 198.51.100.10"); !strings.Contains(got, "via 198.51.100.1 dev eno3") {
		t.Errorf("from the address of the second service link: %s", got)
	}
	if got := l.sh("ip route get 198.51.100.50 from 198.51.100.10"); strings.Contains(got, "via") || !strings.Contains(got, "dev eno3") {
		t.Errorf("a neighbour on the link's network is reached through the gateway: %s", got)
	}
	if got := l.sh("ip route get 10.77.0.9 from 10.77.0.5"); strings.Contains(got, "via") || !strings.Contains(got, "dev eno1") {
		t.Errorf("an operator on the management network is answered through the gateway: %s", got)
	}
	if got := l.sh("ip route get 203.0.113.5 from 10.77.0.5"); !strings.Contains(got, "via 10.77.0.1 dev eno1") {
		t.Errorf("from the management address: %s", got)
	}
	// the network of the second link is reached from anywhere (the connected route stays in the main table)
	if got := l.sh("ip route get 198.51.100.77"); !strings.Contains(got, "dev eno3") {
		t.Errorf("the network of the second link: %s", got)
	}
	// the host has one default route of ours, the service link's (the container's own, through eth0, is the lab's)
	if got := l.sh("ip route show default | grep -v eth0; true"); strings.Count(got, "default") != 1 || !strings.Contains(got, "via 192.0.2.1 dev eno2") {
		t.Errorf("default routes:\n%s", got)
	}
	// the revert takes the rules away with the keyfiles
	if out, err := l.tool("revert"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.ready("ip rule show", "from all lookup main")
	if after := l.sh("ip rule show"); strings.Contains(after, "198.51.100.10") {
		t.Errorf("the rules of the reverted change stay:\n%s", after)
	}
	if left := l.sh("ip route show table " + t0 + "; ip route show table " + t1 + "; true"); strings.TrimSpace(left) != "" {
		t.Errorf("the tables of the reverted change are not empty:\n%s", left)
	}
}
