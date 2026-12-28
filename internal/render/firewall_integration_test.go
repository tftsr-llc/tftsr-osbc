// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// fwLab is an SBC container on three networks (management, service, HA) with a client container on each, so that the rules of the network
// interface roles are seen from outside: what a scanner on each link finds open.
type fwLab struct {
	t       *testing.T
	dir     string
	sbc     string
	nets    map[string]string // role -> docker network
	devices map[string]string // role -> the device name in the SBC container
}

func (l *fwLab) docker(args ...string) string {
	l.t.Helper()
	out, err := run(120*time.Second, "", nil, "docker", args...)
	if err != nil {
		l.t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

func (l *fwLab) tryDocker(args ...string) (string, error) {
	out, err := run(120*time.Second, "", nil, "docker", args...)
	return strings.TrimSpace(out), err
}

func newFirewallLab(t *testing.T) *fwLab {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	l := &fwLab{t: t, dir: mkFixtureDir(t, "firewall-run-"), nets: map[string]string{}, devices: map[string]string{}}
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(l.dir, "netprobe"), "./test/netprobe"); err != nil {
		t.Fatalf("building netprobe: %v\n%s", err, out)
	}
	// a client image with the route tool (the SBC image has none: it has no use for one)
	build := "FROM rockylinux:9\nRUN dnf -y install iproute && dnf clean all\n"
	if out, err := runStdin(300*time.Second, build, "docker", "build", "-q", "-t", "osbc-fwtest:test", "-"); err != nil {
		t.Skipf("no client image: %v %s", err, out)
	}
	suffix := fmt.Sprint(time.Now().UnixNano() % 1e9)
	subnets := map[string]string{"mgmt": "10.213.1.0/24", "svc": "10.213.2.0/24", "ha": "10.213.3.0/24"}
	for role, subnet := range subnets {
		name := "osbcfw-" + role + "-" + suffix
		l.docker("network", "create", "--subnet", subnet, name)
		l.nets[role] = name
		t.Cleanup(func() { _, _ = run(30*time.Second, "", nil, "docker", "network", "rm", name) })
	}
	l.sbc = "osbcfw-sbc-" + suffix
	l.docker("run", "-d", "--rm", "--name", l.sbc, "--cap-add", "NET_ADMIN", "--network", l.nets["mgmt"], "--ip", "10.213.1.5", "-v", l.dir+":/work", testimage.SBC(), "sleep", "900")
	t.Cleanup(func() { _, _ = run(30*time.Second, "", nil, "docker", "rm", "-f", l.sbc) })
	l.docker("network", "connect", "--ip", "10.213.2.10", l.nets["svc"], l.sbc)
	l.docker("network", "connect", "--ip", "10.213.3.10", l.nets["ha"], l.sbc)
	if out, err := l.tryDocker("exec", l.sbc, "sh", "-c", "command -v nft"); err != nil {
		t.Fatalf("the image has no nft (rebuild it with make sbc-image): %v %s", err, out)
	}
	// the device of each network, found by hardware address
	macs := l.docker("exec", l.sbc, "sh", "-c", `for f in /sys/class/net/*; do echo "$(basename $f) $(cat $f/address)"; done`)
	for role, n := range l.nets {
		mac := l.docker("inspect", "-f", `{{(index .NetworkSettings.Networks "`+n+`").MacAddress}}`, l.sbc)
		for _, line := range strings.Split(macs, "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[1] == mac {
				l.devices[role] = f[0]
			}
		}
		if l.devices[role] == "" {
			t.Fatalf("no device with the address %s of the %s network in:\n%s", mac, role, macs)
		}
	}
	return l
}

func runStdin(timeout time.Duration, stdin, name string, args ...string) (string, error) {
	return run(timeout, "", nil, "sh", "-c", "printf '%s' \"$0\" | "+name+" "+strings.Join(args, " "), stdin)
}

// client starts a container on a link of the lab that stays up.
func (l *fwLab) client(role, ip string) string {
	name := fmt.Sprintf("%s-c%s", l.sbc, strings.ReplaceAll(ip, ".", "-"))
	l.docker("run", "-d", "--rm", "--name", name, "--cap-add", "NET_ADMIN", "--network", l.nets[role], "--ip", ip, "-v", l.dir+":/work", "osbc-fwtest:test", "sleep", "900")
	l.t.Cleanup(func() { _, _ = run(30*time.Second, "", nil, "docker", "rm", "-f", name) })
	return name
}

// scan probes addr from a container and returns the state of each "proto:port".
func (l *fwLab) scan(from, addr string, ports ...string) map[string]string {
	l.t.Helper()
	args := append([]string{"exec", from, "/work/netprobe", "probe", addr}, ports...)
	out := l.docker(args...)
	res := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 {
			res[f[1]] = f[2]
		}
	}
	if len(res) != len(ports) {
		l.t.Fatalf("the scan of %s from %s: %q", addr, from, out)
	}
	return res
}

func (l *fwLab) want(from, addr string, open map[string]bool, ports ...string) {
	l.t.Helper()
	got := l.scan(from, addr, ports...)
	for _, p := range ports {
		w := "filtered"
		if open[p] {
			w = "open"
		}
		if got[p] != w {
			l.t.Errorf("from %s to %s %s is %s, want %s", from, addr, p, got[p], w)
		}
	}
}

// The scan: with the rules loaded each link shows only its role's ports (and only on the addresses the role names, whichever link a packet takes to
// get there), a source the management link does not allow sees nothing, and what the SBC starts itself still gets its answers.
func TestEachLinkOfAMultiLinkHostShowsOnlyItsRolesPorts(t *testing.T) {
	l := newFirewallLab(t)
	mgmtOK, mgmtBad, svc, ha := l.client("mgmt", "10.213.1.20"), l.client("mgmt", "10.213.1.30"), l.client("svc", "10.213.2.20"), l.client("ha", "10.213.3.20")
	// the service client reaches the management address through the SBC's service link: the case of a host that accepts a packet for any of its
	// addresses on any link
	l.docker("exec", svc, "ip", "route", "add", "10.213.1.5/32", "via", "10.213.2.10")

	// the same ports listen on every address of the SBC, and a client listens for what the SBC starts
	probed := []string{"tcp:22", "tcp:8443", "tcp:5060", "udp:5060", "tcp:9999", "udp:16384", "udp:24000", "udp:65535", "udp:16383"}
	l.docker(append([]string{"exec", "-d", l.sbc, "/work/netprobe", "listen"}, probed...)...)
	l.docker("exec", "-d", mgmtOK, "/work/netprobe", "listen", "tcp:7000")
	time.Sleep(time.Second) // the listeners bind in the background

	all := map[string]bool{}
	for _, p := range probed {
		all[p] = true
	}
	// control: without rules every port answers, so a filtered port below is the rules and not a listener that is missing
	l.want(svc, "10.213.2.10", all, probed...)
	l.want(mgmtBad, "10.213.1.5", all, probed...)

	c := nicConfig()
	c.Listen.Address = "10.213.2.10"
	c.Listen.TCPPort = 5060
	c.RTPEngine.MediaAddresses = []string{"10.213.2.10"}
	c.Interfaces = []config.Interface{
		{Name: l.devices["mgmt"], Kind: "ethernet", Role: "management", Addresses: []string{"10.213.1.5/24"}, AllowedSources: []string{"10.213.1.20"}},
		{Name: l.devices["svc"], Kind: "ethernet", Role: "service", Addresses: []string{"10.213.2.10/24"}, Gateway: "10.213.2.1", DefaultRoute: true},
		{Name: l.devices["ha"], Kind: "ethernet", Role: "ha", Addresses: []string{"10.213.3.10/24"}},
	}
	files, err := Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, "osbc.nft"), []byte(files["osbc.nft"]), 0o644); err != nil { //nolint:gosec // a test file read by a container
		t.Fatal(err)
	}
	// the unit that owns the rules is well formed (systemd reads it)
	if out, err := l.tryDocker("exec", l.sbc, "systemd-analyze", "verify", "/usr/lib/systemd/system/osbc-firewall.service"); err != nil || strings.Contains(out, "osbc-firewall") {
		t.Errorf("osbc-firewall.service: %v\n%s", err, out)
	}
	l.docker("exec", l.sbc, "nft", "-c", "-f", "/work/osbc.nft")
	l.docker("exec", l.sbc, "nft", "-f", "/work/osbc.nft")

	// management: the API and SSH, from the allowed source only
	l.want(mgmtOK, "10.213.1.5", map[string]bool{"tcp:22": true, "tcp:8443": true}, probed...)
	l.want(mgmtBad, "10.213.1.5", nil, probed...)
	// service: the SIP ports and the relay's range on the service address, nothing else
	l.want(svc, "10.213.2.10", map[string]bool{"tcp:5060": true, "udp:5060": true, "udp:16384": true, "udp:24000": true, "udp:65535": true}, probed...)
	// the management address reached through the service link answers nothing
	l.want(svc, "10.213.1.5", nil, probed...)
	// the HA link shows nothing
	l.want(ha, "10.213.3.10", nil, probed...)
	// a connection the SBC starts gets its answer (the rules let the replies in), and the rules do not hold back what it sends
	if got := strings.TrimSpace(l.docker("exec", l.sbc, "/work/netprobe", "probe", "10.213.1.20", "tcp:7000")); got != "10.213.1.20 tcp:7000 open" {
		t.Errorf("a connection the SBC made: %q", got)
	}
	// ping is answered on every link
	for _, p := range []struct{ from, to string }{{mgmtOK, "10.213.1.5"}, {svc, "10.213.2.10"}, {ha, "10.213.3.10"}} {
		if out, err := l.tryDocker("exec", p.from, "ping", "-c", "1", "-W", "2", p.to); err != nil {
			t.Errorf("ping %s: %v %s", p.to, err, out)
		}
	}

	// mutation: take the table away and the scan sees everything again, so the matrix above is the rules' doing
	l.docker("exec", l.sbc, "nft", "delete", "table", "inet", FirewallTable)
	l.want(svc, "10.213.2.10", all, probed...)

	// the rules of a model with IPv6 are checked by nft too (the networks above are IPv4: this proves the syntax, not a scan)
	c6 := nicConfig()
	c6.Interfaces[2].Addresses = []string{"10.0.0.5/24", "2001:db8:1::5/64"}
	c6.Interfaces[2].AllowedSources = []string{"10.0.0.0/24", "2001:db8:1::/48"}
	c6.Interfaces[2].Name = l.devices["mgmt"]
	c6.Interfaces[4].Name, c6.Interfaces[5].Name = l.devices["svc"], l.devices["ha"]
	files6, err := Kamailio(c6)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, "osbc6.nft"), []byte(files6["osbc.nft"]), 0o644); err != nil { //nolint:gosec // a test file read by a container
		t.Fatal(err)
	}
	l.docker("exec", l.sbc, "nft", "-c", "-f", "/work/osbc6.nft")
}

// The same rules loaded twice, and then with a different model, replace the table and keep one copy of it (the file deletes it first).
func TestLoadingTheRulesAgainReplacesTheTable(t *testing.T) {
	l := newFirewallLab(t)
	c := nicConfig()
	c.Listen.Address = "10.213.2.10"
	c.RTPEngine.MediaAddresses = []string{"10.213.2.10"}
	c.Interfaces = []config.Interface{
		{Name: l.devices["mgmt"], Kind: "ethernet", Role: "management", Addresses: []string{"10.213.1.5/24"}, AllowedSources: []string{"10.213.1.20"}},
		{Name: l.devices["svc"], Kind: "ethernet", Role: "service", Addresses: []string{"10.213.2.10/24"}, Gateway: "10.213.2.1", DefaultRoute: true},
	}
	files, err := Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, "osbc.nft"), []byte(files["osbc.nft"]), 0o644); err != nil { //nolint:gosec // a test file read by a container
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		l.docker("exec", l.sbc, "nft", "-f", "/work/osbc.nft")
	}
	if out := l.docker("exec", l.sbc, "nft", "list", "tables"); strings.Count(out, "table inet osbc") != 1 {
		t.Errorf("tables: %s", out)
	}
	// a table of the host's own is not ours to touch
	l.docker("exec", l.sbc, "nft", "add", "table", "inet", "hosts-own")
	l.docker("exec", l.sbc, "nft", "-f", "/work/osbc.nft")
	if out := l.docker("exec", l.sbc, "nft", "list", "tables"); !strings.Contains(out, "hosts-own") {
		t.Errorf("our rules removed another table: %s", out)
	}
}

// With the networks of everybody known, the media ports answer them and nobody else; the SIP ports are as they were.
func TestTheMediaPortsAnswerTheKnownNetworksOnly(t *testing.T) {
	l := newFirewallLab(t)
	known, stranger := l.client("svc", "10.213.2.20"), l.client("svc", "10.213.2.30")
	probed := []string{"udp:5060", "udp:16384", "udp:24001", "udp:65535"}
	l.docker(append([]string{"exec", "-d", l.sbc, "/work/netprobe", "listen"}, probed...)...)
	time.Sleep(time.Second)
	c := nicConfig()
	c.Listen.Address = "10.213.2.10"
	c.RTPEngine.MediaAddresses = []string{"10.213.2.10"}
	c.Interfaces = []config.Interface{
		{Name: l.devices["mgmt"], Kind: "ethernet", Role: "management", Addresses: []string{"10.213.1.5/24"}, AllowedSources: []string{"10.213.1.20"}},
		{Name: l.devices["svc"], Kind: "ethernet", Role: "service", Addresses: []string{"10.213.2.10/24"}, Gateway: "10.213.2.1", DefaultRoute: true},
	}
	load := func() {
		files, err := Kamailio(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(l.dir, "osbc.nft"), []byte(files["osbc.nft"]), 0o644); err != nil { //nolint:gosec // a test file read by a container
			t.Fatal(err)
		}
		l.docker("exec", l.sbc, "nft", "-f", "/work/osbc.nft")
	}
	all := map[string]bool{"udp:5060": true, "udp:16384": true, "udp:24001": true, "udp:65535": true}
	load()
	l.want(stranger, "10.213.2.10", all, probed...)
	for i := range c.Trunks {
		c.Trunks[i].MediaNetworks = []string{"10.213.2.20", "10.213.2.16/29"}
	}
	load()
	l.want(known, "10.213.2.10", all, probed...)
	l.want(stranger, "10.213.2.10", map[string]bool{"udp:5060": true}, probed...)
	c.Trunks[0].MediaNetworks = nil // one of them is not known: open to all again
	load()
	l.want(stranger, "10.213.2.10", all, probed...)
}
