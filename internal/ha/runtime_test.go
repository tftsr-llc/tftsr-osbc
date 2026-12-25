// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// fullConfig is the configuration of the export fixture: node 1 of a pair, with the HA link, the second path on the management network, two virtual addresses on
// the VLAN of the service link, a gateway and the BMC of the peer.
func fullConfig(t *testing.T) config.Config {
	t.Helper()
	b, err := os.ReadFile("../configdoc/testdata/v1_full.json")
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Config json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse(bytes.NewReader(env.Config))
	if err != nil {
		t.Fatal(err)
	}
	c.SNMP = nil            // its shared_address needs the management address
	c.HA.ManagementVIP = "" // the tests of the management address set it
	return c
}

func TestTheRuntimeOfANodeFollowsFromTheConfiguration(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if rt.NodeID != 1 || rt.Link.Local != netip.MustParseAddr("172.16.0.1") || rt.Link.Peer != netip.MustParseAddr("172.16.0.2") ||
		rt.Second.Local != netip.MustParseAddr("10.0.0.5") || rt.Second.Peer != netip.MustParseAddr("10.0.0.6") || rt.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("%+v", rt)
	}
	if len(rt.VIPs) != 2 || rt.VIPs[0] != (RuntimeVIP{Iface: "eno3.100", Prefix: netip.MustParsePrefix("192.0.2.20/24")}) || rt.VIPs[1] != (RuntimeVIP{Iface: "eno3.100", Prefix: netip.MustParsePrefix("2001:db8::20/64")}) {
		t.Errorf("%+v", rt.VIPs)
	}
	if rt.Fence == nil || rt.Fence.Address != netip.MustParseAddr("10.0.0.60") || rt.Fence.User != "fence" || rt.Fence.CredentialsFile != "/etc/osbc-ha/bmc-peer.cred" ||
		rt.Fence.SystemGUID != "1111aaaa-bbbb-cccc-dddd-eeeeffff0000" {
		t.Errorf("%+v", rt.Fence)
	}
	if rt.Policy != HoldOnFenceFailure || rt.Heartbeat() != 500*time.Millisecond || rt.Dead() != 3*time.Second {
		t.Errorf("%v %v %v", rt.Policy, rt.Heartbeat(), rt.Dead())
	}
}

func TestTheDefaultsOfTheTimes(t *testing.T) {
	c := fullConfig(t)
	c.HA.HeartbeatMS, c.HA.DeadMS = 0, 0
	rt, err := RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Heartbeat() != 500*time.Millisecond || rt.Dead() != 3*time.Second {
		t.Errorf("%v %v", rt.Heartbeat(), rt.Dead())
	}
	c.HA.HeartbeatMS, c.HA.DeadMS = 200, 0
	rt, _ = RuntimeFrom(c)
	if rt.Dead() != 1200*time.Millisecond {
		t.Errorf("six intervals: %v", rt.Dead())
	}
}

func TestNoFencePromoteAndTheOtherNode(t *testing.T) {
	c := fullConfig(t)
	c.HA.Fence = nil
	c.HA.OnFenceFailure = "promote"
	rt, err := RuntimeFrom(c)
	if err != nil || rt.Fence != nil || rt.Policy != PromoteOnFenceFailure {
		t.Errorf("%v %+v", err, rt)
	}
}

func TestARuntimeIsRefusedForAnInvalidConfigurationOrNoHASection(t *testing.T) {
	c := fullConfig(t)
	c.HA = nil
	if _, err := RuntimeFrom(c); err == nil {
		t.Error("no ha section")
	}
	c = fullConfig(t)
	c.HA.NodeID = 3
	if _, err := RuntimeFrom(c); err == nil {
		t.Error("an invalid section")
	}
}

func TestTheRuntimeFileRoundTripsAndIsStrict(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	b, err := rt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRuntime(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	b2, _ := back.Marshal()
	if !bytes.Equal(b, b2) {
		t.Errorf("%s\n%s", b, b2)
	}
	for name, mut := range map[string]func(string) string{
		"an unknown field": func(s string) string { return strings.Replace(s, `"node_id"`, `"nodeid"`, 1) },
		"node 3":           func(s string) string { return strings.Replace(s, `"node_id":1`, `"node_id":3`, 1) },
		"node 0":           func(s string) string { return strings.Replace(s, `"node_id":1`, `"node_id":0`, 1) },
		"the same local":   func(s string) string { return strings.Replace(s, `"peer":"172.16.0.2"`, `"peer":"172.16.0.1"`, 1) },
		"a bad gateway": func(s string) string {
			return strings.Replace(s, `"gateway":"192.0.2.1"`, `"gateway":"192.0.2.1%x"`, 1)
		},
		"a loopback gateway":    func(s string) string { return strings.Replace(s, `"gateway":"192.0.2.1"`, `"gateway":"127.0.0.1"`, 1) },
		"an interface with a ;": func(s string) string { return strings.Replace(s, `"eno3.100"`, `"eno3;x"`, 2) },
		"no vips":               func(s string) string { return strings.Replace(s, `"vips":[`, `"vips":[],"x":[`, 1) },
		"a bad guid":            func(s string) string { return strings.Replace(s, `1111aaaa-bbbb`, `1111AAAA-bbbb`, 1) },
		"a credentials file":    func(s string) string { return strings.Replace(s, `/etc/osbc-ha/bmc-peer.cred`, `/etc/shadow`, 1) },
		"no policy":             func(s string) string { return strings.Replace(s, `"policy":"hold"`, `"policy":""`, 1) },
		"another policy":        func(s string) string { return strings.Replace(s, `"policy":"hold"`, `"policy":"maybe"`, 1) },
		"a fast heartbeat":      func(s string) string { return strings.Replace(s, `"heartbeat_ms":500`, `"heartbeat_ms":10`, 1) },
		"a short dead time":     func(s string) string { return strings.Replace(s, `"dead_ms":3000`, `"dead_ms":600`, 1) },
		"trailing data":         func(s string) string { return s + `{}` },
		"not an object":         func(string) string { return `[]` },
		"empty":                 func(string) string { return `` },
	} {
		if _, err := ParseRuntime(strings.NewReader(mut(string(b)))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseRuntime(strings.NewReader(strings.Repeat(" ", 70000) + string(b))); err == nil {
		t.Error("a file that is too big")
	}
}

func TestARuntimeWithTwoVIPsOfTheSameAddressOrOnAnotherInterfaceIsRefused(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	dup := rt
	dup.VIPs = []RuntimeVIP{rt.VIPs[0], rt.VIPs[0]}
	if err := dup.check(); err == nil {
		t.Error("a duplicate")
	}
	none := rt
	none.VIPs = nil
	if err := none.check(); err == nil {
		t.Error("no virtual address")
	}
	same := rt
	same.Second.Local = same.Link.Local
	if err := same.check(); err == nil {
		t.Error("the two paths on one address")
	}
	g := rt
	g.Gateway = rt.VIPs[0].Prefix.Addr()
	if err := g.check(); err == nil {
		t.Error("the gateway is a virtual address")
	}
	if err := rt.check(); err != nil {
		t.Errorf("a good one: %v", err)
	}
}

// What a corrupt or hostile runtime file could make the program do is refused as the configuration would refuse it.
func TestTheRuntimeFileRefusesWhatTheConfigurationRefuses(t *testing.T) {
	rt, err := RuntimeFrom(fullConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := rt.Marshal()
	s := string(b)
	rep := func(old, new string) string {
		if !strings.Contains(s, old) {
			t.Fatalf("%q is not in %s", old, s)
		}
		return strings.Replace(s, old, new, 1)
	}
	for name, doc := range map[string]string{
		"gateway is this node's link address":        rep(`"gateway":"192.0.2.1"`, `"gateway":"172.16.0.1"`),
		"gateway is the peer's link address":         rep(`"gateway":"192.0.2.1"`, `"gateway":"172.16.0.2"`),
		"gateway is this node's second address":      rep(`"gateway":"192.0.2.1"`, `"gateway":"10.0.0.5"`),
		"gateway is the peer's second address":       rep(`"gateway":"192.0.2.1"`, `"gateway":"10.0.0.6"`),
		"gateway is the limited broadcast":           rep(`"gateway":"192.0.2.1"`, `"gateway":"255.255.255.255"`),
		"gateway in 0/8":                             rep(`"gateway":"192.0.2.1"`, `"gateway":"0.1.2.3"`),
		"gateway is a virtual address":               rep(`"gateway":"192.0.2.1"`, `"gateway":"192.0.2.20"`),
		"dead time below the runner's minimum":       rep(`"dead_ms":3000`, `"dead_ms":2500`),
		"dead time at five intervals and 99 ms":      rep(`"dead_ms":3000`, `"dead_ms":2599`),
		"dead time above the configuration max":      rep(`"dead_ms":3000`, `"dead_ms":60001`),
		"a vip is the link peer":                     rep(`"prefix":"192.0.2.20/24"`, `"prefix":"172.16.0.2/24"`),
		"a vip is the second peer":                   rep(`"prefix":"192.0.2.20/24"`, `"prefix":"10.0.0.6/24"`),
		"a vip with a /0":                            rep(`"prefix":"192.0.2.20/24"`, `"prefix":"192.0.2.20/0"`),
		"a vip that is the network address":          rep(`"prefix":"192.0.2.20/24"`, `"prefix":"192.0.2.0/24"`),
		"a vip that is the broadcast address":        rep(`"prefix":"192.0.2.20/24"`, `"prefix":"192.0.2.255/24"`),
		"a fence address that is 4in6":               rep(`"address":"10.0.0.60"`, `"address":"::ffff:10.0.0.60"`),
		"a link-local fence address":                 rep(`"address":"10.0.0.60"`, `"address":"169.254.1.1"`),
		"a fence address that is the link peer":      rep(`"address":"10.0.0.60"`, `"address":"172.16.0.2"`),
		"a fence address that is the second peer":    rep(`"address":"10.0.0.60"`, `"address":"10.0.0.6"`),
		"a fence address that is this node":          rep(`"address":"10.0.0.60"`, `"address":"10.0.0.5"`),
		"a fence address in 240/4":                   rep(`"address":"10.0.0.60"`, `"address":"250.0.0.1"`),
		"the peers of the two paths equal":           rep(`"peer":"10.0.0.6"`, `"peer":"172.16.0.2"`),
		"a local of one path is a peer of the other": rep(`"local":"10.0.0.5"`, `"local":"172.16.0.2"`),
		"a path of two families":                     rep(`"peer":"172.16.0.2"`, `"peer":"2001:db8::2"`),
		"a peer in 240/4":                            rep(`"peer":"172.16.0.2"`, `"peer":"250.0.0.2"`),
		"the policy twice":                           rep(`"policy":"hold"`, `"policy":"hold","policy":"promote"`),
		"the policy in another case":                 rep(`"policy":"hold"`, `"Policy":"hold"`),
		"an address that is not canonical":           rep(`"prefix":"2001:db8::20/64"`, `"prefix":"2001:DB8:0::20/64"`),
		"the loopback as an interface":               rep(`"iface":"eno3.100","prefix":"2001:db8::20/64"`, `"iface":"lo","prefix":"2001:db8::20/64"`),
	} {
		if _, err := ParseRuntime(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the edges that are good
	for name, doc := range map[string]string{
		"five intervals and the margin": rep(`"dead_ms":3000`, `"dead_ms":2600`),
		"the maximum":                   rep(`"dead_ms":3000`, `"dead_ms":60000`),
	} {
		if _, err := ParseRuntime(strings.NewReader(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLoadRuntimeRefusesALinkAndAFileOthersCanWrite(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	b, _ := rt.Marshal()
	dir := t.TempDir()
	file := dir + "/runtime.json"
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntime(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, dir+"/link.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntime(dir + "/link.json"); err == nil {
		t.Error("a link was followed")
	}
	for _, m := range []os.FileMode{0o620, 0o602, 0o666} {
		if err := os.Chmod(file, m); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRuntime(file); err == nil {
			t.Errorf("mode %o", m)
		}
	}
	if _, err := LoadRuntime(dir); err == nil {
		t.Error("a directory")
	}
	if _, err := LoadRuntime(dir + "/none"); err == nil {
		t.Error("no file")
	}
}

func TestLoadRuntimeRefusesADirectoryOthersCanWriteOrALinkedOne(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	b, _ := rt.Marshal()
	base := t.TempDir()
	dir := base + "/d"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/runtime.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntime(dir + "/runtime.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, base+"/l"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntime(base + "/l/runtime.json"); err == nil {
		t.Error("a linked directory")
	}
	for _, m := range []os.FileMode{0o770, 0o707, 0o777} {
		if err := os.Chmod(dir, m); err != nil { //nolint:gosec // a test
			t.Fatal(err)
		}
		if _, err := LoadRuntime(dir + "/runtime.json"); err == nil {
			t.Errorf("directory mode %o", m)
		}
	}
}

func TestTheRuntimeOfARedfishFenceCarriesItsFields(t *testing.T) {
	c := fullConfig(t)
	c.HA.Fence = &config.HAFence{Method: "redfish", Address: c.HA.Fence.Address, Port: 8443, User: "fence", CredentialsFile: "/etc/osbc-ha/rf.cred", SystemID: "vm1", SystemUUID: "4c4c4544-0042-5710-8052-b4c04f4d3332", CAFile: "/etc/osbc-ha/ca.pem"} //nolint:gosec // a test value
	rt, err := RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	f := rt.Fence
	if f == nil || f.Method != "redfish" || f.Port != 8443 || f.SystemID != "vm1" || f.SystemUUID != "4c4c4544-0042-5710-8052-b4c04f4d3332" || f.CAFile != "/etc/osbc-ha/ca.pem" || f.SystemGUID != "" {
		t.Fatalf("%+v", f)
	}
	b, _ := rt.Marshal()
	if _, err := ParseRuntime(strings.NewReader(string(b))); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*RuntimeFence){
		"no uuid":      func(f *RuntimeFence) { f.SystemUUID = "" },
		"bad id":       func(f *RuntimeFence) { f.SystemID = "a/b" },
		"bad port":     func(f *RuntimeFence) { f.Port = 99999 },
		"bad ca":       func(f *RuntimeFence) { f.CAFile = "/etc/passwd" },
		"a guid":       func(f *RuntimeFence) { f.SystemGUID = "1111aaaa-bbbb-cccc-dddd-eeeeffff0000" },
		"unknown kind": func(f *RuntimeFence) { f.Method = "ssh" },
		"a cipher":     func(f *RuntimeFence) { f.CipherSuite = 3 },
	} {
		r := rt
		ff := *rt.Fence
		mut(&ff)
		r.Fence = &ff
		if err := r.check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAnOlderRuntimeWithNoMethodIsIPMI(t *testing.T) {
	rt, _ := RuntimeFrom(fullConfig(t))
	rt.Fence.Method = ""
	if err := rt.check(); err != nil {
		t.Fatal(err)
	}
}

func withManagementVIP(t *testing.T) config.Config {
	t.Helper()
	c := fullConfig(t)
	c.HA.ManagementVIP = "10.0.0.20/24"
	return c
}

func TestTheRuntimeCarriesTheManagementVIPOnTheManagementLink(t *testing.T) {
	c := withManagementVIP(t)
	rt, err := RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	if rt.ManagementVIP == nil || rt.ManagementVIP.Prefix != netip.MustParsePrefix("10.0.0.20/24") {
		t.Fatalf("%+v", rt.ManagementVIP)
	}
	name := ""
	for _, n := range c.Interfaces {
		if n.Role == config.RoleManagement {
			name = n.Name
		}
	}
	if rt.ManagementVIP.Iface != name || name == "" {
		t.Errorf("the management address is on %q, the management link is %q", rt.ManagementVIP.Iface, name)
	}
	// the holder holds it with the service addresses: it moves with them
	got := rt.HolderVIPs()
	if len(got) != 3 || got[2] != (VIP{Iface: name, Prefix: netip.MustParsePrefix("10.0.0.20/24")}) {
		t.Errorf("holder addresses: %+v", got)
	}
	// none: as it was
	rt, _ = RuntimeFrom(fullConfig(t))
	if rt.ManagementVIP != nil || len(rt.HolderVIPs()) != 2 {
		t.Errorf("%+v %v", rt.ManagementVIP, rt.HolderVIPs())
	}
	// it round trips through the file, and a file without it is the file of an older version
	rt, _ = RuntimeFrom(c)
	b, err := rt.Marshal()
	if err != nil || !strings.Contains(string(b), `"management_vip"`) {
		t.Fatalf("%v %s", err, b)
	}
	back, err := ParseRuntime(bytes.NewReader(b))
	if err != nil || back.ManagementVIP == nil {
		t.Fatalf("%v %+v", err, back.ManagementVIP)
	}
	old, _ := RuntimeFrom(fullConfig(t))
	ob, _ := old.Marshal()
	if strings.Contains(string(ob), "management_vip") {
		t.Errorf("an older file has the field: %s", ob)
	}
	if _, err := ParseRuntime(bytes.NewReader(ob)); err != nil {
		t.Errorf("a file without it: %v", err)
	}
}

func TestARuntimeWithABadManagementVIPIsRefused(t *testing.T) {
	rt, err := RuntimeFrom(withManagementVIP(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Runtime){
		"loopback":            func(r *Runtime) { r.ManagementVIP.Prefix = netip.MustParsePrefix("127.0.0.1/8") },
		"the network address": func(r *Runtime) { r.ManagementVIP.Prefix = netip.MustParsePrefix("10.0.0.0/24") },
		"the broadcast":       func(r *Runtime) { r.ManagementVIP.Prefix = netip.MustParsePrefix("10.0.0.255/24") },
		"a service address":   func(r *Runtime) { r.ManagementVIP.Prefix = netip.MustParsePrefix("192.0.2.20/24") },
		"the second local":    func(r *Runtime) { r.ManagementVIP.Prefix = netip.MustParsePrefix("10.0.0.5/24") },
		"no interface":        func(r *Runtime) { r.ManagementVIP.Iface = "" },
		"lo":                  func(r *Runtime) { r.ManagementVIP.Iface = "lo" },
		"a name with a colon": func(r *Runtime) { r.ManagementVIP.Iface = "a:b" },
		"a short prefix":      func(r *Runtime) { r.ManagementVIP.Prefix = netip.MustParsePrefix("10.0.0.20/4") },
	} {
		c := rt
		v := *rt.ManagementVIP
		c.ManagementVIP = &v
		mut(&c)
		if _, err := c.Marshal(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheRuntimeOfAProxmoxFenceCarriesItsFields(t *testing.T) {
	c := fullConfig(t)
	c.HA.Fence = &config.HAFence{Method: "proxmox", Address: c.HA.Fence.Address, Port: 8006, Node: "pve1", VMID: 101, User: "fence@pve!osbc", CredentialsFile: "/etc/osbc-ha/pve.cred", SystemUUID: "4c4c4544-0042-5710-8052-b4c04f4d3332", CAFile: "/etc/osbc-ha/ca.pem"} //nolint:gosec // a test value
	rt, err := RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	f := rt.Fence
	if f == nil || f.Method != "proxmox" || f.Node != "pve1" || f.VMID != 101 || f.Port != 8006 || f.SystemUUID != "4c4c4544-0042-5710-8052-b4c04f4d3332" || f.SystemGUID != "" || f.SystemID != "" {
		t.Fatalf("%+v", f)
	}
	b, _ := rt.Marshal()
	if _, err := ParseRuntime(strings.NewReader(string(b))); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*RuntimeFence){
		"no uuid":             func(f *RuntimeFence) { f.SystemUUID = "" },
		"bad node":            func(f *RuntimeFence) { f.Node = "a/b" },
		"no node":             func(f *RuntimeFence) { f.Node = "" },
		"bad vmid":            func(f *RuntimeFence) { f.VMID = 5 },
		"bad port":            func(f *RuntimeFence) { f.Port = 99999 },
		"bad ca":              func(f *RuntimeFence) { f.CAFile = "/etc/passwd" },
		"a guid":              func(f *RuntimeFence) { f.SystemGUID = "1111aaaa-bbbb-cccc-dddd-eeeeffff0000" },
		"a system id":         func(f *RuntimeFence) { f.SystemID = "vm1" },
		"a cipher":            func(f *RuntimeFence) { f.CipherSuite = 3 },
		"a bare user":         func(f *RuntimeFence) { f.User = "fence" },
		"redfish with a vmid": func(f *RuntimeFence) { f.Method, f.SystemID, f.User = "redfish", "vm1", "fence" },
	} {
		r := rt
		ff := *rt.Fence
		mut(&ff)
		r.Fence = &ff
		if err := r.check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTheCipherSuiteOfAnIPMIFenceIsCarriedAndChecked(t *testing.T) {
	c := fullConfig(t)
	c.HA.Fence.CipherSuite = 3
	rt, err := RuntimeFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Fence.CipherSuite != 3 {
		t.Fatalf("%+v", rt.Fence)
	}
	b, _ := rt.Marshal()
	back, err := ParseRuntime(strings.NewReader(string(b)))
	if err != nil || back.Fence.CipherSuite != 3 {
		t.Fatalf("%v %+v", err, back.Fence)
	}
	for _, bad := range []int{1, 5, 18, -3} {
		r := rt
		ff := *rt.Fence
		ff.CipherSuite = bad
		r.Fence = &ff
		if r.check() == nil {
			t.Errorf("cipher suite %d accepted", bad)
		}
	}
}

// A pair whose relay listens where every relay does keeps the file it had: a changed file restarts the HA service.
func TestTheRuntimeNamesTheRelayOnlyWhenItIsAnotherOneOfThisHost(t *testing.T) {
	for socket, want := range map[string]string{
		"udp:127.0.0.1:22222": "", "udp:localhost:22222": "", "udp:127.0.0.1:2223": "127.0.0.1:2223", "udp:192.0.2.9:22222": "", "udp:192.0.2.9:2223": "",
	} {
		c := fullConfig(t)
		c.RTPEngine.Socket = socket
		rt, err := RuntimeFrom(c)
		if err != nil {
			t.Logf("%s: %v", socket, err)
			continue
		}
		if rt.MediaRelay != want {
			t.Errorf("%s: %q", socket, rt.MediaRelay)
		}
		if b, _ := json.Marshal(rt); (want == "") == strings.Contains(string(b), "media_relay") {
			t.Errorf("%s: %s", socket, b)
		}
		if want == "" && rt.MediaRelayAddr() != MediaRelayAddr || want != "" && rt.MediaRelayAddr() != want {
			t.Errorf("%s: %s", socket, rt.MediaRelayAddr())
		}
	}
}
