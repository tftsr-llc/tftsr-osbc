// SPDX-License-Identifier: AGPL-3.0-only

package snmpagent

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/snmpv3"
)

func init() {
	statfs = func(string) (blocks, free, avail, size uint64, ok bool) { return 1000, 400, 300, 1 << 20, true }
}

func TestTheFileSystemOfTheHostIsRead(t *testing.T) {
	blocks, free, avail, size, ok := hostStatfs(t.TempDir())
	if !ok || blocks == 0 || size == 0 || free > blocks || avail > free {
		t.Errorf("%d %d %d %d %v", blocks, free, avail, size, ok)
	}
}

func put(t *testing.T, root, name, s string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The state of the engine is that of one machine: on a copy of it the same ID would go on with a count that the first machine had already, or had passed.
func TestTheEngineIsBoundToItsMachine(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "engine.json")
	put(t, root, "etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	first, n, said, err := startEngine(path, machineOf(root))
	if err != nil || n != 1 || said != "" {
		t.Fatalf("%d %q %v", n, said, err)
	}
	if b, err := os.ReadFile(path); err != nil || strings.Contains(string(b), "0123456789abcdef0123456789abcdef") { //nolint:gosec // below the test's own root
		t.Errorf("the ID of the machine is in the state: %v", err)
	}
	if again, n, _, err := startEngine(path, machineOf(root)); err != nil || n != 2 || string(again) != string(first) {
		t.Fatalf("%d %v", n, err)
	}
	put(t, root, "etc/machine-id", "ffffffffffffffffffffffffffffffff\n")
	other, n, said, err := startEngine(path, machineOf(root))
	if err != nil || n != 1 || said == "" || string(other) == string(first) {
		t.Errorf("a copy goes on with the engine: %d %q %v", n, said, err)
	}
	// a machine whose ID cannot be read is no other machine: the engine stays, and so does what is noted of the machine
	if same, n, _, err := startEngine(path, ""); err != nil || n != 2 || string(same) != string(other) {
		t.Errorf("%d %v", n, err)
	}
	if same, n, _, err := startEngine(path, machineOf(root)); err != nil || n != 3 || string(same) != string(other) {
		t.Errorf("%d %v", n, err)
	}
	// the machine that was noted is not lost by a start that could not read its ID: a copy is still seen
	if _, _, _, err := startEngine(path, ""); err != nil {
		t.Fatal(err)
	}
	put(t, root, "etc/machine-id", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n")
	if third, n, _, err := startEngine(path, machineOf(root)); err != nil || n != 1 || string(third) == string(other) {
		t.Errorf("a copy goes on with the engine: %d %v", n, err)
	}
	for _, bad := range []string{"", "uninitialized\n"} {
		put(t, root, "etc/machine-id", bad)
		if m := machineOf(root); m != "" {
			t.Errorf("%q is an ID", bad)
		}
	}
}

const trie = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
Local:
  +-- 0.0.0.0/0 3 0 5
     +-- 10.0.0.0/24 2 0 2
        |-- 10.0.0.0
           /24 link UNICAST
        |-- 10.0.0.5
           /32 host LOCAL
        |-- 10.0.0.255
           /32 link BROADCAST
     |-- 127.0.0.1
        /32 host LOCAL
`

const inet6 = `00000000000000000000000000000001 01 80 10 80       lo
20010db8000000000000000000000005 02 40 00 80     eno1
20010db8000000000000000000000006 02 40 00 c0     eno1
20010db8000000000000000000000007 02 40 00 88     eno1
`

func TestTheAddressesOfTheHost(t *testing.T) {
	root := t.TempDir()
	if a := addresses(root); a.known {
		t.Error("the addresses are known and there is nothing to read")
	}
	put(t, root, "proc/net/fib_trie", trie)
	put(t, root, "proc/net/if_inet6", inet6)
	a := addresses(root)
	for s, want := range map[string]bool{"10.0.0.5": true, "127.0.0.1": true, "::1": true, "2001:db8::5": true, "2001:DB8:0::5": true, "10.0.0.0": false, "10.0.0.255": false, "10.0.0.6": false, "0.0.0.0": false,
		"2001:db8::6": false, "2001:db8::7": false, "x": false} {
		if a.has(s) != want {
			t.Errorf("%s: %v", s, !want)
		}
	}
	if !a.known {
		t.Error("the addresses are not known")
	}
	if err := os.Remove(filepath.Join(root, "proc/net/if_inet6")); err != nil { // a host without IPv6
		t.Fatal(err)
	}
	if a := addresses(root); !a.known || !a.has("10.0.0.5") || a.has("::1") {
		t.Errorf("%+v", a)
	}
	put(t, root, "proc/net/fib_trie", trie+strings.Repeat("x", maxFile))
	if a := addresses(root); a.known {
		t.Error("a list that was cut is taken for all of it")
	}
}

// A socket can be bound to an address that the node does not have (the pair needs that), so having one says nothing: an address is one to listen on only while it is here.
func TestOnlyAnAddressOfTheNodeIsListenedOn(t *testing.T) {
	bound := map[string]string{"10.0.0.5": "", "10.0.0.9": "", "10.0.0.7": "", "192.0.2.77": "cannot assign requested address"}
	here := hostAddresses{known: true, of: addressSet("10.0.0.5")}
	listening, failed := listens(bound, "10.0.0.9", here)
	if strings.Join(listening, " ") != "10.0.0.5" || strings.Join(failed, "; ") != "10.0.0.7: this node does not have the address; 192.0.2.77: cannot assign requested address" {
		t.Errorf("%q %q", listening, failed)
	}
	here.of = addressSet("10.0.0.5", "10.0.0.9", "10.0.0.7")
	if listening, failed = listens(bound, "10.0.0.9", here); len(listening) != 3 || len(failed) != 1 {
		t.Errorf("after a takeover: %q %q", listening, failed)
	}
	if listening, failed = listens(bound, "10.0.0.9", hostAddresses{}); len(listening) != 3 || len(failed) != 1 {
		t.Errorf("not known: %q %q", listening, failed)
	}
}

// The kernel counts the multicast packets in another place than all of them, and the two are not read at the same moment: the difference can be smaller than before.
func TestTheCountOfUnicastPacketsDoesNotGoBack(t *testing.T) {
	link := func(all, multicast uint64) []Link {
		return []Link{{Index: 2, Name: "eth0", InPkts: all, InMulticast: multicast}}
	}
	last := steady(nil, link(100, 30))
	for i, c := range []struct{ all, multicast, want uint64 }{{110, 45, 70}, {130, 46, 84}, {130, 46, 84}, {3, 1, 2}, {3, 9, 2}, {10, 9, 2}, {20, 9, 11}, {30, 2, 28}} {
		last = steady(last, link(c.all, c.multicast))
		if last[0].InUcast != c.want {
			t.Errorf("%d: %d, want %d", i, last[0].InUcast, c.want)
		}
	}
	other := steady(last, []Link{{Index: 3, Name: "eth0", InPkts: 5}, {Index: 4, Name: "eth1", InPkts: 1}}) // a new link with the old name counts from zero
	if other[0].InUcast != 5 || other[1].InUcast != 1 {
		t.Errorf("%+v", other)
	}
	if other = steady(last, []Link{{Index: 3, Name: "eth0", InPkts: 40, InMulticast: 39}}); other[0].InUcast != 1 {
		t.Errorf("a new link goes on with the count of the old one: %+v", other)
	}
	got := built(t, Host{LinksOK: true, Links: last}, nil, nil)
	if got["ifHCInUcastPkts.2"] != snmpv3.Counter64(28) || got["ifInUcastPkts.2"] != snmpv3.Counter32(28) {
		t.Errorf("%v %v", got["ifHCInUcastPkts.2"], got["ifInUcastPkts.2"])
	}
}

func TestAPasswordWithAnInvisibleMistakeIsRefused(t *testing.T) {
	for _, bad := range []string{"\ufeffauth password", "auth password ", " auth password", "auth password\u00a0", "auth\npassword", "auth\tpassword", "seven77", strings.Repeat("x", 257), "auth pass\xffword"} {
		if (User{"nms", "sha256", bad, "priv password"}).Check() == nil || (User{"nms", "sha256", "priv password", bad}).Check() == nil {
			t.Errorf("%q is taken", bad)
		}
	}
	for _, good := range []string{"auth password", "eight888", "pässwörter"} {
		if err := (User{"nms", "sha256", good, "priv password"}).Check(); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
}

func addressSet(s ...string) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, a := range s {
		out[netip.MustParseAddr(a)] = true
	}
	return out
}
