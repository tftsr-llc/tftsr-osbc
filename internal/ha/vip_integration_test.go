// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package ha

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func dockerOut(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	return strings.TrimSpace(string(out)), err
}

// The virtual addresses on a real interface of a real Linux: they are added with the ip command, and the network sees the gratuitous ARP and the unsolicited
// neighbour advertisement (a listener on the other end of a veth pair).
func TestLiveTheVirtualAddressesAreHeldAndAnnounced(t *testing.T) {
	if _, err := dockerOut(20*time.Second, "image", "inspect", "osbc-sbc:dev"); err != nil {
		t.Skip("no image osbc-sbc:dev")
	}
	dir, err := os.MkdirTemp(".", "ha-run-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir, _ = filepath.Abs(dir)
	_ = os.Chmod(dir, 0o755)                                                                                             //nolint:gosec // read by a container
	build := exec.CommandContext(context.Background(), "go", "build", "-o", filepath.Join(dir, "halab"), "./test/halab") //nolint:gosec // a test
	build.Dir = "../.."
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building halab: %v\n%s", err, out)
	}
	name := fmt.Sprintf("osbc-ha-%d", time.Now().UnixNano()%1e9)
	if out, err := dockerOut(120*time.Second, "run", "-d", "--rm", "--privileged", "--name", name, "-v", dir+":/work", "osbc-sbc:dev", "sleep", "300"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Cleanup(func() { _, _ = dockerOut(30*time.Second, "rm", "-f", name) })
	sh := func(script string) string {
		t.Helper()
		out, err := dockerOut(120*time.Second, "exec", name, "sh", "-c", script)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	try := func(script string) (string, error) {
		return dockerOut(120*time.Second, "exec", name, "sh", "-c", script)
	}

	sh(`set -e
echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6; echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6
ip link add v0 type veth peer name v1
ip link set v0 address 02:00:00:00:00:10
ip link set v0 up; ip link set v1 up
ip addr add 192.0.2.5/24 dev v0
nohup /work/halab listen v1 10 > /work/listen.out 2>&1 &
for i in $(seq 1 50); do grep -q listening /work/listen.out && break; sleep 0.1; done
grep -q listening /work/listen.out`)
	if held, _ := try("/work/halab held v0 192.0.2.20/24 2001:db8::20/64"); !strings.Contains(held, "held false") {
		t.Fatalf("held before the take: %q", held)
	}
	sh("/work/halab hold v0 192.0.2.20/24 2001:db8::20/64")
	if held := sh("/work/halab held v0 192.0.2.20/24 2001:db8::20/64"); !strings.Contains(held, "held true") {
		t.Errorf("not held after the take: %q", held)
	}
	addrs := sh("ip -o addr show dev v0")
	for _, w := range []string{"192.0.2.20/24", "2001:db8::20/64", "192.0.2.5/24"} {
		if !strings.Contains(addrs, w) {
			t.Errorf("%s is not on the interface:\n%s", w, addrs)
		}
	}
	time.Sleep(1500 * time.Millisecond)
	heard := sh("cat /work/listen.out")
	for _, w := range []string{
		"arp op=1 spa=192.0.2.20 tpa=192.0.2.20 dst=ffffffffffff",
		"arp op=2 spa=192.0.2.20 tpa=192.0.2.20",
		"na src=2001:db8::20 target=2001:db8::20 hoplimit=255 flags=20",
	} {
		if !strings.Contains(heard, w) {
			t.Errorf("the network did not see %q:\n%s", w, heard)
		}
	}
	// taking again is safe, and the release takes the virtual addresses off and leaves the node's own
	sh("/work/halab hold v0 192.0.2.20/24 2001:db8::20/64")
	sh("/work/halab release v0 192.0.2.20/24 2001:db8::20/64")
	after := sh("ip -o addr show dev v0")
	if strings.Contains(after, "192.0.2.20/24") || strings.Contains(after, "2001:db8::20/64") || !strings.Contains(after, "192.0.2.5/24") {
		t.Errorf("after the release:\n%s", after)
	}
	if held := sh("/work/halab held v0 192.0.2.20/24 2001:db8::20/64"); !strings.Contains(held, "held false") {
		t.Errorf("%q", held)
	}
	sh("/work/halab release v0 192.0.2.20/24 2001:db8::20/64") // releasing what is not held is not an error
}
