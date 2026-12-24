// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package ha

import (
	"cmp"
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

// sbcImage is the image under test: OSBC_SBC_IMAGE names another one than `make sbc-image` builds.
var sbcImage = cmp.Or(os.Getenv("OSBC_SBC_IMAGE"), "osbc-sbc:dev")

func dockerOut(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // a test: docker with arguments the test made
	return strings.TrimSpace(string(out)), err
}

// The virtual addresses on a real interface of a real Linux: they are added with the ip command, and the network sees the gratuitous ARP and the unsolicited
// neighbour advertisement (a listener on the other end of a veth pair).
func TestLiveTheVirtualAddressesAreHeldAndAnnounced(t *testing.T) {
	if _, err := dockerOut(20*time.Second, "image", "inspect", sbcImage); err != nil {
		t.Skip("no image " + sbcImage)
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
	if out, err := dockerOut(120*time.Second, "run", "-d", "--rm", "--privileged", "--name", name, "-v", dir+":/work", sbcImage, "sleep", "300"); err != nil {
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

// The gateway probe on a real Linux with a raw socket: a gateway in a namespace of its own on the other end of a veth pair answers (IPv4 and IPv6), and stops
// answering when its link goes down or when nobody has the address.
func TestLiveTheGatewayProbe(t *testing.T) {
	if _, err := dockerOut(20*time.Second, "image", "inspect", sbcImage); err != nil {
		t.Skip("no image " + sbcImage)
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
	name := fmt.Sprintf("osbc-hagw-%d", time.Now().UnixNano()%1e9)
	if out, err := dockerOut(120*time.Second, "run", "-d", "--rm", "--privileged", "--name", name, "-v", dir+":/work", sbcImage, "sleep", "120"); err != nil {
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
	sh(`set -e
echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6; echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6
ip netns add gw
ip link add v0 type veth peer name v1
ip link set v1 netns gw
ip link set v0 up; ip addr add 192.0.2.5/24 dev v0; ip addr add 2001:db8::5/64 dev v0 nodad
ip netns exec gw ip link set lo up
ip netns exec gw ip link set v1 up
ip netns exec gw ip addr add 192.0.2.1/24 dev v1
ip netns exec gw ip addr add 2001:db8::1/64 dev v1 nodad
sleep 1`)
	ping := func(addr string) string { return sh("/work/halab ping " + addr + " 900") }
	if got := ping("192.0.2.1"); !strings.Contains(got, "reachable true") {
		t.Errorf("IPv4 gateway: %q", got)
	}
	if got := ping("2001:db8::1"); !strings.Contains(got, "reachable true") {
		t.Errorf("IPv6 gateway: %q", got)
	}
	if got := ping("192.0.2.77"); !strings.Contains(got, "reachable false") {
		t.Errorf("an address nobody has: %q", got)
	}
	sh("ip netns exec gw ip link set v1 down; sleep 1")
	if got := ping("192.0.2.1"); !strings.Contains(got, "reachable false") {
		t.Errorf("a gateway whose link is down: %q", got)
	}
	if got := ping("2001:db8::1"); !strings.Contains(got, "reachable false") {
		t.Errorf("an IPv6 gateway whose link is down: %q", got)
	}
	// A probe that the routing would carry over another link must not be answered by a router that reaches the gateway: the service interface loses its address, the
	// default route goes through a router (a namespace with forwarding) that reaches a namespace that has the gateway's address. A ping would be answered; the probe,
	// limited to the first hop, is not.
	sh(`set -e
ip netns add mgmt; ip netns add gw2
ip link add w0 type veth peer name w1; ip link set w1 netns mgmt
ip link add x0 type veth peer name x1; ip link set x0 netns mgmt; ip link set x1 netns gw2
ip addr flush dev v0
ip link set w0 up; ip addr add 10.9.0.2/24 dev w0; ip route replace default via 10.9.0.1 dev w0
ip netns exec mgmt sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; ip link set lo up; ip link set w1 up; ip addr add 10.9.0.1/24 dev w1; ip link set x0 up; ip addr add 192.0.2.254/24 dev x0'
ip netns exec gw2 sh -c 'ip link set lo up; ip link set x1 up; ip addr add 192.0.2.1/24 dev x1; ip route add default via 192.0.2.254'
sleep 1`)
	if out, err := dockerOut(30*time.Second, "exec", name, "sh", "-c", "command -v ping >/dev/null && ping -c 2 -W 2 192.0.2.1"); err == nil {
		t.Logf("the routed path works (a ping is answered):\n%s", out) // the control: the probe's refusal below is the hop limit, not a broken lab
	}
	if got := ping("192.0.2.1"); !strings.Contains(got, "reachable false") {
		t.Errorf("a gateway reached through a router was taken for one on the link: %q", got)
	}
}
