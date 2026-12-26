// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package siprec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// The rig of the takeover tests: one container of the SBC image, with no network or right of its own, in which this test binary runs again and starts the
// session database and the relay as its children. A node that dies and its peer that takes over are one relay killed and another started on the copy of its
// sessions, with the options the renderer gives the relays of a pair (each reads its own database and writes the other's).

const inRig = "OSBC_SIPREC_RIG"

// rig says whether the test runs in the container. On the host it runs the test there, passes its result on, and returns false: the caller then returns.
func rig(t *testing.T) bool {
	t.Helper()
	if os.Getenv(inRig) != "" {
		return true
	}
	image := testimage.Need(t)
	run := func(name string, env []string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), name, args...) //nolint:gosec // a test
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	arch := run("docker", nil, "image", "inspect", "--format", "{{.Architecture}}", image)
	bin := filepath.Join(t.TempDir(), "siprec.test")
	run("go", []string{"GOOS=linux", "CGO_ENABLED=0", "GOARCH=" + arch}, "test", "-c", "-tags", "integration", "-o", bin, ".")
	name := "osbc-siprec-rig-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec,noctx // cleanup after the test's context
	run("docker", nil, "run", "-d", "--rm", "--network", "none", "--cpus", "2", "--name", name, image, "sleep", "900")
	run("docker", nil, "cp", bin, name+":/siprec.test")
	t.Log(run("docker", nil, "exec", "-e", inRig+"=1", name, "/siprec.test", "-test.run", "^"+t.Name()+"$", "-test.v", "-test.timeout", "10m"))
	return false
}

// child starts a program that ends with the test, its output in a file.
func child(t *testing.T, name string, args ...string) (kill func(), log func() string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log")
	f, err := os.Create(path) //nolint:gosec // a test
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), name, args...) //nolint:gosec // a test
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	dead := false
	kill = func() {
		if !dead {
			dead = true
			_ = cmd.Process.Signal(syscall.SIGKILL) // as a power cut: nothing is said to anyone
			_ = cmd.Wait()
			_ = f.Close()
		}
	}
	t.Cleanup(kill)
	return kill, func() string { b, _ := os.ReadFile(path); return string(b) } //nolint:gosec // a test
}

const (
	rigPortMin = 20000 // below the ports the kernel gives to the sockets of the test
	rigPortMax = 21999
)

func sessionDB(t *testing.T) {
	t.Helper()
	child(t, "valkey-server", "--bind", "127.0.0.1", "--port", "6379", "--save", "", "--appendonly", "no", "--notify-keyspace-events", "KEA")
	for i := 0; i < 100; i++ {
		if out, err := exec.CommandContext(context.Background(), "valkey-cli", "ping").Output(); err == nil && strings.TrimSpace(string(out)) == "PONG" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the session database does not answer")
}

// node starts the relay of a node (1 or 2) of the pair, or of a single SBC (0), which has no session database.
func node(t *testing.T, n int) (*relay.Client, func(), func() string) {
	t.Helper()
	return nodeAt(t, n, "127.0.0.1", "127.0.0.1:22222")
}

// bothNodes starts the relays of a pair side by side, as they are when neither has failed: each has an address of its own for the media (127.0.0.1 and 127.0.0.2),
// which stand for the virtual address before and after a switchover.
func bothNodes(t *testing.T) (one, two *relay.Client) {
	t.Helper()
	sessionDB(t)
	one, _, _ = nodeAt(t, 1, "127.0.0.1", "127.0.0.1:22222")
	two, _, _ = nodeAt(t, 2, "127.0.0.2", "127.0.0.1:22223")
	return one, two
}

func nodeAt(t *testing.T, n int, media, ng string) (*relay.Client, func(), func() string) {
	t.Helper()
	args := []string{"--foreground", "--log-stderr", "--log-level=6", "--table=-1", "--interface=" + media, "--listen-ng=" + ng, "--listen-tcp-ng=" + ng,
		"--port-min=" + strconv.Itoa(rigPortMin), "--port-max=" + strconv.Itoa(rigPortMax), "--ssrc-reporting=none", "--timeout=3600", "--silent-timeout=3600", "--delete-delay=0"}
	if n != 0 {
		args = append(args, "--redis=127.0.0.1:6379/"+strconv.Itoa(n), "--redis-write=127.0.0.1:6379/"+strconv.Itoa(3-n), "--subscribe-keyspace="+strconv.Itoa(n), "--no-redis-required")
	}
	kill, log := child(t, "rtpengine", args...)
	c := &relay.Client{Addr: ng}
	for i := 0; i < 200; i++ {
		if _, err := c.Do(context.Background(), map[string]any{"command": "list", "limit": int64(1)}); err == nil {
			return c, kill, log
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the relay does not answer:\n%s", log())
	return nil, nil, nil
}

// ports counts the media ports the relay holds, from the kernel's table.
func ports(t *testing.T) int {
	t.Helper()
	u, err := relay.PortsInUse([]string{"/proc/net/udp"}, rigPortMin, rigPortMax)
	if err != nil {
		t.Fatal(err)
	}
	return u.Used
}

// rigMedia is the subscriber of a node of a pair.
func rigMedia(ng *relay.Client) *Subscriber { return &Subscriber{Client: ng, Pair: true} }
