// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package ha

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// The rig of the media sessions of a pair: one container of the SBC image, with no network or right of its own, in which this test binary runs again and starts the
// session databases and the relays of both nodes. In a pair both have the service address; here they run side by side, so each has a loopback address of its own,
// and a call that is taken over goes on at the other one.

const (
	inMediaRig = "OSBC_HA_MEDIA_RIG"
	rigPW      = "rig"
)

func mediaRig(t *testing.T) bool {
	t.Helper()
	if os.Getenv(inMediaRig) != "" {
		return true
	}
	image := testimage.Need(t)
	run := func(env []string, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), name, args...) //nolint:gosec // a test
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	arch := run(nil, "docker", "image", "inspect", "--format", "{{.Architecture}}", image)
	bin := filepath.Join(t.TempDir(), "ha.test")
	run([]string{"GOOS=linux", "CGO_ENABLED=0", "GOARCH=" + arch}, "go", "test", "-c", "-tags", "integration", "-o", bin, ".")
	name := "osbc-media-rig-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec,noctx // cleanup after the test's context
	run(nil, "docker", "run", "-d", "--rm", "--network", "none", "--cpus", "2", "--name", name, image, "sleep", "900")
	run(nil, "docker", "cp", bin, name+":/ha.test")
	t.Log(run(nil, "docker", "exec", "-e", inMediaRig+"=1", name, "/ha.test", "-test.run", "^"+t.Name()+"$", "-test.v", "-test.timeout", "10m"))
	return false
}

func rigChild(t *testing.T, name string, args ...string) (kill func(), signal func(syscall.Signal)) {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "log")) //nolint:gosec // a test
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), name, args...) //nolint:gosec // a test
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kill = sync.OnceFunc(func() {
		_ = cmd.Process.Signal(syscall.SIGKILL) // as a power cut
		_ = cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(f.Name())
			t.Logf("%s %v:\n%s", name, args, b[max(0, len(b)-3000):])
		}
	})
	t.Cleanup(kill)
	return kill, func(s syscall.Signal) { _ = cmd.Process.Signal(s) }
}

func rigIP(n int) string { return "127.0.0." + strconv.Itoa(n) }

func rigCLI(t *testing.T, n int, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), "valkey-cli", append([]string{"-h", rigIP(n), "-a", rigPW, "--no-auth-warning", "-n", "1"}, args...)...).CombinedOutput() //nolint:gosec // a test
	if err != nil {
		return err.Error()
	}
	return strings.TrimSpace(string(out))
}

// startDB starts the session database of a node, empty.
func startDB(t *testing.T, n int) (kill func()) {
	t.Helper()
	kill, _ = startDBSignal(t, n)
	return kill
}

func startDBSignal(t *testing.T, n int) (kill func(), signal func(syscall.Signal)) {
	t.Helper()
	kill, signal = rigChild(t, "valkey-server", "--bind", rigIP(n), "--port", "6379", "--requirepass", rigPW, "--save", "", "--appendonly", "no", "--notify-keyspace-events", "KEA")
	for i := 0; i < 100; i++ {
		if rigCLI(t, n, "ping") == "PONG" {
			return kill, signal
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the session database does not answer")
	return nil, nil
}

func startDBs(t *testing.T) (killOne func()) {
	t.Helper()
	killOne = startDB(t, 1)
	startDB(t, 2)
	return killOne
}

// mediaNode is a node of the rig: its relay, and what osbc-ha runs for its sessions when it has that.
type mediaNode struct {
	t     *testing.T
	n     int
	ng    *relay.Client
	role  atomic.Int32
	owner *MediaOwner
	kill  func()
	stop  func()
}

type nodeWith struct {
	keep  bool // the keeper of the sessions
	delay int  // the relay's delete-delay
	ports [2]int
}

func startNode(t *testing.T, n int, role Role, w nodeWith) *mediaNode {
	t.Helper()
	ip := rigIP(n)
	if w.ports[0] == 0 {
		w.ports = [2]int{20000, 31999}
	}
	m := &mediaNode{t: t, n: n, ng: &relay.Client{Addr: ip + ":22222", TCP: true}}
	m.setRole(role)
	db := func(of int) string { return rigPW + "@" + rigIP(of) + ":6379/1" }
	m.kill, _ = rigChild(t, "rtpengine", "--foreground", "--log-stderr", "--log-level=5", "--table=-1", "--interface="+ip, "--listen-ng="+ip+":22222", "--listen-tcp-ng="+ip+":22222",
		"--port-min="+strconv.Itoa(w.ports[0]), "--port-max="+strconv.Itoa(w.ports[1]), "--timeout=43500", "--silent-timeout=43500", "--final-timeout=43960",
		"--delete-delay="+strconv.Itoa(w.delay), "--redis="+db(n), "--redis-write="+db(3-n), "--subscribe-keyspace=1", "--no-redis-required",
		"--redis-allowed-errors=3", "--redis-disable-time=15", "--redis-cmd-timeout=150", "--redis-connect-timeout=150")
	m.until("the relay answers", func() bool { _, err := m.ng.List(context.Background()); return err == nil })
	m.stop = func() {}
	if w.keep {
		ctx, cancel := context.WithCancel(context.Background())
		logf := func(f string, a ...any) { t.Logf("node %d: "+f, append([]any{n}, a...)...) }
		m.owner = NewMediaOwner(ip+":22222", m.roleNow, func(ok bool, why string) {
			if !ok {
				t.Errorf("node %d: %s", n, why)
			}
		}, logf)
		var wg sync.WaitGroup
		wg.Go(func() { m.owner.Run(ctx) })
		m.stop = sync.OnceFunc(func() { cancel(); wg.Wait() })
		t.Cleanup(m.stop)
	}
	return m
}

func (m *mediaNode) roleNow() Role  { return Role(m.role.Load()) }
func (m *mediaNode) setRole(r Role) { m.role.Store(int32(r)) } //nolint:gosec // a small number

func (m *mediaNode) until(what string, ok func() bool) {
	m.t.Helper()
	for end := time.Now().Add(100 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			own, foreign, err := m.counts()
			m.t.Fatalf("node %d: %s: not in 100 s (own %d, the peer's %d, %v)", m.n, what, own, foreign, err)
		}
	}
}

func (m *mediaNode) counts() (own, foreign int, err error) {
	return sessionCounts(context.Background(), m.ng.CLI)
}

// knows waits until the relay has the call with its answer: the peer writes it at the offer, and again at the answer.
func (m *mediaNode) knows(id string) {
	m.t.Helper()
	m.until("the answered call is loaded", func() bool {
		ans, err := m.ng.Do(context.Background(), map[string]any{"command": "query", "call-id": id})
		tags, _ := ans["tags"].(map[string]any)
		return err == nil && tags["t"] != nil
	})
}

// has waits until the relay owns and holds that many sessions.
func (m *mediaNode) has(own, foreign int) {
	m.t.Helper()
	m.until(fmt.Sprintf("%d sessions of its own and %d of the peer", own, foreign), func() bool { o, f, err := m.counts(); return err == nil && o == own && f == foreign })
}

func (m *mediaNode) do(cmd map[string]any) map[string]any {
	m.t.Helper()
	ans, err := m.ng.Do(context.Background(), cmd)
	if err != nil {
		m.t.Fatalf("node %d: %v: %v", m.n, cmd["command"], err)
	}
	return ans
}

func rigSDP(port int) string {
	return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\n", port)
}

var mediaPortRe = regexp.MustCompile(`m=audio (\d+)`)

func portIn(t *testing.T, ans map[string]any) int {
	t.Helper()
	sdp, _ := ans["sdp"].(string)
	m := mediaPortRe.FindStringSubmatch(sdp)
	if m == nil {
		t.Fatalf("no media port in %q", sdp)
	}
	p, _ := strconv.Atoi(m[1])
	return p
}

// call sets a call up on the node and returns the port at which the caller sends.
func (m *mediaNode) call(id string, caller, callee int, extra ...any) int {
	m.t.Helper()
	offer := map[string]any{"command": "offer", "call-id": id, "from-tag": "f", "ICE": "remove", "sdp": rigSDP(caller)}
	answer := map[string]any{"command": "answer", "call-id": id, "from-tag": "f", "to-tag": "t", "ICE": "remove", "sdp": rigSDP(callee)}
	for i := 0; i+1 < len(extra); i += 2 {
		offer[extra[i].(string)], answer[extra[i].(string)] = extra[i+1], extra[i+1]
	}
	m.do(offer)
	return portIn(m.t, m.do(answer))
}

func (m *mediaNode) end(id string) { m.do(map[string]any{"command": "delete", "call-id": id}) }

func (m *mediaNode) ports() int {
	m.t.Helper()
	b, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		m.t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 {
			addr, port, _ := strings.Cut(f[1], ":")
			if p, err := strconv.ParseInt(port, 16, 32); err == nil && p >= 20000 && p <= 31999 && p != 22222 && addr == fmt.Sprintf("%02X00007F", m.n) {
				n++
			}
		}
	}
	return n
}

// The calls a node took over end there like any other: their sessions and ports are given back at once. The first part is the fault, so that the test is known to
// see it: a relay that nobody told, with the delay that was configured, answers "ok" and keeps them.
func TestTheSessionsOfCallsThatWereTakenOverEndWithTheCalls(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, fixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "the fault", true: "fixed"}[fixed], func(t *testing.T) {
			startDBs(t)
			w := nodeWith{keep: fixed}
			if !fixed {
				w.delay = 5
			}
			a, b := startNode(t, 1, Active, w), startNode(t, 2, Standby, w)
			for i := 0; i < 5; i++ {
				a.call("c"+strconv.Itoa(i), 40000, 40002)
			}
			b.has(0, 5)
			a.stop()
			a.kill()
			b.setRole(Active)
			if !fixed {
				for i := 0; i < 5; i++ {
					b.end("c" + strconv.Itoa(i))
				}
				time.Sleep(8 * time.Second)
				if _, foreign, err := b.counts(); err != nil || foreign != 5 {
					t.Fatalf("the relay has %d sessions (%v): the fault this test is for is not there", foreign, err)
				}
				return
			}
			b.has(5, 0)
			if n := b.ports(); n != 20 {
				t.Errorf("%d ports for 5 calls", n)
			}
			for i := 0; i < 5; i++ {
				b.end("c" + strconv.Itoa(i))
			}
			b.has(0, 0)
			b.until("the ports are back", func() bool { return b.ports() == 0 })
		})
	}
}

func sendRTP(c *net.UDPConn, node, port, from, n int) {
	for i := from; i < from+n; i++ {
		pkt := make([]byte, 172)
		pkt[0], pkt[2], pkt[3], pkt[11] = 0x80, byte(i>>8), byte(i), 1                          //nolint:gosec // a sequence number
		_, _ = c.WriteToUDP(pkt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, byte(node)), Port: port}) //nolint:gosec // 1 or 2
		time.Sleep(2 * time.Millisecond)
	}
}

// After a switchover the old node still runs and still does things with the calls, like ending its recordings. None of it may touch the session on the new node: not
// what was added to it there, not its audio.
func TestTheNodeThatGaveACallUpCannotTouchItAnyMore(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, fixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "the fault", true: "fixed"}[fixed], func(t *testing.T) {
			startDBs(t)
			a, b := startNode(t, 1, Active, nodeWith{keep: fixed}), startNode(t, 2, Standby, nodeWith{keep: fixed})
			caller, callee, rec := rigUDP(t), rigUDP(t), rigUDP(t)
			p := a.call("c", udpPort(caller), udpPort(callee))
			b.knows("c")
			a.setRole(Standby)
			b.setRole(Active)
			if fixed {
				b.has(1, 0)
				a.has(0, 1)
			}
			sendRTP(caller, 2, p, 0, 20)
			if n := heardPackets(callee); n != 20 {
				t.Fatalf("%d of 20 packets came through the node that took over", n)
			}
			// a recording on the new node
			// (made as osbc-siprec makes it for a call that was taken over: a leg of its own, connected as a listener)
			b.do(map[string]any{"command": "create", "call-id": "c", "from-tag": "rec", "transport-protocol": "RTP/AVP", "ICE": "remove", "DTLS": "off", "SDES": "off",
				"rtcp-mux": []any{"demux"}, "media": []any{map[string]any{"type": "audio", "codec": []any{"PCMU"}}}})
			b.do(map[string]any{"command": "create answer", "call-id": "c", "from-tag": "rec", "sdp": rigSDP(udpPort(rec)) + "a=recvonly\r\n", "flags": []any{"asymmetric"}})
			b.do(map[string]any{"command": "connect", "call-id": "c", "from-tags": []any{"f"}, "to-tag": "rec", "flags": []any{"directional"}})
			sendRTP(caller, 2, p, 20, 20)
			if n := heardPackets(rec); n != 20 {
				t.Fatalf("%d of 20 packets were copied", n)
			}
			heardPackets(callee)
			// the old node writes the call, over and over, while it is up on the new one, and ends its own copy of it
			done := make(chan struct{})
			go func() { defer close(done); sendRTP(caller, 2, p, 40, 300) }()
			for i := 0; i < 5; i++ {
				time.Sleep(100 * time.Millisecond)
				a.do(map[string]any{"command": "offer", "call-id": "c", "from-tag": "f", "ICE": "remove", "sdp": rigSDP(udpPort(caller))})
			}
			a.do(map[string]any{"command": "delete", "call-id": "c", "delete-delay": int64(0)})
			<-done
			through, copied := heardPackets(callee), heardPackets(rec)
			t.Logf("of 300 packets %d came through and %d were copied", through, copied)
			if !fixed {
				if copied == 300 {
					t.Fatal("the fault this test is for is not there")
				}
				return
			}
			if through != 300 || copied != 300 {
				t.Errorf("of 300 packets %d came through and %d were copied", through, copied)
			}
			b.has(1, 0)
			b.end("c")
			b.has(0, 0)
		})
	}
}

// A node that comes back loads the sessions from the database of the node that serves the calls, as its own, and deletes there what it cannot load. To a relay that
// holds the calls as the peer's that is the end of a call that is up: this is one way a call that was carried over lost its audio some seconds after the takeover.
func TestANodeThatComesBackDoesNotEndTheCallsThatAreUp(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, fixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "the fault", true: "fixed"}[fixed], func(t *testing.T) {
			startDBs(t)
			w := nodeWith{keep: fixed, ports: [2]int{20000, 20003}}
			a, b := startNode(t, 1, Active, w), startNode(t, 2, Standby, w)
			caller, callee := rigUDP(t), rigUDP(t)
			p := a.call("c", udpPort(caller), udpPort(callee))
			b.knows("c")
			a.stop()
			a.kill()
			b.setRole(Active)
			if fixed {
				b.has(1, 0)
			}
			sendRTP(caller, 2, p, 0, 20)
			if n := heardPackets(callee); n != 20 {
				t.Fatalf("%d of 20 packets came through after the takeover", n)
			}
			// something on node 1 has the port of the call when its relay starts
			held, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = held.Close() }()
			startNode(t, 1, Standby, w)
			time.Sleep(time.Second)
			sendRTP(caller, 2, p, 20, 50)
			n := heardPackets(callee)
			t.Logf("%d of 50 packets came through after the other node was back", n)
			if fixed && n != 50 {
				t.Error("the call lost its audio")
			}
			if !fixed && n != 0 {
				t.Error("the fault this test is for is not there")
			}
		})
	}
}

// The old node's relay ends its copy of a call some day (a time-out, or its reaper) and then deletes it in the database of the new node, when nobody could tell it that
// the calls are not its own any more. The new node's relay must not end the call that is up, also when it was started again in between.
func TestTheEndOfTheOldNodesCopyDoesNotEndTheCall(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, restarted := range []bool{false, true} {
		t.Run(map[bool]string{false: "as it was", true: "the new node's relay was restarted"}[restarted], func(t *testing.T) {
			startDBs(t)
			a, b := startNode(t, 1, Active, nodeWith{}), startNode(t, 2, Standby, nodeWith{keep: true})
			caller, callee := rigUDP(t), rigUDP(t)
			p := a.call("c", udpPort(caller), udpPort(callee))
			b.knows("c")
			b.setRole(Active)
			b.has(1, 0)
			if restarted {
				b.stop()
				b.kill()
				b = startNode(t, 2, Active, nodeWith{keep: true})
				b.has(1, 0)
			}
			a.do(map[string]any{"command": "delete", "call-id": "c", "delete-delay": int64(0)})
			a.has(0, 0)
			time.Sleep(500 * time.Millisecond)
			b.has(1, 0)
			sendRTP(caller, 2, p, 0, 50)
			if n := heardPackets(callee); n != 50 {
				t.Errorf("%d of 50 packets came through", n)
			}
		})
	}
}

// The command writes every session to the peer. Its time is bounded, and calls are set up meanwhile, also when the peer has lost its power: its database then gives no
// answer at all (it is stopped here), and no refusal either.
func TestManySessionsAreTakenOverInAFewSecondsAndCallsGoOn(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, silent := range []bool{false, true} {
		t.Run(map[bool]string{false: "a switchover", true: "the peer has lost its power"}[silent], func(t *testing.T) {
			startDB(t, 2)
			_, signal := startDBSignal(t, 1)
			keep := nodeWith{keep: true, ports: [2]int{23000, 60000}}
			a, b := startNode(t, 1, Active, keep), startNode(t, 2, Standby, keep)
			const calls = 6000
			for i := 0; i < calls; i++ {
				a.call("c"+strconv.Itoa(i), 40000, 40002)
			}
			b.has(0, calls)
			start := time.Now()
			if silent {
				a.stop()
				signal(syscall.SIGSTOP)
				defer signal(syscall.SIGCONT)
				a.kill()
			} else {
				a.setRole(Standby)
				a.has(0, calls)
				t.Logf("%d sessions given up in %s", calls, time.Since(start))
			}
			start = time.Now()
			b.setRole(Active)
			udp := &relay.Client{Addr: rigIP(2) + ":22222", Timeout: 20 * time.Second} // as the signalling service asks
			worst, took, n := time.Duration(0), time.Duration(0), 0
			for ; took == 0 || time.Since(start) < 5*time.Second; n++ {
				at := time.Now()
				if _, err := udp.Do(context.Background(), map[string]any{"command": "offer", "call-id": "new" + strconv.Itoa(n), "from-tag": "f", "ICE": "remove", "sdp": rigSDP(40000)}); err != nil {
					t.Fatal(err)
				}
				worst = max(worst, time.Since(at))
				if _, foreign, err := b.counts(); err == nil && foreign == 0 && took == 0 {
					took = time.Since(start)
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Logf("%d sessions taken over in %s; the slowest of %d offers meanwhile %s", calls, took, n, worst)
			if took > 20*time.Second || worst > 2*time.Second {
				t.Error("too slow")
			}
		})
	}
}

func rigUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadBuffer(1 << 20)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func udpPort(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }

// heardPackets counts what has come to a socket, until it is quiet.
func heardPackets(c *net.UDPConn) int {
	buf := make([]byte, 2048)
	for n := 0; ; n++ {
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, _, err := c.ReadFromUDP(buf); err != nil {
			return n
		}
	}
}
