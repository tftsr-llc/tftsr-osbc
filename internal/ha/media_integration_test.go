// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package ha

import (
	"context"
	"fmt"
	"net"
	"net/netip"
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
	t           *testing.T
	n           int
	ng          *relay.Client
	role        atomic.Int32
	owner       *MediaOwner
	missing     atomic.Int64 // the calls without a session here, as last found, and the highest there were, of them emergency calls
	most        atomic.Int64
	urgent      atomic.Int64
	peerKnown   atomic.Bool // what the standby reported to this node
	peerMissing atomic.Int64
	kept        atomic.Int64 // sessions that stay in doubt
	kill        func()
	stop        func()
}

type nodeWith struct {
	keep bool // the keeper and the comparison of the sessions
	// fresh says that the signalling service of the node was started with it, as after a power cut; otherwise it has run since long before
	fresh bool
	delay int // the relay's delete-delay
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
		at := func(of int) netip.AddrPort { return netip.MustParseAddrPort(rigIP(of) + ":6379") }
		since := time.Now()
		if !w.fresh {
			since = since.Add(-time.Hour)
		}
		same := &SessionSync{Relay: m.ng, Own: at(n), Peer: at(3 - n), Password: rigPW, Role: m.roleNow, Push: m.owner.Push, Logf: logf, Now: time.Now,
			Dialogs:   func() (KnownCalls, error) { return KnownCalls{Since: since, At: time.Now()}, nil },
			Kept:      func(n int) { m.kept.Store(int64(n)) },
			PeerFound: func(known bool, missing, _ int) { m.peerKnown.Store(known); m.peerMissing.Store(int64(missing)) },
			Found: func(_ bool, missing, emergency int) {
				m.missing.Store(int64(missing))
				m.most.Store(max(m.most.Load(), int64(missing)))
				m.urgent.Store(max(m.urgent.Load(), int64(emergency)))
			}}
		var wg sync.WaitGroup
		wg.Go(func() { m.owner.Run(ctx) })
		wg.Go(func() { same.Run(ctx) })
		probe := &SessionProbe{Addr: at(3 - n), Password: rigPW, Fresh: m.owner.Push}
		wg.Go(func() { keepSessions(ctx, probe.Probe, sessionProbeEvery, func(bool, string) {}) })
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

// A leftover on the standby holds the port that the active node gives to a new call: the standby cannot load the call, and after a takeover it had no audio. The
// relays have the ports of one call only, so that there is no other port to be had. The call is an emergency call, and the alarm has to know.
func TestALeftoverOnTheStandbyDoesNotCostACallItsAudio(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, fixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "the fault", true: "fixed"}[fixed], func(t *testing.T) {
			startDBs(t)
			w := nodeWith{keep: fixed, ports: [2]int{20000, 20003}}
			a, b := startNode(t, 1, Active, w), startNode(t, 2, Standby, w)
			b.call("left", 40000, 40002, "flags", []any{"no-redis-update"})
			if _, foreign, err := a.counts(); err != nil || foreign != 0 {
				t.Fatalf("the leftover is on the active node too (%v)", err)
			}
			caller, callee := rigUDP(t), rigUDP(t)
			p := a.call("live", udpPort(caller), udpPort(callee), "label", relay.EmergencyLabel)
			loaded := func() bool { _, err := b.ng.Query(context.Background(), "live"); return err == nil }
			if !fixed {
				time.Sleep(3 * time.Second)
				if loaded() {
					t.Fatal("the fault this test is for is not there")
				}
				return
			}
			b.until("the call that is up is loaded", loaded)
			b.until("the alarm is over", func() bool { return b.most.Load() > 0 && b.missing.Load() == 0 })
			if b.most.Load() != 1 || b.urgent.Load() != 1 {
				t.Errorf("%d calls were missing, %d of them emergency calls", b.most.Load(), b.urgent.Load())
			}
			if _, err := b.ng.Query(context.Background(), "left"); err == nil {
				t.Error("the leftover is still there")
			}
			a.stop()
			a.kill()
			b.setRole(Active)
			b.has(1, 0)
			sendRTP(caller, 2, p, 0, 50)
			if n := heardPackets(callee); n != 50 {
				t.Errorf("%d of 50 packets came through after the takeover", n)
			}
		})
	}
}

// The role goes there and back, with a node that was away in between: every call that is up is known to whichever node is the standby, and ends on both.
func TestTheSessionsFollowTheRoleThereAndBack(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	killDB := startDBs(t)
	keep := nodeWith{keep: true}
	a, b := startNode(t, 1, Active, keep), startNode(t, 2, Standby, keep)
	for i := 0; i < 6; i++ {
		a.call("c"+strconv.Itoa(i), 40000, 40002)
	}
	b.has(0, 6)
	// both active for a moment
	b.setRole(Active)
	b.has(6, 0)
	a.setRole(Standby)
	a.has(0, 6)
	time.Sleep(syncEvery + time.Second) // the new active node has looked at its sessions
	b.end("c0")
	a.has(0, 5)
	b.has(5, 0)
	// and back
	b.setRole(Standby)
	a.setRole(Active)
	a.has(5, 0)
	b.has(0, 5)
	a.end("c1")
	b.has(0, 4)
	// node 1 dies with its database, and comes back empty while node 2 serves the calls
	a.stop()
	a.kill()
	killDB()
	b.setRole(Active)
	b.has(4, 0)
	time.Sleep(syncEvery + time.Second)
	b.end("c2")
	time.Sleep(syncEvery + time.Second) // and has seen that the session ended
	startDB(t, 1)
	a = startNode(t, 1, Standby, nodeWith{keep: true, fresh: true}) // its signalling service has lost its dialogs with the power
	b.owner.Push()                                                  // as the probe of the database does when it finds it empty
	b.until("the calls are in the other database", func() bool { return rigCLI(t, 1, "dbsize") == "3" })
	// node 2 has removed the texts of the calls it ended from its own database: node 1, which loads that one too when it starts, gets no session of an ended call
	a.has(0, 3)
	b.has(3, 0)
	a.setRole(Active)
	b.setRole(Standby)
	a.has(3, 0)
	b.has(0, 3)
	for _, id := range []string{"c3", "c4", "c5"} {
		if _, err := a.ng.Query(context.Background(), id); err != nil {
			t.Errorf("%s is lost: %v", id, err)
		}
	}
	// the time of creation that a text of this relay carries is read (it is what a release without a session in the relay goes by)
	if made := createdOf(rigCLI(t, 2, "get", "c3")); time.Since(made) < 0 || time.Since(made) > 10*time.Minute {
		t.Errorf("made %s: %s", made, rigCLI(t, 2, "get", "c3"))
	}
	b.until("no text of an ended call is left in the database", func() bool { return rigCLI(t, 2, "dbsize") == "3" })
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

// A new version of a call (here with a second stream) that cannot be loaded, because something on the standby has one of its ports, leaves the version that was there,
// and the call has the audio it had. It is counted as missing until it is loaded, and that is tried again.
func TestAVersionThatCannotBeLoadedDoesNotCostTheOneThatIsThere(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	startDBs(t)
	w := nodeWith{keep: true, ports: [2]int{20000, 20007}}
	a, b := startNode(t, 1, Active, w), startNode(t, 2, Standby, w)
	caller, callee := rigUDP(t), rigUDP(t)
	p := a.call("c", udpPort(caller), udpPort(callee))
	b.knows("c")
	// all ports that the standby has left are taken
	var held []*net.UDPConn
	for port := 20000; port <= 20007; port++ {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port}); err == nil {
			held = append(held, c)
		}
	}
	if len(held) != 4 {
		t.Fatalf("%d ports are free on the standby", len(held))
	}
	time.Sleep(1100 * time.Millisecond) // the versions are told apart by the second
	video := fmt.Sprintf("m=video %d RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n", 40010)
	a.do(map[string]any{"command": "offer", "call-id": "c", "from-tag": "f", "to-tag": "t", "ICE": "remove", "sdp": rigSDP(udpPort(caller)) + video})
	a.do(map[string]any{"command": "answer", "call-id": "c", "from-tag": "f", "to-tag": "t", "ICE": "remove", "sdp": rigSDP(udpPort(callee)) + video})
	time.Sleep(time.Second)
	b.has(0, 1)
	b.until("the alarm is raised", func() bool { return b.missing.Load() == 1 })
	b.has(0, 1)
	sendRTP(caller, 2, p, 0, 50)
	if n := heardPackets(callee); n != 50 {
		t.Errorf("%d of 50 packets come through in the version that was there", n)
	}
	for _, c := range held {
		_ = c.Close()
	}
	b.until("the new version is loaded and the alarm is over", func() bool { return b.missing.Load() == 0 && b.ports() == 8 })
}

// While the database of the standby does not answer, the relay writes nothing and, once it answers again, does not write what it left out. The calls that were set up in
// that time are written then, the active node knows how many are missing until they are there, and after a takeover they have audio.
func TestCallsMadeWhileTheOtherDatabaseWasAwayReachTheStandby(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, fixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "the fault", true: "fixed"}[fixed], func(t *testing.T) {
			startDB(t, 1)
			_, signal := startDBSignal(t, 2)
			a, b := startNode(t, 1, Active, nodeWith{keep: fixed}), startNode(t, 2, Standby, nodeWith{keep: fixed})
			a.call("before", 40000, 40002)
			b.knows("before")
			if fixed {
				a.until("the standby reports that nothing is missing", func() bool { return a.peerKnown.Load() && a.peerMissing.Load() == 0 })
			}
			signal(syscall.SIGSTOP)
			caller, callee := rigUDP(t), rigUDP(t)
			port := 0
			for i := range 6 {
				port = a.call("away"+strconv.Itoa(i), udpPort(caller), udpPort(callee))
			}
			signal(syscall.SIGCONT)
			if !fixed {
				time.Sleep(25 * time.Second)
				if ids, err := b.ng.List(context.Background()); err != nil || len(ids) > 5 {
					t.Fatalf("the fault this test is for is not there: %v %v", ids, err)
				}
				return
			}
			start := time.Now()
			a.until("the active node knows that calls are missing", func() bool { return a.peerMissing.Load() > 0 })
			b.has(0, 7)
			a.until("and that they are there now", func() bool { return a.peerKnown.Load() && a.peerMissing.Load() == 0 })
			t.Logf("complete %s after the database answered", time.Since(start))
			b.knows("away5")
			a.stop()
			a.kill()
			b.setRole(Active)
			b.has(7, 0)
			sendRTP(caller, 2, port, 0, 50)
			if n := heardPackets(callee); n != 50 {
				t.Errorf("%d of 50 packets came through after the takeover", n)
			}
		})
	}
}

// The standby loses its power, or only its database is restarted, while calls are up, more calls are made while it is away (the first of them before the relay gives the
// database up, the rest after), and nothing is said in any of them any more. When the pair says that the standby has the media of all calls, that is so: the other node
// can lose its power, and every call goes on in both directions. In the lab every call of the first two kinds was silent after that.
func TestCallsThatAreUpSurviveTheLossOfOneNodeAndThenOfTheOther(t *testing.T) {
	if !mediaRig(t) {
		return
	}
	for _, all := range []bool{true, false} {
		t.Run(map[bool]string{true: "the standby loses its power", false: "only its database is restarted"}[all], func(t *testing.T) {
			startDB(t, 1)
			killDB := startDB(t, 2)
			keep := nodeWith{keep: true}
			a, b := startNode(t, 1, Active, keep), startNode(t, 2, Standby, keep)
			type leg struct {
				caller, callee *net.UDPConn
				atCaller       int
				atCallee       int
			}
			var legs []leg
			call := func() {
				l := leg{caller: rigUDP(t), callee: rigUDP(t)}
				id := "c" + strconv.Itoa(len(legs))
				offer := a.do(map[string]any{"command": "offer", "call-id": id, "from-tag": "f", "ICE": "remove", "sdp": rigSDP(udpPort(l.caller))})
				l.atCallee = portIn(t, offer)
				l.atCaller = portIn(t, a.do(map[string]any{"command": "answer", "call-id": id, "from-tag": "f", "to-tag": "t", "ICE": "remove", "sdp": rigSDP(udpPort(l.callee))}))
				legs = append(legs, l)
			}
			for range 5 {
				call()
			}
			b.knows("c4")
			a.until("the pair is complete", func() bool { return a.peerKnown.Load() && a.peerMissing.Load() == 0 })
			if all {
				b.stop()
				b.kill()
			}
			killDB()
			for range 10 {
				call()
			}
			time.Sleep(20 * time.Second) // longer than the relay leaves the database alone, and than the probe's pause
			n := len(legs)
			a.until("the pair is not said to be complete", func() bool { return !a.peerKnown.Load() || a.peerMissing.Load() > 0 || !all })
			start := time.Now()
			startDB(t, 2)
			if all {
				b = startNode(t, 2, Standby, keep)
			}
			a.until("the texts of the calls are in the database again", func() bool { return rigCLI(t, 2, "dbsize") == strconv.Itoa(n) })
			b.has(0, n)
			a.until("the pair is complete again", func() bool { return a.peerKnown.Load() && a.peerMissing.Load() == 0 })
			t.Logf("complete %s after the database was back", time.Since(start))
			a.stop()
			a.kill()
			b.setRole(Active)
			b.has(n, 0)
			for i, l := range legs {
				sendRTP(l.caller, 2, l.atCaller, 0, 20)
				sendRTP(l.callee, 2, l.atCallee, 0, 20)
				if to, from := heardPackets(l.callee), heardPackets(l.caller); to != 20 || from != 20 {
					t.Errorf("call %d: %d and %d of 20 packets came through", i, to, from)
				}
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
