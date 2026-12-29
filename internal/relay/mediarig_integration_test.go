// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package relay

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // SRTP's own algorithm (RFC 3711)
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// The rig of the media source tests: one container of the SBC image with no network, in which this test binary runs again and starts the media relay (and, for
// a takeover, the session database) as its children. Every address of 127.0.0.0/8 is there, so a stranger can have an address of its own.

const inMediaRig = "OSBC_MEDIASOURCE_RIG"

// mediaRig says whether the test runs in the container. On the host it runs the test there, passes its result on and returns false: the caller then returns.
func mediaRig(t *testing.T) bool {
	t.Helper()
	if os.Getenv(inMediaRig) != "" {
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
	bin := filepath.Join(t.TempDir(), "relay.test")
	run("go", []string{"GOOS=linux", "CGO_ENABLED=0", "GOARCH=" + arch}, "test", "-c", "-tags", "integration", "-o", bin, ".")
	name := "osbc-mediasource-rig-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec,noctx // cleanup after the test's context
	run("docker", nil, "run", "-d", "--rm", "--network", "none", "--cpus", "2", "--name", name, image, "sleep", "900")
	run("docker", nil, "cp", bin, name+":/relay.test")
	t.Log(run("docker", nil, "exec", "-e", inMediaRig+"=1", name, "/relay.test", "-test.run", "^"+t.Name()+"$", "-test.v", "-test.timeout", "10m"))
	return false
}

// rigChild starts a program that ends with the test, its output in a file.
func rigChild(t *testing.T, name string, args ...string) (kill func(), log func() string) {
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
			_ = cmd.Process.Signal(syscall.SIGKILL) // as a power cut
			_ = cmd.Wait()
			_ = f.Close()
		}
	}
	t.Cleanup(kill)
	return kill, func() string { b, _ := os.ReadFile(path); return string(b) } //nolint:gosec // a test
}

func rigSessionDB(t *testing.T) {
	t.Helper()
	rigChild(t, "valkey-server", "--bind", "127.0.0.1", "--port", "6379", "--save", "", "--appendonly", "no", "--notify-keyspace-events", "KEA")
	for i := 0; i < 100; i++ {
		if out, err := exec.CommandContext(context.Background(), "valkey-cli", "ping").Output(); err == nil && strings.TrimSpace(string(out)) == "PONG" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the session database does not answer")
}

// rigRelay starts the relay of a node (1 or 2) of a pair, or of a single SBC (0), with the options the renderer gives it that matter here.
func rigRelay(t *testing.T, node int, extra ...string) (ng *Client, kill func(), log func() string) {
	t.Helper()
	args := []string{"--foreground", "--log-stderr", "--log-level=6", "--table=-1", "--interface=127.0.0.1", "--listen-ng=127.0.0.1:22222", "--listen-tcp-ng=127.0.0.1:22222",
		"--port-min=20000", "--port-max=27999", "--timeout=3600", "--silent-timeout=3600", "--delete-delay=0"}
	args = append(args, extra...)
	if node != 0 {
		args = append(args, "--redis=127.0.0.1:6379/"+strconv.Itoa(node), "--redis-write=127.0.0.1:6379/"+strconv.Itoa(3-node), "--subscribe-keyspace="+strconv.Itoa(node), "--no-redis-required")
	}
	kill, log = rigChild(t, "rtpengine", args...)
	ng = &Client{Addr: "127.0.0.1:22222"}
	for i := 0; i < 200; i++ {
		if _, err := ng.Do(context.Background(), map[string]any{"command": "list", "limit": int64(1)}); err == nil {
			return ng, kill, log
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the relay does not answer:\n%s", log())
	return nil, nil, nil
}

// srtpSide protects or opens the packets of one direction (AES_CM_128_HMAC_SHA1_80, the first 65536 packets: no rollover).
type srtpSide struct {
	block cipher.Block
	salt  [14]byte
	auth  []byte
}

func newSRTPSide(t *testing.T, inline string) *srtpSide {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(inline)
	if err != nil || len(raw) != 30 {
		t.Fatalf("the key %q: %v", inline, err)
	}
	master, _ := aes.NewCipher(raw[:16])
	derive := func(label byte, n int) []byte {
		var iv [16]byte
		copy(iv[:], raw[16:])
		iv[7] ^= label
		out := make([]byte, n)
		cipher.NewCTR(master, iv[:]).XORKeyStream(out, out)
		return out
	}
	s := &srtpSide{auth: derive(1, 20)}
	s.block, _ = aes.NewCipher(derive(0, 16))
	copy(s.salt[:], derive(2, 14))
	return s
}

func (s *srtpSide) crypt(p []byte) {
	var iv [16]byte
	copy(iv[:], s.salt[:])
	for i := 0; i < 4; i++ {
		iv[4+i] ^= p[8+i]
	}
	iv[12] ^= p[2]
	iv[13] ^= p[3]
	cipher.NewCTR(s.block, iv[:]).XORKeyStream(p[12:], p[12:])
}

func (s *srtpSide) tag(p []byte) []byte {
	m := hmac.New(sha1.New, s.auth)
	m.Write(p)
	m.Write([]byte{0, 0, 0, 0})
	return m.Sum(nil)[:10]
}

func (s *srtpSide) seal(p []byte) []byte {
	p = append([]byte(nil), p...)
	s.crypt(p)
	return append(p, s.tag(p)...)
}

func (s *srtpSide) open(p []byte) ([]byte, bool) {
	if len(p) < 22 {
		return nil, false
	}
	body, tag := append([]byte(nil), p[:len(p)-10]...), p[len(p)-10:]
	if !hmac.Equal(tag, s.tag(body)) {
		return nil, false
	}
	s.crypt(body)
	return body, true
}

// party is one end of a call of the rig, or a stranger: a socket that keeps what it is sent.
type party struct {
	t    *testing.T
	conn *net.UDPConn
	mark byte // what its audio is made of
	ssrc uint32
	seq  int
	out  *srtpSide // its own key: what it sends
	in   *srtpSide // the relay's key: what it is sent
}

func listenAt(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(addr)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newParty(t *testing.T, addr string, mark byte) *party {
	t.Helper()
	return &party{t: t, conn: listenAt(t, addr), mark: mark, ssrc: uint32(mark)}
}

func (p *party) port() int { return p.conn.LocalAddr().(*net.UDPAddr).Port }

// packet is the n-th packet the party sends.
func (p *party) packet(n int) []byte {
	b := make([]byte, 172)
	b[0] = 0x80
	binary.BigEndian.PutUint16(b[2:], uint16(n))     //nolint:gosec // a sequence number wraps
	binary.BigEndian.PutUint32(b[4:], uint32(n*160)) //nolint:gosec // as above
	binary.BigEndian.PutUint32(b[8:], p.ssrc)
	for i := 12; i < len(b); i++ {
		b[i] = p.mark
	}
	if p.out != nil {
		b = p.out.seal(b)
	}
	return b
}

func (p *party) sendTo(port int) {
	p.send(p.packet(p.seq), port)
	p.seq++
}

func (p *party) send(b []byte, port int) {
	_, _ = p.conn.WriteToUDP(b, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
}

// drain forgets what has come so far.
func (p *party) drain() {
	buf := make([]byte, 2048)
	_ = p.conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	for {
		if _, _, err := p.conn.ReadFromUDP(buf); err != nil {
			return
		}
	}
}

// heard counts the packets of each mark that come to the socket, from now until done is closed and it is quiet. A packet of an SRTP side that does not open counts
// under 0. It reads while the test sends: see listen.
func (p *party) heard(done <-chan struct{}) map[byte]int {
	got := map[byte]int{}
	buf := make([]byte, 2048)
	for {
		last := false
		select {
		case <-done:
			last = true
		default:
		}
		_ = p.conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, _, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			if last || !errors.Is(err, os.ErrDeadlineExceeded) {
				return got
			}
			continue
		}
		b := buf[:n]
		if p.in != nil {
			var ok bool
			if b, ok = p.in.open(b); !ok {
				got[0]++
				continue
			}
		}
		if len(b) > 12 {
			got[b[12]]++
		}
	}
}

const (
	callerMark   = 0xA1
	calleeMark   = 0xB2
	strangerMark = 0xEE
)

// mediaCall is a call at the relay, made with the words the signalling service sends. guard are the words of the caller's side: they are in every message that
// comes from the caller (the first offer, and what it offers or answers later).
type mediaCall struct {
	t              *testing.T
	ng             *Client
	id, guard      string
	label          string // the caller's label at the relay
	answerGuard    string // the words of the callee's side, in its answers
	caller, callee *party
	forCaller      int // where the caller sends
	forCallee      int // where the callee sends
	version        int
	signalled      string // the address and port of the caller's description, when it is not that of its socket
}

// rigKey is the SDES key of the parties of the rig.
var rigKey = base64.StdEncoding.EncodeToString([]byte("thirty bytes that hide nothing"))

var (
	audioLine  = regexp.MustCompile(`(?m)^m=audio (\d+) `)
	cryptoLine = regexp.MustCompile(`(?m)^a=crypto:\d+ AES_CM_128_HMAC_SHA1_80 inline:([A-Za-z0-9+/=]+)`)
)

func (c *mediaCall) sdp(addr string, port int, key string, attr string) string {
	c.version++
	proto := "RTP/AVP"
	if key != "" {
		proto = "RTP/SAVP"
		key = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:" + key + "\r\n"
	}
	return "v=0\r\no=- 1 " + strconv.Itoa(c.version) + " IN IP4 " + addr + "\r\ns=-\r\nc=IN IP4 " + addr + "\r\nt=0 0\r\nm=audio " + strconv.Itoa(port) + " " + proto + " 0\r\n" + key + "a=" + attr + "\r\n"
}

func (c *mediaCall) ask(cmd string, words string, more map[string]any) string {
	c.t.Helper()
	m := map[string]any{"command": cmd, "call-id": c.id}
	flags := []any{}
	for _, w := range strings.Fields("replace-origin ICE=remove " + words) {
		flags = append(flags, w)
	}
	m["flags"] = flags
	for k, v := range more {
		m[k] = v
	}
	ans, err := c.ng.Do(context.Background(), m)
	if err != nil {
		c.t.Fatalf("%s: %s: %v", c.id, cmd, err)
	}
	s, _ := ans["sdp"].(string)
	return s
}

func audioPort(t *testing.T, sdp string) int {
	t.Helper()
	m := audioLine.FindStringSubmatch(sdp)
	if m == nil {
		t.Fatalf("no audio in %q", sdp)
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// invite is an offer of the caller and the answer of the callee, the first ones or later ones.
func (c *mediaCall) invite(attr, answered string) {
	c.t.Helper()
	c.offer(attr)
	c.answer(answered)
}

func (c *mediaCall) callerAt() (string, int) {
	if c.signalled != "" {
		host, port, _ := net.SplitHostPort(c.signalled)
		n, _ := strconv.Atoi(port)
		return host, n
	}
	a := c.caller.conn.LocalAddr().(*net.UDPAddr)
	return a.IP.String(), a.Port
}

func (c *mediaCall) offer(attr string) {
	c.t.Helper()
	host, port := c.callerAt()
	key := ""
	words := c.guard
	more := map[string]any{"from-tag": "ft"}
	if c.label != "" {
		more["label"] = c.label
	}
	if c.caller.out != nil {
		key = rigKey
		words += " transport-protocol=RTP/AVP"
	}
	more["sdp"] = c.sdp(host, port, key, attr)
	c.forCallee = audioPort(c.t, c.ask("offer", words, more))
}

func (c *mediaCall) answer(attr string) {
	c.t.Helper()
	a := c.callee.conn.LocalAddr().(*net.UDPAddr)
	sdp := c.ask("answer", c.answerGuard, map[string]any{"from-tag": "ft", "to-tag": "tt", "sdp": c.sdp(a.IP.String(), a.Port, "", attr)})
	c.forCaller = audioPort(c.t, sdp)
	if c.caller.out != nil {
		m := cryptoLine.FindStringSubmatch(sdp)
		if m == nil {
			c.t.Fatalf("no key in the answer for the caller:\n%s", sdp)
		}
		c.caller.in = newSRTPSide(c.t, m[1])
	}
}

// newMediaCall sets a call up and answers it.
func newMediaCall(t *testing.T, ng *Client, id, guard string, secure bool, more func(*mediaCall)) *mediaCall {
	t.Helper()
	c := &mediaCall{t: t, ng: ng, id: id, guard: guard, caller: newParty(t, "127.0.0.2", callerMark), callee: newParty(t, "127.0.0.3", calleeMark)}
	if secure {
		c.caller.out = newSRTPSide(t, rigKey)
	}
	if more != nil {
		more(c)
	}
	c.invite("sendrecv", "sendrecv")
	return c
}

const step = 5 * time.Millisecond

// talk has the parties that are named send n packets.
func (c *mediaCall) talk(n int, callerSends, calleeSends bool, strangers ...*party) {
	for i := 0; i < n; i++ {
		if calleeSends {
			c.callee.sendTo(c.forCallee)
		}
		for _, s := range strangers {
			s.sendTo(c.forCaller)
		}
		if callerSends {
			c.caller.sendTo(c.forCaller)
		}
		time.Sleep(step)
	}
}

// listen has everybody forget what came, runs f and says what each heard. Every socket is read while f runs: one that nobody reads keeps only as many packets as
// the kernel's receive buffer holds, and drops the rest.
func (c *mediaCall) listen(f func(), strangers ...*party) (caller, callee map[byte]int, others []map[byte]int) {
	all := append([]*party{c.caller, c.callee}, strangers...)
	for _, p := range all {
		p.drain()
	}
	got := make([]map[byte]int, len(all))
	done := make(chan struct{})
	var wg sync.WaitGroup
	for i, p := range all {
		wg.Go(func() { got[i] = p.heard(done) })
	}
	func() {
		defer wg.Wait()
		defer close(done) // also when f ends the test
		f()
	}()
	return got[0], got[1], got[2:]
}

// The rig loses nothing of what a party is sent while a test sends: what a test says was heard is what the relay sent. A socket that nobody reads keeps only as many
// packets as the kernel's receive buffer holds (167 on an x86-64 Rocky 9 host, fewer than the 800 some cases send).
func TestTheRigKeepsEveryPacketOfALongListen(t *testing.T) {
	a, b := newParty(t, "127.0.0.1", callerMark), newParty(t, "127.0.0.1", calleeMark)
	c := &mediaCall{t: t, caller: a, callee: b}
	const n = 800
	caller, _, _ := c.listen(func() {
		for range n {
			b.sendTo(a.port())
			time.Sleep(time.Millisecond)
		}
	})
	if caller[calleeMark] != n {
		t.Errorf("%d of %d packets were heard", caller[calleeMark], n)
	}
}
