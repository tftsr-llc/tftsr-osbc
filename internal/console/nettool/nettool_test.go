// SPDX-License-Identifier: AGPL-3.0-only

package nettool

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// hostile is what a far end could send to take over a terminal.
const hostile = "\x1b]0;owned\x07\x1b[2J\x1bP1$r\x9b31m220 ftp\r\n\x00$(reboot)`id`"

// patience is how long a test waits for what has to come: a loaded machine takes long for little. Where nothing comes the test says soon, and
// aWhile where something comes after a first wait that has to pass.
const (
	patience = time.Minute
	soon     = 300 * time.Millisecond
	aWhile   = 2 * time.Second
)

func newTool(q Request) (*tool, *bytes.Buffer) {
	var b bytes.Buffer
	return &tool{Request: q, out: &b, pace: time.Millisecond, wait: patience}, &b
}

func clean(t *testing.T, s string) {
	t.Helper()
	for _, r := range s {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Fatalf("the output has the character %U: %q", r, s)
		}
	}
}

func listen(t *testing.T, serve func(net.Conn)) int {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); serve(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func listenUDP(t *testing.T, answer func([]byte) []byte) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, a, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			if r := answer(b[:n]); r != nil {
				_, _ = c.WriteToUDP(r, a)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func closedPort(t *testing.T) int {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func TestReadIsStrict(t *testing.T) {
	for _, s := range []string{"", "{", `{"tool":"ping","exec":"/bin/sh"}`, `{"tool":["ping"]}`} {
		if _, err := Read(strings.NewReader(s)); err == nil {
			t.Errorf("%q was taken", s)
		}
	}
	if err := Run(t.Context(), Request{Tool: "sh"}, &bytes.Buffer{}, nil); err == nil {
		t.Error("an unknown tool ran")
	}
}

func TestPortCheckMakesTheBannerSafe(t *testing.T) {
	port := listen(t, func(c net.Conn) { _, _ = c.Write([]byte(hostile)) })
	tl, out := newTool(Request{Host: "127.0.0.1", Port: port})
	if err := tl.portCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	clean(t, out.String())
	if !strings.Contains(out.String(), "open") || !strings.Contains(out.String(), "220 ftp") {
		t.Fatal(out.String())
	}
	tl, out = newTool(Request{Host: "127.0.0.1", Port: closedPort(t)})
	if err := tl.portCheck(t.Context()); err != nil || !strings.Contains(out.String(), "closed") {
		t.Fatal(err, out.String())
	}
}

func TestPortCheckUDP(t *testing.T) {
	echoes := listenUDP(t, func([]byte) []byte { return []byte(hostile) })
	silent := listenUDP(t, func([]byte) []byte { return nil })
	for _, c := range []struct {
		port int
		want string
	}{{echoes, udpAnswers}, {silent, udpSilent}, {closedPort(t), "closed"}} {
		tl, out := newTool(Request{Host: "127.0.0.1", Port: c.port, UDP: true})
		if c.port == silent {
			tl.wait = soon
		}
		if err := tl.portCheck(t.Context()); err != nil {
			t.Fatal(err)
		}
		clean(t, out.String())
		if !strings.Contains(out.String(), "udp: "+c.want) {
			t.Errorf("want %q: %s", c.want, out)
		}
	}
}

func TestASilentPortIsAskedTwice(t *testing.T) {
	asked := make(chan struct{}, 10)
	port := listenUDP(t, func([]byte) []byte {
		asked <- struct{}{}
		if len(asked) == 2 {
			return []byte("late")
		}
		return nil
	})
	tl, out := newTool(Request{Host: "127.0.0.1", Port: port, UDP: true})
	tl.wait = aWhile
	if err := tl.portCheck(t.Context()); err != nil || !strings.Contains(out.String(), udpAnswers) {
		t.Fatal(err, out.String())
	}
}

func TestNoUDPToTheMediaPortsOfAPeer(t *testing.T) {
	got := make(chan struct{}, 1)
	port := listenUDP(t, func([]byte) []byte { got <- struct{}{}; return nil })
	q := Request{Host: "127.0.0.1", Port: port, UDP: true, Peers: []string{"192.0.2.1", "127.0.0.1"}}
	tl, _ := newTool(q)
	if err := tl.portCheck(t.Context()); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
		t.Fatal(err)
	}
	q.Ports = strconv.Itoa(port)
	tl, _ = newTool(q)
	if err := tl.scan(t.Context()); err == nil {
		t.Fatal("the scan went to a media port")
	}
	if len(got) != 0 {
		t.Fatal("a datagram arrived")
	}
	q.SIPPorts = []int{port}
	tl, _ = newTool(q)
	tl.wait = soon
	if err := tl.portCheck(t.Context()); err != nil {
		t.Fatal("its SIP port:", err)
	}
}

func TestScan(t *testing.T) {
	open, shut := listen(t, func(net.Conn) {}), closedPort(t)
	lo, hi := min(open, shut), max(open, shut)
	tl, out := newTool(Request{Host: "127.0.0.1", Ports: strconv.Itoa(lo) + "," + strconv.Itoa(hi)})
	if err := tl.scan(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "open: "+strconv.Itoa(open)+"\n") || !strings.Contains(out.String(), "1 open, 1 closed, 0 no answer") {
		t.Fatal(out)
	}
	for _, q := range []Request{{Host: "10.0.0.0/8", Ports: "22"}, {Host: "192.0.2.0/24", Ports: "1-1024"}, {Host: "192.0.2.0/24", Ports: "1,2", UDP: true}, {Host: "192.0.2.1", Ports: "1-100", UDP: true}} {
		tl, _ := newTool(q)
		if err := tl.scan(t.Context()); err == nil {
			t.Errorf("%+v ran", q)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tl, _ = newTool(Request{Host: "192.0.2.0/28", Ports: "1-100"})
	var asked atomic.Int32
	tl.dial = func(context.Context, string) (net.Conn, error) { asked.Add(1); return nil, syscall.ECONNREFUSED }
	if err := tl.scan(ctx); err == nil || asked.Load() > 32 {
		t.Fatal("it goes on after the login has ended", err)
	}
}

func TestAScanIsNoFlood(t *testing.T) {
	var now, most, all atomic.Int32
	full, once := make(chan struct{}), sync.Once{}
	tl, _ := newTool(Request{Host: "192.0.2.1", Ports: "1-50"})
	tl.dial = func(context.Context, string) (net.Conn, error) {
		n := now.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		if n == 32 {
			once.Do(func() { close(full) }) // one more than that would come now
		}
		select {
		case <-full:
		case <-time.After(patience):
		}
		time.Sleep(100 * time.Millisecond)
		now.Add(-1)
		all.Add(1)
		return nil, syscall.ECONNREFUSED
	}
	if err := tl.scan(t.Context()); err != nil || all.Load() != 50 {
		t.Fatal(err, all.Load())
	}
	if most.Load() != 32 {
		t.Errorf("%d connections at once", most.Load())
	}
}

func sipAnswer(m string) []byte {
	var b strings.Builder
	b.WriteString("SIP/2.0 200 OK\x1b[31m\r\n")
	for l := range strings.SplitSeq(m, "\r\n") {
		if strings.HasPrefix(l, "Call-ID:") {
			b.WriteString(l + "\r\n")
		}
	}
	return []byte(b.String() + "Content-Length: 0\r\n\r\n")
}

func TestSIPCheck(t *testing.T) {
	got := make(chan string, 4)
	udp := listenUDP(t, func(b []byte) []byte { got <- string(b); return sipAnswer(string(b)) })
	tl, out := newTool(Request{Host: "127.0.0.1", Port: udp})
	if err := tl.sipCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	clean(t, out.String())
	if !strings.Contains(out.String(), "SIP answer 200 OK") || !strings.Contains(out.String(), "not from the SIP port of the SBC") || strings.Contains(out.String(), "does not belong") {
		t.Fatal(out)
	}
	if asked := <-got; !strings.HasPrefix(asked, "OPTIONS sip:127.0.0.1:") || !strings.Contains(asked, "\r\nMax-Forwards: 1\r\n") || strings.Contains(asked, "INVITE") {
		t.Fatalf("%q", asked)
	}
	tcp := listen(t, func(c net.Conn) {
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		_, _ = c.Write(sipAnswer(string(b[:n])))
	})
	tl, out = newTool(Request{Host: "127.0.0.1", Port: tcp, Transport: "tcp"})
	if err := tl.sipCheck(t.Context()); err != nil || !strings.Contains(out.String(), "SIP answer 200 OK") {
		t.Fatal(err, out)
	}
	silent := listenUDP(t, func([]byte) []byte { return nil })
	tl, out = newTool(Request{Host: "127.0.0.1", Port: silent})
	tl.wait = soon
	if err := tl.sipCheck(t.Context()); err != nil || !strings.Contains(out.String(), udpSilent) {
		t.Fatal(err, out)
	}
}

func TestNoSIPCheckOnAMediaPortOfAPeer(t *testing.T) {
	var got atomic.Int32
	port := listenUDP(t, func([]byte) []byte { got.Add(1); return nil })
	for name, q := range map[string]Request{
		"a peer":                         {Peers: []string{"192.0.2.1", "127.0.0.1"}},
		"a network of a peer":            {Peers: []string{"127.0.0.0/8"}},
		"a peer whose name is not found": {Peers: []string{"peer.invalid"}},
		"nobody knows the peers":         {NoPeers: true},
	} {
		q.Host, q.Port = "127.0.0.1", port
		tl, _ := newTool(q)
		tl.wait = soon
		if err := tl.sipCheck(t.Context()); err == nil || !strings.Contains(err.Error(), "nothing was sent") {
			t.Errorf("%s: %v", name, err)
		}
		q.UDP = true
		tl, _ = newTool(q)
		tl.wait = soon
		if err := tl.portCheck(t.Context()); err == nil {
			t.Errorf("%s: port-check", name)
		}
	}
	if got.Load() != 0 {
		t.Fatal("a datagram arrived")
	}
	tl, _ := newTool(Request{Host: "127.0.0.1", Port: port, SIPPorts: []int{port}, Peers: []string{"127.0.0.1", "peer.invalid"}, NoPeers: true})
	tl.wait = soon
	if err := tl.sipCheck(t.Context()); err != nil {
		t.Error("its SIP port:", err)
	}
}

func TestOnlyTheAnswerCounts(t *testing.T) {
	line := func(first, ask string) string {
		return strings.Replace(string(sipAnswer(ask)), "SIP/2.0 200 OK\x1b[31m", first, 1)
	}
	// 100 Trying first, and an answer to somebody else
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	go func() {
		b := make([]byte, 4096)
		n, a, err := c.ReadFromUDP(b)
		if err != nil {
			return
		}
		ask := string(b[:n])
		_, _ = c.WriteToUDP([]byte("SIP/2.0 403 No\r\nCall-ID: another\r\n\r\n"), a)
		_, _ = c.WriteToUDP([]byte(line("SIP/2.0 100 Trying", ask)), a)
		time.Sleep(50 * time.Millisecond)
		_, _ = c.WriteToUDP([]byte(line("SIP/2.0 404 Nobody", ask)), a)
	}()
	port := c.LocalAddr().(*net.UDPAddr).Port
	tl, out := newTool(Request{Host: "127.0.0.1", Port: port})
	if err := tl.sipCheck(t.Context()); err != nil || !strings.Contains(out.String(), "SIP answer 404 Nobody") || strings.Contains(out.String(), "SIP answer 403") {
		t.Fatal(err, out)
	}
	// only 100, or only another's
	for first, want := range map[string]string{"SIP/2.0 100 Trying": "no answer after it", "SIP/2.0 200 OK": "does not belong"} {
		port = listenUDP(t, func(b []byte) []byte {
			m := line(first, string(b))
			if first == "SIP/2.0 200 OK" {
				m = strings.Replace(m, "Call-ID: ", "Call-ID: x", 1)
			}
			return []byte(m)
		})
		tl, out = newTool(Request{Host: "127.0.0.1", Port: port})
		tl.wait = aWhile / 2
		if err := tl.sipCheck(t.Context()); err != nil || !strings.Contains(out.String(), udpSilent) || !strings.Contains(out.String(), want) {
			t.Fatal(err, out)
		}
	}
	// the time is the one of the datagram that was answered
	n := 0
	port = listenUDP(t, func(b []byte) []byte {
		if n++; n == 1 {
			return nil
		}
		return sipAnswer(string(b))
	})
	tl, out = newTool(Request{Host: "127.0.0.1", Port: port})
	to := netip.MustParseAddr("127.0.0.1")
	tl.SIP, tl.wait = true, aWhile
	if what, _, took, err := tl.udp(t.Context(), to, port); err != nil || what != udpAnswers || took >= tl.wait {
		t.Error(what, took, err, out)
	}
	tcp := listen(t, func(c net.Conn) {
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		_, _ = c.Write([]byte(line("SIP/2.0 100 Trying", string(b[:n]))))
		_, _ = c.Write([]byte(line("SIP/2.0 486 Busy", string(b[:n]))))
	})
	tl, out = newTool(Request{Host: "127.0.0.1", Port: tcp, Transport: "tcp"})
	if err := tl.sipCheck(t.Context()); err != nil || !strings.Contains(out.String(), "SIP answer 486 Busy") {
		t.Fatal(err, out)
	}
	// over a connection too, an answer to somebody else is none
	tcp = listen(t, func(c net.Conn) {
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		_, _ = c.Write([]byte("SIP/2.0 403 No\r\nCall-ID: another\r\nContent-Length: 0\r\n\r\n"))
		_, _ = c.Write([]byte(line("SIP/2.0 486 Busy", string(b[:n]))))
	})
	tl, out = newTool(Request{Host: "127.0.0.1", Port: tcp, Transport: "tcp"})
	if err := tl.sipCheck(t.Context()); err != nil || !strings.Contains(out.String(), "SIP answer 486 Busy") || strings.Contains(out.String(), "SIP answer 403") {
		t.Fatal(err, out)
	}
}

func TestWhatIsSentLeavesWhereItWasAsked(t *testing.T) {
	for _, n := range []string{"tcp", "udp"} {
		tl, _ := newTool(Request{From: "127.0.0.9"})
		if a := tl.dialer(n).LocalAddr; a == nil || !strings.HasPrefix(a.String(), "127.0.0.9:") {
			t.Error(n, a)
		}
	}
	tl, _ := newTool(Request{Link: "no-such-link"})
	port := listen(t, func(net.Conn) {})
	if c, err := tl.dialer("tcp").DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
		_ = c.Close()
		t.Error("the link is ignored")
	}
	if c, err := tl.resolver().Dial(t.Context(), "udp", "127.0.0.1:53"); err == nil {
		_ = c.Close()
		t.Error("lookup ignores the link when no server is named")
	}
	tl, _ = newTool(Request{From: "2001:db8::1"})
	if _, err := tl.resolve(t.Context(), "localhost"); err == nil {
		tl, _ = newTool(Request{From: "192.0.2.1"})
		as, err := tl.resolve(t.Context(), "localhost")
		if err != nil || len(as) != 1 || !as[0].Is4() {
			t.Error("an address of the other kind was taken:", as, err)
		}
	}
}

func TestTLSCheckSaysWhatIsWrong(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sbc\x1b]0;owned\x07"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"sip.example.com"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: tls.VersionTLS12}
	port := listen(t, func(c net.Conn) {
		s := tls.Server(c, conf)
		b := make([]byte, 4096)
		n, _ := s.Read(b)
		_, _ = s.Write(sipAnswer(string(b[:n])))
	})
	tl, out := newTool(Request{Host: "127.0.0.1", Name: "sip.other.net", Port: port, Transport: "tls"})
	if err := tl.sipCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	clean(t, out.String())
	for _, want := range []string{"NOT trusted", "does NOT name sip.other.net", "SIP answer 200 OK"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %s", want, out)
		}
	}
	tl, out = newTool(Request{Host: "127.0.0.1", Name: "sip.example.com", Port: port, Transport: "tls", CA: pemOf(der)})
	if err := tl.sipCheck(t.Context()); err != nil || !strings.Contains(out.String(), "trusted by the CA file of the trunk") || strings.Contains(out.String(), "NOT") {
		t.Fatal(err, out)
	}
}

func TestICMPAnswers(t *testing.T) {
	v4 := func(proto byte, in []byte) []byte {
		h := make([]byte, 20)
		h[0], h[9] = 0x45, proto
		return append(h, in...)
	}
	reply := echo(false, 7, 3)
	reply[0] = 0
	msg := func(typ byte, in []byte) []byte { return append([]byte{typ, 0, 0, 0, 0, 0, 0, 0}, in...) }
	for name, c := range map[string]struct {
		v6   bool
		b    []byte
		want answer
	}{
		"reply":            {false, reply, echoReply},
		"our own request":  {false, echo(false, 7, 3), notOurs},
		"of another run":   {false, func() []byte { r := echo(false, 8, 3); r[0] = 0; return r }(), notOurs},
		"on the way":       {false, msg(11, v4(1, echo(false, 7, 3))), timeExceeded},
		"unreachable":      {false, msg(3, v4(1, echo(false, 7, 3))), unreachable},
		"about a call":     {false, msg(3, v4(17, echo(false, 7, 3))), notOurs},
		"cut":              {false, msg(11, v4(1, nil)), notOurs},
		"a long header":    {false, msg(11, append([]byte{0x4f}, v4(1, nil)[1:]...)), notOurs},
		"empty":            {false, nil, notOurs},
		"IPv6 on the way":  {true, msg(3, append(append([]byte{0x60, 0, 0, 0, 0, 0, 58, 1}, make([]byte, 32)...), echo(true, 7, 3)...)), timeExceeded},
		"IPv6 without end": {true, msg(3, make([]byte, 12)), notOurs},
	} {
		if got := readICMP(c.v6, c.b, 7, 3); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	if checksum(echo(false, 7, 3)) != 0 {
		t.Error("the checksum is wrong")
	}
}

func TestNAPTR(t *testing.T) {
	q, err := query(9, "example.com", typeNAPTR)
	if err != nil {
		t.Fatal(err)
	}
	a := append([]byte{}, q...)
	a[2], a[7] = 0x81, 1
	a = append(a, 0xc0, 12, 0, typeNAPTR, 0, 1, 0, 0, 0, 60)
	rd := append([]byte{0, 10, 0, 20, 1, 's', 7}, "SIP+D2U"...)
	rd = append(rd, 3, 0x1b, '[', 'J')
	rd = append(rd, 4, '_', 's', 'i', 'p', 0xc0, 12)
	a = binary.BigEndian.AppendUint16(a, uint16(len(rd))) //nolint:gosec // short
	a = append(a, rd...)
	got, err := naptrs(a, 9)
	if err != nil || len(got) != 1 || !strings.Contains(got[0], "SIP+D2U") || !strings.Contains(got[0], "_sip.example.com.") {
		t.Fatal(got, err)
	}
	clean(t, got[0])
	if _, err := naptrs(a, 10); err == nil {
		t.Error("the answer to another question was taken")
	}
	loop := append(append([]byte{}, a[:12]...), 0xc0, 12, 0, 0, 0, 0)
	if _, err := naptrs(loop, 9); err == nil {
		t.Error("a name that points to itself was read")
	}
}

func FuzzNAPTR(f *testing.F) {
	q, _ := query(9, "example.com", typeNAPTR)
	f.Add(q)
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = naptrs(b, 9) })
}

// frame makes a packet of Ethernet.
func frame(v6 bool, proto byte, l4 []byte) []byte {
	b := make([]byte, 12)
	if v6 {
		b = append(b, 0x86, 0xdd, 0x60, 0, 0, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(l4))) //nolint:gosec // short
		b = append(b, proto, 64)
		a, z := netip.MustParseAddr("2001:db8::1").As16(), netip.MustParseAddr("2001:db8::2").As16()
		return append(append(append(b, a[:]...), z[:]...), l4...)
	}
	b = append(b, 8, 0, 0x45, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(20+len(l4))) //nolint:gosec // short
	b = append(b, 0, 0, 0, 0, 64, proto, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2)
	return append(b, l4...)
}

func udpSeg(sport, dport int, data string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(sport))    //nolint:gosec // short
	b = binary.BigEndian.AppendUint16(b, uint16(dport))       //nolint:gosec // short
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(data))) //nolint:gosec // short
	return append(append(b, 0xab, 0xcd), data...)
}

func tcpSeg(sport, dport int, data string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(sport)) //nolint:gosec // short
	b = binary.BigEndian.AppendUint16(b, uint16(dport))    //nolint:gosec // short
	b = append(b, make([]byte, 8)...)
	b = append(b, 0x50, 0x18, 0, 0, 0, 0, 0, 0)
	return append(b, data...)
}

const invite = "INVITE sip:911@192.0.2.2 SIP/2.0\r\nCall-ID: abc\r\nAuthorization: Digest response=\"SECRET1\"\r\nContent-Type: application/sdp\r\nContent-Length: 90\r\n\r\n" +
	"v=0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:SECRET2AAAAAAAAAAAAAAAAAAAAAAAA\r\nm=audio 4000 RTP/SAVP 0\r\n"

func TestACaptureHasNoSecretAndNoMedia(t *testing.T) {
	const audio = "AUDIO-OF-A-911-CALL"
	for name, c := range map[string]struct {
		b    []byte
		have string
		no   []string
	}{
		"audio":                    {frame(false, udpProto, udpSeg(4000, 20000, audio)), "", []string{audio}},
		"audio on IPv6":            {frame(true, udpProto, udpSeg(4000, 20000, audio)), "", []string{audio}},
		"audio on the SIP port":    {frame(false, udpProto, udpSeg(5060, 5060, audio)), "", []string{audio}},
		"SIP over UDP":             {frame(false, udpProto, udpSeg(5060, 5060, invite)), "m=audio 4000", []string{"SECRET1", "SECRET2"}},
		"SIP over UDP on IPv6":     {frame(true, udpProto, udpSeg(5060, 5060, invite)), "m=audio 4000", []string{"SECRET1", "SECRET2"}},
		"SIP on another port":      {frame(false, udpProto, udpSeg(4000, 20000, invite)), "", []string{"INVITE", "SECRET1", "SECRET2"}},
		"SIP over TCP":             {frame(false, tcpProto, tcpSeg(5060, 5060, invite)), "", []string{"INVITE", "SECRET1", "SECRET2"}},
		"the rest of SIP over TCP": {frame(false, tcpProto, tcpSeg(5060, 5060, "a=crypto:1 x inline:SECRET2")), "", []string{"SECRET2"}},
		"text":                     {frame(false, tcpProto, tcpSeg(2855, 40000, "MSRP d93kswow SEND\r\n"+audio)), "", []string{"MSRP", audio}},
		"an error about a call":    {frame(false, icmpProto, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, frame(false, udpProto, udpSeg(1, 2, audio))[14:]...)), "", []string{audio}},
		"another protocol":         {frame(false, 47, []byte(audio)), "", []string{audio}},
		"a longer frame":           {append(frame(false, udpProto, udpSeg(1, 2, "")), audio...), "", []string{audio}},
	} {
		tl, out := newTool(Request{Link: "eth0", Save: true})
		var file bytes.Buffer
		v := &view{t: tl, file: &file, flows: map[string]int{}}
		v.take(time.Unix(1700000000, 0), c.b, len(c.b))
		if v.seen != 1 || v.saved != 1 {
			t.Errorf("%s: not seen", name)
		}
		clean(t, out.String())
		if !strings.Contains(file.String(), c.have) {
			t.Errorf("%s: no %q in the file", name, c.have)
		}
		for _, no := range c.no {
			if strings.Contains(file.String(), no) || (no != "INVITE" && strings.Contains(out.String(), no)) {
				t.Errorf("%s: %q got out", name, no)
			}
		}
	}
}

func TestAFragmentOfACallStaysOut(t *testing.T) {
	b := frame(false, udpProto, udpSeg(5060, 5060, invite))
	b[14+7] = 5 // a later fragment
	tl, out := newTool(Request{})
	p, ok := parse(b)
	if !ok || !p.part || strings.Contains(string(tl.keep(b, p)), "SECRET") || strings.Contains(tl.line(time.Now(), b, p), "INVITE") {
		t.Fatal("the fragment is shown", out)
	}
	b[14+6], b[14+7] = 0x20, 0 // the first one
	p, _ = parse(b)
	if strings.Contains(string(tl.keep(b, p)), "INVITE") {
		t.Fatal("half a message is shown")
	}
}

func TestARewrittenPacketIsWhole(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		b := frame(v6, udpProto, udpSeg(5060, 5060, invite))
		p, _ := parse(b)
		tl, _ := newTool(Request{})
		k := tl.keep(b, p)
		q, ok := parse(k)
		if !ok || q.end != len(k) || q.sport != 5060 || int(binary.BigEndian.Uint16(k[q.l4+4:])) != len(k)-q.l4 {
			t.Errorf("IPv6 %v: the lengths are wrong", v6)
		}
		if !v6 && checksum(k[14:34]) != 0 {
			t.Error("the checksum is wrong")
		}
	}
}

func TestCaptureLimits(t *testing.T) {
	tl, out := newTool(Request{Port: 7})
	v := &view{t: tl, flows: map[string]int{}}
	at := time.Unix(1700000000, 0)
	v.take(at, frame(false, udpProto, udpSeg(1, 2, "")), 42)
	if v.seen != 0 {
		t.Fatal("the filter does not work")
	}
	for i := range 6000 {
		v.take(at, frame(false, udpProto, udpSeg(7, i+100, "")), 42)
	}
	if v.seen != 6000 || strings.Count(out.String(), "\n") != linesASecond || len(v.flows) > maxFlows {
		t.Fatal(v.seen, strings.Count(out.String(), "\n"), len(v.flows))
	}
	var file bytes.Buffer
	v = &view{t: tl, file: &file, size: 32<<20 - 60, flows: map[string]int{}}
	v.take(at, frame(false, udpProto, udpSeg(7, 1, "")), 42)
	v.take(at, frame(false, udpProto, udpSeg(7, 1, "")), 42)
	if !v.full || file.Len() > 60 {
		t.Fatal("the file has no limit", file.Len())
	}
}

// kernel runs the filter as the kernel does, and gives how much of the packet it lets through.
func kernel(t *testing.T, prog []instr, b []byte) int {
	t.Helper()
	var a, x uint32
	load := func(at uint32, n int) (uint32, bool) {
		if int(at)+n > len(b) {
			return 0, false
		}
		v := uint32(0)
		for _, c := range b[at : int(at)+n] {
			v = v<<8 | uint32(c)
		}
		return v, true
	}
	for i := 0; i < len(prog); i++ {
		p, ok := prog[i], true
		switch p.code {
		case ldW:
			a, ok = load(p.k, 4)
		case ldH:
			a, ok = load(p.k, 2)
		case ldB:
			a, ok = load(p.k, 1)
		case ldHX:
			a, ok = load(x+p.k, 2)
		case ldxIHL:
			x, ok = load(p.k, 1)
			x = (x & 15) * 4
		case jumpTo:
			i += int(p.k)
		case jumpEq, jumpSet:
			if p.code == jumpEq && a == p.k || p.code == jumpSet && a&p.k != 0 {
				i += int(p.jt)
			} else {
				i += int(p.jf)
			}
		case give:
			return min(int(p.k), len(b))
		default:
			t.Fatalf("no such instruction: %+v", p)
		}
		if !ok {
			return 0
		}
	}
	t.Fatal("the filter has no end")
	return 0
}

var captures = []Request{
	{}, {Host: "192.0.2.1"}, {Host: "192.0.2.2"}, {Host: "192.0.2.3"}, {Host: "2001:db8::1"}, {Host: "2001:db8::2"}, {Host: "2001:db8::3"}, {Port: 5060}, {Port: 4000}, {Port: 443}, {Protocol: "udp"}, {Protocol: "tcp"},
	{Protocol: "icmp"}, {Host: "192.0.2.1", Port: 4000, Protocol: "udp"}, {Port: 5060, Protocol: "icmp"}, {Host: "2001:db8::2", Port: 5060, Protocol: "tcp"}, {SIPPorts: []int{5070, 4000, 6000, 7000}},
}

// agree says whether the kernel and this program want the same of a packet.
func agree(t *testing.T, b []byte) {
	t.Helper()
	for _, q := range captures {
		tl, _ := newTool(q)
		p, ok := parse(b)
		n := kernel(t, tl.filter(), b)
		want := ok && tl.wanted(p)
		if want && n == 0 {
			t.Fatalf("%+v: the filter keeps out % x", q, b)
		}
		if !want {
			continue
		}
		cut, ok := parse(b[:n])
		if !ok || cut.src != p.src || cut.sport != p.sport || cut.size != p.size || tl.line(time.Unix(0, 0), b[:n], cut) != tl.line(time.Unix(0, 0), b, p) || !bytes.Equal(tl.keep(b[:n], cut), tl.keep(b, p)) {
			t.Fatalf("%+v: too little is left of % x", q, b)
		}
	}
}

func TestTheKernelKeepsOutWhatIsNotAskedFor(t *testing.T) {
	audio := strings.Repeat("AUDIO", 200)
	tagged := func(b []byte) []byte { return append(append(append([]byte{}, b[:12]...), 0x81, 0, 0, 7), b[12:]...) }
	later := func(b []byte) []byte { b[14+7] = 5; return b }
	frames := [][]byte{
		frame(false, udpProto, udpSeg(4000, 20000, audio)), frame(true, udpProto, udpSeg(4000, 20000, audio)), frame(false, udpProto, udpSeg(5060, 5060, invite)), frame(true, udpProto, udpSeg(9, 5060, invite)),
		frame(false, tcpProto, tcpSeg(40000, 5060, invite)), frame(true, tcpProto, tcpSeg(443, 40000, audio)), frame(false, icmpProto, make([]byte, 900)), frame(true, icmp6, make([]byte, 900)), frame(false, 47, []byte(audio)),
		tagged(frame(false, udpProto, udpSeg(4000, 5060, invite))), tagged(tagged(frame(true, udpProto, udpSeg(4000, 5060, invite)))), later(frame(false, udpProto, udpSeg(5060, 5060, audio))),
		frame(true, 44, append([]byte{udpProto, 0, 0, 1, 0, 0, 0, 9}, udpSeg(5060, 5060, invite)...)), frame(true, 44, append([]byte{udpProto, 0, 5, 0, 0, 0, 0, 9}, audio...)),
	}
	for _, b := range frames {
		agree(t, b)
	}
	for _, c := range []struct {
		q     Request
		frame int
		want  int
	}{
		{Request{}, 0, headers}, {Request{}, 1, headers}, {Request{}, 2, len(frames[2])}, {Request{Host: "192.0.2.3"}, 0, 0}, {Request{Host: "192.0.2.1"}, 1, 0}, {Request{Host: "2001:db8::1"}, 0, 0}, {Request{Host: "2001:db8::3"}, 1, 0},
		{Request{Port: 443}, 0, 0}, {Request{Port: 443}, 1, 0}, {Request{Port: 443}, 11, 0}, {Request{Protocol: "tcp"}, 0, 0}, {Request{Protocol: "tcp"}, 1, 0}, {Request{Protocol: "icmp"}, 4, 0}, {Request{SIPPorts: []int{4000}}, 0, len(frames[0])},
	} {
		tl, _ := newTool(c.q)
		if n := kernel(t, tl.filter(), frames[c.frame]); n != c.want {
			t.Errorf("%+v, frame %d: %d bytes, want %d", c.q, c.frame, n, c.want)
		}
	}
	if n := kernel(t, (&tool{}).filter(), append(make([]byte, 12), 8, 6, 0, 1)); n != 0 {
		t.Error("ARP comes through")
	}
	many := Request{Host: "2001:db8::1"}
	for i := range 1000 {
		many.SIPPorts = append(many.SIPPorts, 10000+i)
		tl, _ := newTool(many)
		if n := len(tl.filter()); n > 4096 { // what the kernel takes
			t.Fatal("a configuration with many ports makes a filter the kernel refuses:", i, n)
		}
	}
	tl, _ := newTool(many)
	if b := frame(true, udpProto, udpSeg(1, 10999, invite)); kernel(t, tl.filter(), b) != len(b) {
		t.Error("the signalling of a port is cut")
	}
	// the numbers on the screen and in the file are those of the wire
	tl, out := newTool(Request{})
	var file bytes.Buffer
	v := &view{t: tl, file: &file, flows: map[string]int{}}
	v.take(time.Unix(0, 0), frames[0][:headers], headers)
	if !strings.Contains(out.String(), " 1000 bytes") || int(binary.LittleEndian.Uint32(file.Bytes()[12:])) != len(frames[0]) {
		t.Error("the size is the one of the piece:", out)
	}
}

func FuzzFilter(f *testing.F) {
	f.Add(frame(false, udpProto, udpSeg(5060, 5060, invite)))
	f.Add(frame(true, tcpProto, tcpSeg(5060, 1, "x")))
	f.Fuzz(func(t *testing.T, b []byte) { agree(t, b[:min(len(b), 1<<16)]) })
}

func TestWhatAPacketIs(t *testing.T) {
	for n := 1; n <= 2; n++ { // tags of a virtual network
		b := frame(false, udpProto, udpSeg(5060, 5060, invite))
		for range n {
			b = append(append(append([]byte{}, b[:12]...), 0x81, 0, 0, 7), b[12:]...)
		}
		p, ok := parse(b)
		tl, _ := newTool(Request{})
		if !ok || p.sport != 5060 || !strings.Contains(tl.line(time.Now(), b, p), "INVITE") || strings.Contains(string(tl.keep(b, p)), "SECRET") {
			t.Error("a packet with", n, "tags:", p)
		}
	}
	// a later fragment of IPv6 has no ports, and what it carries is the middle of a message
	b := frame(true, 44, append([]byte{udpProto, 0, 5, 0, 0, 0, 0, 9}, udpSeg(5060, 5060, invite)...))
	p, ok := parse(b)
	tl, _ := newTool(Request{})
	if !ok || !p.part || p.sport != 0 || strings.Contains(string(tl.keep(b, p))+tl.line(time.Now(), b, p), "INVITE") {
		t.Error("a later fragment is taken for a message:", p)
	}
	// what is behind the end of the IP packet is not part of it
	b = append(frame(false, udpProto, udpSeg(5060, 5060, "OPTIONS sip:x SIP/2.0\r\n\r\n")), "TRAILER"...)
	if p, _ = parse(b); strings.Contains(string(tl.keep(b, p)), "TRAILER") {
		t.Error("the padding is kept")
	}
	// the first line can hold a secret too
	b = frame(false, udpProto, udpSeg(5060, 5060, "INVITE sip:x@y;token=SECRET9?Authorization=SECRET9 SIP/2.0\r\nCall-ID: a\r\n\r\n"))
	p, _ = parse(b)
	if want := trace.Redact("INVITE sip:x@y;token=SECRET9?Authorization=SECRET9 SIP/2.0"); !strings.Contains(tl.line(time.Now(), b, p), safe(want)) {
		t.Error("the first line is not the one of the trace:", tl.line(time.Now(), b, p))
	}
}

// "Port unreachable" is the answer of a peer whose SIP service does not run: whoever asks for the port has to see it.
func TestTheErrorsOfAPortAreShownWithIt(t *testing.T) {
	inner := frame(false, udpProto, udpSeg(40000, 5060, "x"))[14:]
	for _, c := range []struct {
		q    Request
		b    []byte
		want bool
	}{
		{Request{Port: 5060}, frame(false, icmpProto, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, inner...)), true},
		{Request{Port: 5060}, frame(true, icmp6, append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, inner...)), true},
		{Request{Port: 5060, Protocol: "udp"}, frame(false, icmpProto, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, inner...)), false},
		{Request{Port: 5060}, frame(false, 47, inner), false},
	} {
		tl, _ := newTool(c.q)
		p, ok := parse(c.b)
		if got := ok && kernel(t, tl.filter(), c.b) > 0 && tl.wanted(p); got != c.want {
			t.Errorf("%+v % x: %v", c.q, c.b[:24], got)
		}
	}
	for text, q := range map[string]Request{"later fragments": {Link: "no-such-link", Port: 5060}, "IPv6 with extension headers": {Link: "no-such-link", Protocol: "udp"}, "not IP": {Link: "no-such-link"}} {
		tl, out := newTool(q)
		_ = tl.capture(t.Context(), nil)
		if !strings.Contains(out.String(), text) || q.Port == 0 && q.Protocol == "" && strings.Contains(out.String(), "fragments") {
			t.Errorf("%+v: %s", q, out)
		}
	}
}

func TestACaptureEnds(t *testing.T) {
	for in, want := range map[int]int{0: 60, -1: 60, 30: 30, 100000: 60} {
		tl, out := newTool(Request{Link: "no-such-link", Seconds: in})
		_ = tl.capture(t.Context(), nil)
		if tl.Seconds != want || !strings.Contains(out.String(), "for "+strconv.Itoa(want)+" seconds") {
			t.Errorf("%d: %d", in, tl.Seconds)
		}
	}
}

func FuzzCapture(f *testing.F) {
	f.Add(frame(false, udpProto, udpSeg(5060, 5060, invite)))
	f.Add(frame(true, tcpProto, tcpSeg(5060, 1, "x")))
	f.Add(frame(true, 44, make([]byte, 20)))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, ok := parse(b)
		if !ok {
			return
		}
		tl, _ := newTool(Request{})
		_ = tl.keep(b, p)
		clean(t, tl.line(time.Now(), b, p))
	})
}

func pemOf(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// While DNS is silent the calls go to the last known address of a name, and so do the tools. A name nobody ever resolved has none.
func TestTheToolsUseTheLastKnownAddressOfAName(t *testing.T) {
	const name = "carrier..invalid" // no resolver takes it, so nothing is asked
	known := map[string][]string{name: {"192.0.2.7", "192.0.2.8"}}
	tl, out := newTool(Request{Host: "Carrier..invalid", Known: known})
	if a, err := tl.reach(t.Context()); err != nil || a.String() != "192.0.2.7" || !strings.Contains(out.String(), "last known address") || !strings.Contains(out.String(), "192.0.2.7") {
		t.Error(a, err, out)
	}
	tl, _ = newTool(Request{Host: name, Known: known})
	if err := tl.lookup(t.Context()); err == nil || !strings.Contains(err.Error(), "192.0.2.7") {
		t.Error("a lookup does not say where the calls go:", err)
	}
	tl, _ = newTool(Request{Host: name})
	if _, err := tl.reach(t.Context()); err == nil {
		t.Error("an address from nowhere")
	}
	// udp keeps away from a peer at each of its last known addresses
	tl, _ = newTool(Request{Peers: []string{name}, Known: known})
	if err := tl.spare(t.Context(), netip.MustParseAddr("192.0.2.8"), []int{20000}); err == nil || !strings.Contains(err.Error(), "is a peer") {
		t.Error(err)
	}
	if err := tl.spare(t.Context(), netip.MustParseAddr("192.0.2.9"), []int{20000}); err != nil {
		t.Error(err)
	}
	// also at the ones that the tool's own lookup, which has an answer, does not give
	tl, _ = newTool(Request{Peers: []string{"localhost"}, Known: map[string][]string{"localhost": {"192.0.2.8"}}})
	if err := tl.spare(t.Context(), netip.MustParseAddr("192.0.2.8"), []int{20000}); err == nil || !strings.Contains(err.Error(), "is a peer") {
		t.Error(err)
	}
}
