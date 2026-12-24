// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The capture feed against the real SBC image: Kamailio sends HEP to a receiver of the tests (test/heprecv, in the same container), which decodes every
// packet. The receiver below is the asserting one; a feed to a lab receiver is only there when OSBC_IT_CAPTURE names one.

// hepPacket is a line of the receiver's file.
type hepPacket struct {
	Transport   string `json:"transport"`
	Version     int    `json:"version"`
	Src         string `json:"src"`
	Dst         string `json:"dst"`
	SrcPort     int    `json:"src_port"`
	DstPort     int    `json:"dst_port"`
	Time        string `json:"time"`
	ProtoType   int    `json:"proto_type"`
	CaptureID   uint32 `json:"capture_id"`
	AuthKey     string `json:"auth_key"`
	Correlation string `json:"correlation_id"`
	Payload     string `json:"payload"`
}

const (
	capUDP = 9060
	capTCP = 9061
	capTLS = 9062
)

// captureSBC is an SBC with the receiver running beside it.
type captureSBC struct {
	*sbc
}

// startCapture starts the SBC with feeds(ip) as its capture section and the receiver listening on the container's address (certificate: the test root's
// "trunk" or, for a receiver the SBC must not trust, "untrusted-trunk").
func startCapture(t *testing.T, receiverCert string, keys map[string]string, extra func(*config.Config), feeds func(ip string) []config.CaptureFeed) *captureSBC {
	t.Helper()
	s := newSBC(t)
	s.noLabCapture = true // these tests have their own receiver
	s.captureKeys = keys
	prep := func(dir, ip string) {
		writeTestPKI(t, dir, ip)
		root, err := filepath.Abs("../..")
		if err != nil {
			t.Fatal(err)
		}
		if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(dir, "heprecv"), "./test/heprecv"); err != nil {
			t.Fatalf("building heprecv: %v\n%s", err, out)
		}
		args := []string{"exec", "-d", s.name, "/work/heprecv", "-out", "/work/hep.jsonl", "-udp", fmt.Sprintf("%s:%d", ip, capUDP), "-tcp", fmt.Sprintf("%s:%d", ip, capTCP),
			"-tls", fmt.Sprintf("%s:%d", ip, capTLS), "-cert", "/work/tls/" + receiverCert + ".crt", "-key", "/work/tls/" + receiverCert + ".key"}
		if out, err := run(30*time.Second, "", nil, "docker", args...); err != nil {
			t.Fatalf("starting the receiver: %v\n%s", err, out)
		}
		time.Sleep(500 * time.Millisecond)
	}
	cfg := func(c *config.Config) {
		emergencyCfg(100, 100, "")(c)
		c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
		c.TLSContexts = []config.TLSContext{{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key", CAFile: "/etc/osbc/tls/ca.pem"}}
		c.Capture = &config.Capture{Feeds: feeds(s.ip)}
		for _, f := range c.Capture.Feeds {
			if f.RTCP { // the test sends media to the relay, on the address of the container
				c.RTPEngine.MediaAddresses = []string{s.ip}
			}
		}
		if extra != nil {
			extra(c)
		}
	}
	s.boot(cfg, nil, prep)
	return &captureSBC{s}
}

func capFeed(name, ip string, port int, transport string) config.CaptureFeed {
	f := config.CaptureFeed{Name: name, Type: config.CaptureTypeHEP, Address: fmt.Sprintf("%s:%d", ip, port), Transport: transport, SIP: true, CaptureID: itCaptureID}
	if transport == config.CaptureTLS {
		f.TLSContext = "server"
	} else {
		f.InsecurePlaintext = true
	}
	return f
}

func (s *captureSBC) packets() []hepPacket {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, "hep.jsonl"))
	if err != nil {
		return nil
	}
	var out []hepPacket
	// the receiver may be in the middle of a line: only whole lines are read
	sc := bufio.NewScanner(strings.NewReader(string(b[:bytes.LastIndexByte(b, '\n')+1])))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var p hepPacket
		if err := json.Unmarshal(sc.Bytes(), &p); err != nil {
			s.t.Fatalf("receiver line: %v: %s", err, sc.Text())
		}
		out = append(out, p)
	}
	return out
}

// waitPackets waits until n packets have come, and a moment more, so that what is wrong shows too.
func (s *captureSBC) waitPackets(n int) []hepPacket {
	s.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if len(s.packets()) >= n {
			time.Sleep(2 * time.Second)
			return s.packets()
		}
	}
	return s.packets()
}

// stat reads one counter of the signalling service (0 when it has none).
func (s *captureSBC) stat(name string) int {
	s.t.Helper()
	out := s.kamcmd("htable.dump", "stats")
	m := regexp.MustCompile(`(?s)name:\s*` + regexp.QuoteMeta(name) + `\s.*?value:\s*(\d+)`).FindStringSubmatch(out)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

var bodyMarkers = []string{"v=0", "m=audio", "c=IN IP4", "a=rtpmap", "<?xml", "<presence", "geopriv", "civicAddress", "Wiremap", "Floor 2"}

func callID(payload string) string {
	m := regexp.MustCompile(`(?mi)^(?:Call-ID|i):\s*(\S+)\s*$`).FindStringSubmatch(payload)
	if m == nil {
		return ""
	}
	return m[1]
}

// checkPackets is what every packet must be, whatever the feed.
func checkPackets(t *testing.T, ps []hepPacket, version int, id uint32) {
	t.Helper()
	for _, p := range ps {
		if p.Version != version || p.ProtoType != 1 || p.CaptureID != id {
			t.Fatalf("packet: version %d type %d id %d, want %d, 1, %d", p.Version, p.ProtoType, p.CaptureID, version, id)
		}
		ts, err := time.Parse(time.RFC3339Nano, p.Time)
		if err != nil || time.Since(ts) > 2*time.Minute || time.Until(ts) > time.Minute {
			t.Fatalf("timestamp %q", p.Time)
		}
		if p.Src == "" || p.Dst == "" {
			t.Fatalf("addresses: %+v", p)
		}
		if !strings.HasPrefix(p.Payload, "INVITE ") && !strings.HasPrefix(p.Payload, "SIP/2.0 ") && !strings.Contains(p.Payload, "SIP/2.0") {
			t.Fatalf("not SIP: %.80q", p.Payload)
		}
		if version == 3 && p.Correlation != callID(p.Payload) {
			t.Fatalf("correlation id %q, the Call-ID of the payload is %q", p.Correlation, callID(p.Payload))
		}
	}
}

func hasAny(ps []hepPacket, words []string) (string, bool) {
	for _, p := range ps {
		for _, w := range words {
			if strings.Contains(p.Payload, w) {
				return w, true
			}
		}
	}
	return "", false
}

// The privacy default: the SDP of an ordinary call and the PIDF-LO of an emergency call never reach the feed, over each transport; what does arrive is the
// signalling, from both sides of the SBC, with the call's Call-ID as the correlation id.
func TestAFeedWithoutBodiesReceivesHeadersOnly(t *testing.T) {
	for _, tr := range []struct {
		transport string
		port      int
	}{{config.CaptureUDP, capUDP}, {config.CaptureTCP, capTCP}, {config.CaptureTLS, capTLS}} {
		t.Run(tr.transport, func(t *testing.T) {
			s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
				return []config.CaptureFeed{capFeed("ops", ip, tr.port, tr.transport)}
			})
			for _, scenario := range []string{"normal-call", "nena-marked"} {
				if got := s.probe(scenario); !strings.HasPrefix(got, "OK") && scenario == "normal-call" {
					t.Fatalf("%s: %s", scenario, got)
				}
			}
			ps := s.waitPackets(10)
			if len(ps) < 10 {
				t.Fatalf("only %d packets reached the receiver", len(ps))
			}
			checkPackets(t, ps, 3, uint32(itCaptureID)) //nolint:gosec // the id is masked to 31 bits
			for _, p := range ps {
				if p.Transport != tr.transport {
					t.Fatalf("a packet came by %s", p.Transport)
				}
			}
			if w, bad := hasAny(ps, bodyMarkers); bad {
				t.Fatalf("a body reached the feed: %q", w)
			}
			// the invite is seen on both sides of the SBC (received, and forwarded to the trunk), and the answer too
			sides := map[string]bool{}
			for _, p := range ps {
				if strings.HasPrefix(p.Payload, "INVITE ") {
					sides[fmt.Sprintf("%s:%d>%s:%d", p.Src, p.SrcPort, p.Dst, p.DstPort)] = true
				}
			}
			if len(sides) < 2 {
				for _, p := range ps {
					t.Logf("%s:%d>%s:%d %.40q", p.Src, p.SrcPort, p.Dst, p.DstPort, p.Payload)
				}
				t.Errorf("the INVITE is in the feed on %d side(s): %v", len(sides), sides)
			}
			// and so is its answer: received from the trunk, and sent to the caller
			answers := map[string]bool{}
			for _, p := range ps {
				if strings.HasPrefix(p.Payload, "SIP/2.0 200 ") && strings.Contains(p.Payload, " INVITE\r\n") {
					answers[fmt.Sprintf("%s:%d>%s:%d", p.Src, p.SrcPort, p.Dst, p.DstPort)] = true
				}
			}
			if len(answers) < 2 {
				t.Errorf("the 200 of the INVITE is in the feed on %d side(s): %v", len(answers), answers)
			}
			if s.stat("cap_ops_sent") < 10 {
				t.Errorf("cap_ops_sent is %d", s.stat("cap_ops_sent"))
			}
		})
	}
}

// The positive control of the test above, and the other half of the rule: with include_bodies the same calls put the SDP and the PIDF-LO in the feed. The real
// messages are the same either way (the probes check what crosses the SBC in nena_integration_test.go).
func TestAFeedWithBodiesReceivesThem(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("ops", ip, capTLS, config.CaptureTLS)
		f.IncludeBodies = true
		return []config.CaptureFeed{f}
	})
	s.probe("normal-call")
	s.probe("nena-marked")
	ps := s.waitPackets(10)
	checkPackets(t, ps, 3, uint32(itCaptureID)) //nolint:gosec // the id is masked to 31 bits
	for _, w := range []string{"m=audio", "geopriv", "civicAddress"} {
		if _, ok := hasAny(ps, []string{w}); !ok {
			t.Errorf("%q never reached a feed that takes bodies", w)
		}
	}
}

// Two feeds side by side, one with the bodies and one without: each gets its own kind of copy.
func TestTwoFeedsEachGetTheirOwnCopy(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		full := capFeed("full", ip, capTLS, config.CaptureTLS)
		full.IncludeBodies = true
		return []config.CaptureFeed{full, capFeed("lean", ip, capUDP, config.CaptureUDP)}
	})
	s.probe("nena-marked")
	ps := s.waitPackets(20)
	var lean, full []hepPacket
	for _, p := range ps {
		if p.Transport == "udp" {
			lean = append(lean, p)
		} else {
			full = append(full, p)
		}
	}
	if len(lean) == 0 || len(full) == 0 {
		t.Fatalf("udp %d, tls %d", len(lean), len(full))
	}
	if w, bad := hasAny(lean, bodyMarkers); bad {
		t.Errorf("the feed without bodies got %q", w)
	}
	if _, ok := hasAny(full, []string{"geopriv"}); !ok {
		t.Error("the feed with bodies got no PIDF-LO")
	}
}

// A receiver whose certificate the SBC does not trust gets nothing: the copy is not sent in the clear or to the wrong party.
func TestATLSFeedWhoseReceiverIsNotTrustedReceivesNothing(t *testing.T) {
	s := startCapture(t, "untrusted-trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("ops", ip, capTLS, config.CaptureTLS)
		f.IncludeBodies = true
		return []config.CaptureFeed{f}
	})
	s.probe("normal-call")
	time.Sleep(6 * time.Second)
	if n := len(s.packets()); n != 0 {
		t.Fatalf("%d packets reached a receiver that is not trusted", n)
	}
	// the probe of the feed verifies the receiver's certificate as a send would: the feed is counted as unreachable, and its copies are dropped
	for deadline := time.Now().Add(30 * time.Second); s.stat("cap_ops_down") == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
	}
	if s.stat("cap_ops_down") == 0 {
		t.Error("a receiver that is not trusted is not counted as unreachable")
	}
}

func TestHEP2IsSentWhenAskedFor(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("ops", ip, capUDP, config.CaptureUDP)
		f.HEPVersion, f.CaptureID = 2, 2001
		return []config.CaptureFeed{f}
	})
	s.probe("normal-call")
	ps := s.waitPackets(4)
	if len(ps) < 4 {
		out, _ := s.exec("sh", "-c", "grep -n hep_ /work/kamailio.cfg; grep -i -E 'hep|siptrace|error' /work/kamailio.log | tail -5")
		t.Log(out)
		t.Fatalf("%d packets (sent %d, errors %d)", len(ps), s.stat("cap_ops_sent"), s.stat("cap_ops_errors"))
	}
	checkPackets(t, ps, 2, 2001)
	if w, bad := hasAny(ps, bodyMarkers); bad {
		t.Fatalf("a body reached the feed: %q", w)
	}
}

func TestThePasswordOfTheReceiverIsInTheAuthenticationChunk(t *testing.T) {
	const pw = "Test.Key-0123"
	s := startCapture(t, "trunk", map[string]string{"/etc/osbc-capture/ops.secret": pw}, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("ops", ip, capTLS, config.CaptureTLS)
		f.AuthKeyFile = "/etc/osbc-capture/ops.secret"
		return []config.CaptureFeed{f}
	})
	s.probe("normal-call")
	ps := s.waitPackets(4)
	if len(ps) == 0 {
		t.Fatal("nothing arrived")
	}
	for _, p := range ps {
		if p.AuthKey != pw {
			t.Fatalf("auth chunk %q", p.AuthKey)
		}
	}
	// and it is in the secret file only
	if k, _ := os.ReadFile(filepath.Join(s.dir, "kamailio.cfg")); strings.Contains(string(k), pw) {
		t.Error("the password is in kamailio.cfg")
	}
}

// A feed that does not answer never holds a call: the call completes as fast as without a feed, and the copies that cannot be sent are dropped and counted.
func TestADeadFeedDoesNotDelayACall(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("dead", "192.0.2.1", 9060, config.CaptureTCP) // an address nothing answers at
		return []config.CaptureFeed{f}
	})
	start := time.Now()
	for i, scenario := range []string{"normal-call", "nena-plain", "nena-marked"} { // each has a Call-ID of its own
		t0 := time.Now()
		if got := s.probe(scenario); i == 0 && !strings.HasPrefix(got, "OK") {
			t.Fatalf("%s: %s", scenario, got)
		}
		if d := time.Since(t0); d > 5*time.Second {
			t.Fatalf("%s took %s with a dead feed", scenario, d)
		}
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("three calls took %s with a dead feed", d)
	}
	for deadline := time.Now().Add(40 * time.Second); s.stat("cap_dead_down")+s.stat("cap_dead_errors") == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
	}
	if s.stat("cap_dead_down")+s.stat("cap_dead_errors") == 0 {
		t.Error("a feed that does not answer is not counted as down")
	}
	if s.stat("cap_dead_sent") != 0 {
		t.Errorf("%d copies counted as sent to a feed that does not exist", s.stat("cap_dead_sent"))
	}
}

// The cap of a feed holds, and what is over it is counted, not queued.
func TestTheRateCapOfAFeedDropsAndCounts(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("ops", ip, capUDP, config.CaptureUDP)
		f.MaxPPS = 3
		return []config.CaptureFeed{f}
	})
	s.probe("many-calls")
	time.Sleep(3 * time.Second)
	if s.stat("cap_ops_drop_rate") == 0 {
		t.Error("nothing was dropped over a cap of 3 a second")
	}
	if n := len(s.packets()); n > 3*60 {
		t.Errorf("%d packets over a cap of 3 a second", n)
	}
}

// The relay sends its RTCP statistics to the feed that carries them (the lab check of a real receiver is the owner's, OSBC_CAPTURE_LAB).
func TestTheRelayIsStartedWithTheReceiverOfTheFeed(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("stats", ip, capUDP, config.CaptureUDP)
		f.SIP, f.RTCP = false, true
		return []config.CaptureFeed{f}
	})
	out, err := s.exec("sh", "-c", "grep -l ^rtpengine /proc/[0-9]*/comm; cat /work/rtpengine.conf | grep -E '^homer'")
	if err != nil || !strings.Contains(out, "/proc/") || !strings.Contains(out, "homer = "+s.ip+":"+strconv.Itoa(capUDP)) || !strings.Contains(out, fmt.Sprintf("homer-id = %d", itCaptureID)) {
		t.Fatalf("%v: %s", err, out)
	}
}

// Kamailio itself accepts what is rendered, with every transport, with and without a password, and with LoST routing and a pair (which have a
// core:pre-routing route of their own).
func TestRenderedCaptureConfigPassesKamailioCheck(t *testing.T) {
	for name, mut := range map[string]func(*config.Config){
		"tls": func(c *config.Config) {},
		"udp and tcp": func(c *config.Config) {
			c.Capture.Feeds = []config.CaptureFeed{capFeed("a", "198.51.100.5", 9060, "udp"), capFeed("b", "198.51.100.6", 9060, "tcp")}
		},
		"two bodies":    func(c *config.Config) { c.Capture.Feeds[0].IncludeBodies = true },
		"with a key":    func(c *config.Config) { c.Capture.Feeds[0].AuthKeyFile = "/etc/osbc-capture/ops.secret" },
		"emergency":     func(c *config.Config) { emergencyCfg(100, 100, "")(c) },
		"ipv6 receiver": func(c *config.Config) { c.Capture.Feeds[0].Address = "[2001:db8::20]:9060" },
	} {
		t.Run(name, func(t *testing.T) {
			c := base()
			c.Listen.TLSPort, c.Listen.TLSContext = 5061, "server"
			c.TLSContexts = []config.TLSContext{{Name: "server", CertificateFile: "/etc/osbc/tls/server.crt", PrivateKeyFile: "/etc/osbc/tls/server.key", CAFile: "/etc/osbc/tls/ca.pem"}}
			c.Capture = &config.Capture{Feeds: []config.CaptureFeed{capFeed("ops", "198.51.100.20", 9060, "tls")}}
			mut(&c)
			f, err := KamailioWith(c, nenaLicense(), Runtime{CaptureKeys: map[string]string{"/etc/osbc-capture/ops.secret": "k"}})
			if err != nil {
				t.Fatal(err)
			}
			checkWithKamailio(t, f)
		})
	}
}

// rtcpSender is run inside the container: it sends RTP and an RTCP sender report from a caller endpoint and a callee endpoint to the ports of the relay.
const rtcpSender = `
import socket, struct, sys, time
ip, a, b, ra, rb = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
def sock(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, port)); return s
caller, callerc, callee, calleec = sock(a), sock(a + 1), sock(b), sock(b + 1)
def rtp(seq, ssrc): return struct.pack("!BBHII", 0x80, 0, seq, seq * 160, ssrc) + b"\x00" * 160
def sr(ssrc, n): return struct.pack("!BBHIIIIII", 0x80, 200, 6, ssrc, 0xe0000000, 0, n * 160, n, n * 160)
for i in range(1, 60):
    caller.sendto(rtp(i, 111), (ip, ra)); callee.sendto(rtp(i, 222), (ip, rb))
    if i % 10 == 0:
        callerc.sendto(sr(111, i), (ip, ra + 1)); calleec.sendto(sr(222, i), (ip, rb + 1))
    time.sleep(0.05)
`

// The relay's RTCP reaches the feed that carries it: RTP and RTCP are driven through the media relay of a call, and the receiver gets RTCP chunks (payload
// type 5, RTCP JSON as RTPEngine emits it) that carry the call's Call-ID as correlation id.
func TestRTCPOfACallReachesTheFeed(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("stats", ip, capUDP, config.CaptureUDP)
		f.SIP, f.RTCP = false, true
		return []config.CaptureFeed{f}
	})
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run(120*time.Second, root, append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(s.dir, "ngtool"), "./test/ngtool"); err != nil {
		t.Fatalf("building ngtool: %v\n%s", err, out)
	}
	sdp := func(port int) string {
		return fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 %[1]s\r\ns=-\r\nc=IN IP4 %[1]s\r\nt=0 0\r\nm=audio %[2]d RTP/AVP 0\r\na=sendrecv\r\n", s.ip, port)
	}
	const callID = "rtcp-call@probe"
	for name, body := range map[string]string{"offer.sdp": sdp(40000), "answer.sdp": sdp(40002)} {
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	port := func(out string) int {
		m := regexp.MustCompile(`m=audio (\d+)`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("no media port in %s", out)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	off, err := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=offer", "call-id="+callID, "from-tag=ft", "sdp=@/work/offer.sdp")
	if err != nil {
		t.Fatalf("offer: %v %s", err, off)
	}
	ans, err := s.exec("/work/ngtool", "tcp:127.0.0.1:22222", "command=answer", "call-id="+callID, "from-tag=ft", "to-tag=tt", "sdp=@/work/answer.sdp")
	if err != nil {
		t.Fatalf("answer: %v %s", err, ans)
	}
	// the offer's reply names the relay port the callee's side sends to, the answer's reply the one of the caller's
	relayForCallee, relayForCaller := port(strings.ReplaceAll(off, `\r\n`, "\n")), port(strings.ReplaceAll(ans, `\r\n`, "\n"))
	if out, err := s.exec("python3", "-c", rtcpSender, s.ip, "40000", "40002", strconv.Itoa(relayForCaller), strconv.Itoa(relayForCallee)); err != nil {
		t.Fatalf("sending media: %v %s", err, out)
	}
	ps := s.waitPackets(1)
	n := 0
	for _, p := range ps {
		if p.ProtoType != 5 {
			t.Errorf("a chunk of payload type %d on a feed that carries rtcp only", p.ProtoType)
			continue
		}
		n++
		if p.Correlation != callID {
			t.Errorf("rtcp correlated to %q, want the Call-ID %q", p.Correlation, callID)
		}
		if p.CaptureID != uint32(itCaptureID) { //nolint:gosec // masked to 31 bits
			t.Errorf("capture id %d", p.CaptureID)
		}
		if !strings.Contains(p.Payload, "sender_information") {
			t.Errorf("rtcp payload %.120q", p.Payload)
		}
	}
	if n == 0 {
		t.Fatalf("no rtcp chunk reached the feed (%d packets); ng answers:\n%s\n%s", len(ps), off, ans)
	}
}

// scriptErrors are the lines of the log that Kamailio writes for a fault of the capture script: a runaway loop, or an error of its routes or of the modules it
// uses (other errors of the log are not what this test is about).
func (s *captureSBC) scriptErrors() []string {
	s.t.Helper()
	log, err := os.ReadFile(filepath.Join(s.dir, "kamailio.log"))
	if err != nil {
		s.t.Fatal(err)
	}
	var bad []string
	for _, l := range strings.Split(string(log), "\n") {
		if strings.Contains(l, "runaway while") || (strings.Contains(l, "ERROR") && (strings.Contains(l, "CAPTURE") || strings.Contains(l, "siptrace") || strings.Contains(l, "mqueue") || strings.Contains(l, "rtimer"))) {
			bad = append(bad, l)
		}
	}
	return bad
}

// The consumer of a feed ends its loops under the limit of Kamailio's script (100 turns, "runaway while"): with an empty queue, which it waits on, and with a queue
// that holds a burst, which it drains in turns of its own. What the feed was offered is all accounted for: sent, or dropped and counted.
func TestTheConsumerOfAFeedLogsNoScriptErrorsIdleOrBusy(t *testing.T) {
	s := startCapture(t, "trunk", nil, nil, func(ip string) []config.CaptureFeed {
		f := capFeed("ops", ip, capUDP, config.CaptureUDP)
		f.MaxPPS = config.MaxCapturePPS
		return []config.CaptureFeed{f}
	})
	time.Sleep(6 * time.Second) // several runs of the consumer on an empty queue
	if bad := s.scriptErrors(); len(bad) > 0 {
		t.Fatalf("idle: %d script error lines, first: %s", len(bad), bad[0])
	}
	s.probe("many-calls")
	for deadline := time.Now().Add(20 * time.Second); s.stat("cap_ops_sent") < 300 && time.Now().Before(deadline); time.Sleep(time.Second) {
	}
	time.Sleep(4 * time.Second)
	if bad := s.scriptErrors(); len(bad) > 0 {
		t.Fatalf("busy: %d script error lines, first: %s", len(bad), bad[0])
	}
	s.requireAccounted("ops")
}

// requireAccounted checks that every copy offered to a feed was either sent or dropped and counted (once the queue has drained): nothing vanishes, even when the
// queue overflowed.
func (s *captureSBC) requireAccounted(feed string) {
	s.t.Helper()
	var offered, accounted int
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		offered = s.stat("cap_" + feed + "_offered")
		accounted = s.stat("cap_"+feed+"_sent") + s.stat("cap_"+feed+"_errors") + s.stat("cap_"+feed+"_drop_queue") + s.stat("cap_"+feed+"_drop_rate") +
			s.stat("cap_"+feed+"_drop_size") + s.stat("cap_"+feed+"_drop_down")
		if offered > 0 && offered == accounted {
			break
		}
	}
	if offered < 300 {
		s.t.Errorf("only %d copies were offered: the test proves nothing", offered)
	}
	if offered != accounted {
		s.t.Errorf("offered %d copies, accounted for %d (sent %d, errors %d, queue %d, rate %d, size %d, down %d)", offered, accounted, s.stat("cap_"+feed+"_sent"),
			s.stat("cap_"+feed+"_errors"), s.stat("cap_"+feed+"_drop_queue"), s.stat("cap_"+feed+"_drop_rate"), s.stat("cap_"+feed+"_drop_size"), s.stat("cap_"+feed+"_drop_down"))
	}
}
