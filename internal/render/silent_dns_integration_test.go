// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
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
	"github.com/tftsr-llc/tftsr-osbc/internal/hostdns"
)

// An address of the documentation range answers nothing: a name server there is one that is silent.
const silentNameServer = "192.0.2.1"

// namedOne is a configuration in which 1555... goes to the trunk "one", which has a host name, and everything else that starts with 1 to a trunk with an address.
func namedOne(change ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		c.Trunks = append(c.Trunks, config.Trunk{Name: "one", Host: "trunk.example.com", Port: 5091, Transport: "udp"})
		c.Routing = []config.RoutingRule{{Name: "us", Prefix: "1555", To: []string{"one"}}}
		for _, ch := range change {
			ch(c)
		}
	}
}

// (entry and id of the first dialog of dlg.list)
var dialogID = regexp.MustCompile(`(?s)h_entry:\s*(\d+).*?h_id:\s*(\d+)`)

// waitDNS waits until the resolver said this of a name: 1 (resolved), 2 (not at the last run, the last known address is in use) or 3 (no address is known).
func (s *sbc) waitDNS(name, want string) {
	s.t.Helper()
	out := ""
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		n := s.dnsState().Names[name]
		is := "0"
		switch {
		case n == nil:
		case n.Verdict == hostdns.Answered:
			is = "1"
		case n.Use.IsValid():
			is = "2"
		default:
			is = "3"
		}
		if out, _ = s.exec("kamcmd", "htable.get", "dnsname", name); is == want && strings.Contains(out, "value: -") == (want == "3") {
			return
		}
	}
	s.t.Fatalf("the resolver never said %s of %s: %s\n%s", want, name, out, s.kamcmd("htable.dump", "dnsname"))
}

// dnsState is the file of the resolver, or an empty one while there is none.
func (s *sbc) dnsState() *hostdns.File {
	s.t.Helper()
	f := &hostdns.File{}
	if out, err := s.exec("cat", hostdns.StatePath); err == nil {
		if err := json.Unmarshal([]byte(out), f); err != nil {
			s.t.Fatalf("%v\n%s", err, out)
		}
	}
	return f
}

// hosts writes the container's own addresses of names, one line each ("ADDRESS NAME"), in place of those a test wrote before.
func (s *sbc) hosts(lines ...string) {
	s.t.Helper()
	if out, err := s.exec("sh", "-c", `[ -f /tmp/hosts ] || cp /etc/hosts /tmp/hosts; { cat /tmp/hosts; printf '%s\n' "$@"; } > /etc/hosts`, "sh", strings.Join(lines, "\n")); err != nil {
		s.t.Fatalf("%v\n%s", err, out)
	}
}

// The measurement that found the fault: 20 calls for a name, a name server that answers nothing. Before, each held a worker for ten seconds.
func TestASilentNameServerDoesNotHoldTheSBC(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.boot(namedOne(), nil, nil)
	s.waitDNS("trunk.example.com", "3")
	if got := s.probe("silent-dns:20"); got != "late=0 call=true named=503*20" {
		t.Errorf("while calls go to a name nobody resolves, OPTIONS and a call for an address must be answered within a second: got %q", got)
	}
	if n := s.stat("dns_refused"); n != 20 {
		t.Errorf("dns_refused = %d, want 20", n)
	}
}

// The measurement can fail: with Kamailio's own resolver and without the check of the name the workers wait, as they did.
func TestTheProbeSeesASilentNameServerHoldTheSBC(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.boot(namedOne(), func(f Files) {
		weaken(t, f, "dns_servers_no=0", "")
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], `$du = "sip:" + $var(dnsa) + ":5091`, `$du = "sip:trunk.example.com:5091`)
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], `$var(dnsa) =~ "^-$"`, "false")
		f["routes.cfg"] = strings.ReplaceAll(f["routes.cfg"], "$sht(dnsname=>trunk.example.com) == $null", "false")
	}, nil)
	if got := s.probe("silent-dns:20"); strings.HasPrefix(got, "late=0 ") || !strings.Contains(got, "call=false") {
		t.Errorf("the probe did not see the workers wait: %q", got)
	}
}

// A call to 911 whose first destination has a name nobody resolves goes on to the next at once; with no other the caller is told so at once, and it is counted.
func TestAnEmergencyCallDoesNotWaitForAName(t *testing.T) {
	for _, c := range []struct {
		what, want string
		cfg        func(*config.Config)
		refused    int
	}{
		{"another trunk", "reached=true soon=true", func(c *config.Config) {
			c.Routing = []config.RoutingRule{{Name: "sos", Prefix: "911", To: []string{"one", "carrier-a"}}}
		}, 0},
		{"no other", "reached=false final=503", func(c *config.Config) {
			c.Trunks, c.Routes = c.Trunks[1:], nil
			c.Routing = []config.RoutingRule{{Name: "sos", Prefix: "911", To: []string{"one"}}}
			c.Security.AllowedSources = []string{c.Listen.Address}
		}, 1},
	} {
		t.Run(c.what, func(t *testing.T) {
			s := newSBCWith(t, "--dns", silentNameServer)
			s.noLabCapture = true
			s.boot(namedOne(c.cfg), nil, nil)
			s.waitDNS("trunk.example.com", "3")
			if got := s.probe("named-911"); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if n := s.stat("dns_refused_emergency"); n != c.refused {
				t.Errorf("dns_refused_emergency = %d, want %d", n, c.refused)
			}
		})
	}
}

// The connection to a TLS trunk goes to the address the resolver found; the server name it sends and the name its certificate must have stay the trunk's.
func TestATLSTrunkIsCalledByItsNameAtTheStoredAddress(t *testing.T) {
	named := func(c *config.Config) {
		trunkConfig("")(c)
		c.Trunks[0].Host = "pbx.test"
		c.Security.AllowedSources = []string{c.Listen.Address}
	}
	s := newSBCWith(t, "--dns", silentNameServer)
	s.hosts(s.ip + " pbx.test")
	s.boot(named, nil, prepPKI(t))
	s.hosts() // from here on only the stored address is left
	s.waitDNS("pbx.test", "2")
	got := s.probe("tls-trunk")
	for _, want := range []string{"connection=ok", "invite=true", "sni=pbx.test", "client_cn=osbc-sbc"} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}

// A certificate for another name is refused as before, wherever the address came from.
func TestATLSTrunkOfAnotherNameAtTheStoredAddressIsRefused(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.hosts(s.ip + " other.test")
	s.boot(func(c *config.Config) {
		trunkConfig("")(c)
		c.Trunks[0].Host = "other.test"
		c.Security.AllowedSources = []string{c.Listen.Address}
	}, nil, prepPKI(t))
	s.waitDNS("other.test", "1")
	if got := s.probe("tls-trunk"); strings.Contains(got, "invite=true") || !strings.Contains(got, "caller=SIP/2.0_503") {
		t.Errorf("%q", got)
	}
}

// With a listener of IPv6 only, the IPv6 address of the name is the one that is called.
func TestANamedTrunkIsCalledAtItsIPv6Address(t *testing.T) {
	const v6 = "fd00:77::5"
	s := newSBCWith(t, "--dns", silentNameServer, "--cap-add", "NET_ADMIN")
	// getent gives IPv6 addresses only on a host that has one of its own
	if out, err := s.exec("ip", "-6", "addr", "add", v6, "dev", "lo"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s.noLabCapture = true
	s.ready = func() bool { return strings.HasPrefix(v6optionsAt(t, s, v6), "SIP/2.0 ") }
	s.hosts(s.ip+" trunk.example.com", v6+" trunk.example.com")
	s.boot(func(c *config.Config) {
		c.Listen.Address = v6
		c.RTPEngine.MediaAddresses = []string{v6}
		c.Trunks, c.Routes = nil, nil
		namedOne()(c)
	}, nil, nil)
	s.waitDNS("trunk.example.com", "1")
	out, err := s.exec("python3", "-c", `import socket
sdp = "v=0\r\no=- 1 1 IN IP6 fd00:77::5\r\ns=-\r\nc=IN IP6 fd00:77::5\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"
req = ("INVITE sip:15551234567@[fd00:77::5]:5060 SIP/2.0\r\nVia: SIP/2.0/UDP [fd00:77::5]:5999;branch=z9hG4bKv6call;rport\r\nMax-Forwards: 70\r\nFrom: <sip:p@[fd00:77::5]>;tag=v6\r\n" +
       "To: <sip:15551234567@[fd00:77::5]>\r\nCall-ID: v6call@x\r\nCSeq: 1 INVITE\r\nContact: <sip:p@[fd00:77::5]:5999>\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(sdp), sdp))
trunk = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
trunk.settimeout(3)
trunk.bind(("fd00:77::5", 5091))
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(1)
s.bind(("fd00:77::5", 5999))
s.sendto(req.encode(), ("fd00:77::5", 5060))
try:
    print(trunk.recv(4000).decode(errors="replace"))
except socket.timeout:
    print("nothing at the trunk", s.recv(1500))
`)
	if err != nil || !strings.HasPrefix(out, "INVITE sip:15551234567@trunk.example.com:5091 ") {
		t.Errorf("%v\n%s", err, out)
	}
}

// A peer that writes the name of a trunk in its Contact does not become that trunk.
func TestAPeerCannotTakeTheNameOfATrunk(t *testing.T) {
	skipWhenTopologyIsForced(t, "the name is read in the Contact as the peer wrote it")
	s := newSBCWith(t, "--dns", silentNameServer)
	s.hosts("127.0.0.1 trunk.example.com")
	s.boot(namedOne(), nil, nil)
	s.waitDNS("trunk.example.com", "1")
	if got := s.probe("named-peers:stolen"); got != "established" {
		t.Fatal(got)
	}
	if got := s.probe("named-call:5091"); !strings.HasPrefix(got, "at=loopback ") {
		t.Errorf("the trunk is called at the peer's address: %q", got)
	}
	// the call goes to the address of the table; what the SBC sends to the name itself (a feed, a BYE of its own) goes by the cache
	if out := s.kamcmd("dns.lookup", "a", "trunk.example.com"); !strings.Contains(out, "127.0.0.1") || strings.Contains(out, s.ip) {
		t.Errorf("the cache has more than the trunk's address:\n%s", out)
	}
	if out := s.kamcmd("htable.dump", "dnspeer"); strings.Contains(strings.ToLower(out), "trunk.example.com") {
		t.Errorf("the name is taken for a peer's:\n%s", out)
	}
}

// (the same, with the name in capitals: the cache does not tell them apart)
func TestAPeerCannotTakeTheNameOfATrunkInCapitals(t *testing.T) {
	skipWhenTopologyIsForced(t, "the name is read in the Contact as the peer wrote it")
	s := newSBCWith(t, "--dns", silentNameServer)
	s.hosts("127.0.0.1 trunk.example.com")
	s.boot(namedOne(), nil, nil)
	s.waitDNS("trunk.example.com", "1")
	if got := s.probe("named-peers:STOLEN"); got != "established" {
		t.Fatal(got)
	}
	if out := s.kamcmd("dns.lookup", "a", "trunk.example.com"); !strings.Contains(out, "127.0.0.1") || strings.Contains(out, s.ip) {
		t.Errorf("the cache has more than the trunk's address:\n%s", out)
	}
}

// The address of a trunk's name changes while a call is up: the call stays where it is, new calls follow the name.
func TestACallStaysAtItsAddressWhenTheNameMoves(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.hosts(s.ip + " trunk.example.com")
	s.boot(namedOne(), nil, nil)
	s.waitDNS("trunk.example.com", "1")
	result := s.probeAsync("moved-call:5091")
	s.waitFor("established", 15*time.Second)
	s.hosts("127.0.0.1 trunk.example.com")
	for end := time.Now().Add(45 * time.Second); !strings.Contains(s.kamcmd("htable.dump", "dnsname"), "127.0.0.1"); time.Sleep(500 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the name never moved")
		}
	}
	s.signal("moved")
	if got := result(); got != "first=own,own second=own,own bye=own" {
		t.Errorf("%q", got)
	}
	if got := s.probe("named-call:5091"); !strings.HasPrefix(got, "at=loopback ") {
		t.Errorf("a new call: %q", got)
	}
}

// No call for 911 is refused because the SBC has just started: with the file of the last known addresses, without it, and with a dead name beside the trunk's.
func TestAnEmergencyCallThroughAStart(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.noLabCapture = true
	s.hosts(s.ip + " trunk.example.com")
	s.boot(namedOne(func(c *config.Config) {
		c.Trunks, c.Routes = c.Trunks[1:], nil
		c.Routing = []config.RoutingRule{{Name: "sos", Prefix: "911", To: []string{"one"}}}
		c.Security.AllowedSources = []string{c.Listen.Address, "dead.example.com"}
		c.Security.Limits.TrustedInvitePerSec, c.Security.Limits.GlobalInvitePerSec = 1000, 1000
	}), nil, nil)
	s.waitDNS("trunk.example.com", "1")
	for _, file := range []bool{true, false} {
		s.stopKamailio()
		if !file {
			if out, err := s.exec("rm", "-f", hostdns.StatePath); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		}
		_ = os.Remove(filepath.Join(s.dir, "probe-result"))
		result := s.probeAsync("start-calls:12")
		time.Sleep(time.Second)
		s.startKamailio(false)
		got := result()
		t.Logf("file=%v: %s", file, got)
		var calls, reached, refused, unanswered int
		if _, err := fmt.Sscanf(got, "calls=%d reached=%d unavailable=%d unanswered=%d", &calls, &reached, &refused, &unanswered); err != nil || reached < calls*9/10 || refused != 0 {
			t.Errorf("file=%v: %s", file, got)
		}
	}
	// a name nobody answers for: each caller gets its refusal in time, before the lookup has ended too
	s.hosts()
	s.stopKamailio()
	if out, err := s.exec("rm", "-f", hostdns.StatePath); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_ = os.Remove(filepath.Join(s.dir, "probe-result"))
	result := s.probeAsync("start-calls:12")
	s.startKamailio(false)
	if got := result(); got != "calls=120 reached=0 unavailable=120 unanswered=0" {
		t.Errorf("a dead name: %s", got)
	}
}

// 23 hours into an outage of DNS a call from the last known address of a name is taken, after a day it is not, and calls to it go on. A restart changes neither.
func TestTheTrustInTheLastKnownAddressLastsADay(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.hosts("127.0.0.1 peer.example.com", s.ip+" trunk.example.com") // the probe's attacker is 127.0.0.1
	s.boot(namedOne(func(c *config.Config) { c.Security.AllowedSources = []string{"peer.example.com"} }), nil, nil)
	s.waitDNS("trunk.example.com", "1")
	s.hosts()
	s.waitDNS("trunk.example.com", "2")
	for hours, want := range []string{23: "trunk=INVITE", 25: `resp="SIP/2.0 403`} {
		if want == "" {
			continue
		}
		s.stopKamailio()
		// a run that the service had started goes on for a while and would write its own times
		if out, err := s.exec("sh", "-c", `for i in $(seq 300); do grep -qs '^osbc-dns' /proc/[0-9]*/comm || exit 0; sleep 0.1; done; exit 1`); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if out, err := s.exec("python3", "-c", `import json, sys
p, ago = "`+hostdns.StatePath+`", int(sys.argv[1]) * 3600
f = json.load(open(p))
for n in f["names"].values():
    for a in n["addrs"]:
        a.update(good=f["clock"] - ago, seen=7200, until=f["clock"] + 3600)
json.dump(f, open(p, "w"))`, strconv.Itoa(hours)); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		s.startKamailio(false)
		if got := s.probe("acl-invite-911"); !strings.Contains(got, want) {
			t.Errorf("after %d hours: %q", hours, got)
		}
		if got := s.probe("named-call:5091"); !strings.HasPrefix(got, "at=own ") {
			t.Errorf("after %d hours a call to it: %q", hours, got)
		}
	}
}

// The most trunks, each with a name of its own: what the resolver takes while the name server is silent, and what the names take in the service.
func TestAThousandNamedTrunks(t *testing.T) {
	names := make([]string, config.MaxTrunks)
	s := newSBCWith(t, "--dns", silentNameServer)
	s.noLabCapture = true
	s.boot(func(c *config.Config) {
		moreTrunks(c, config.MaxTrunks)
		for i := range c.Trunks[1:] {
			names[i+1] = fmt.Sprintf("trunk%d.example.com", i+1)
			c.Trunks[i+1].Host = names[i+1]
		}
	}, nil, nil)
	if got := s.probe("normal-call"); got != "OK" {
		t.Errorf("a call while the first run of the resolver waits: %s", got)
	}
	script := func(what string, most time.Duration) {
		start := time.Now()
		out, err := run(5*time.Minute, "", nil, "docker", "exec", s.name, "/work/osbc-dns", "run", "/work/osbc-dns.json")
		took := time.Since(start)
		t.Logf("%s: the program took %.1f s and said %s; private memory %.1f MB", what, took.Seconds(), strings.TrimSpace(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:]), s.privateMemory())
		if err != nil || took > most {
			t.Errorf("%s: %v, %v", what, took, err)
		}
	}
	script("silent", 4*time.Minute)
	lines := make([]string, 0, len(names))
	for i, n := range names[1:] {
		lines = append(lines, fmt.Sprintf("198.18.%d.%d %s", i/250, 1+i%250, n))
	}
	s.hosts(lines...)
	script("resolved", 2*time.Minute)
	t.Log(s.kamcmd("dns.mem_info"))
	if out := s.kamcmd("dns.lookup", "a", "trunk1000.example.com"); strings.Contains(out, "198.18") {
		t.Errorf("a name that does not exist: %s", out)
	}
	if out := s.kamcmd("dns.lookup", "a", names[len(names)-1]); !strings.Contains(out, "198.18") {
		t.Errorf("the last name has no address in the cache: %s", out)
	}
	s.hosts()
	script("silent again", 4*time.Minute)
	if out := s.kamcmd("dns.lookup", "a", names[len(names)-1]); !strings.Contains(out, "198.18") {
		t.Errorf("the last known address is gone: %s", out)
	}
}

// A name that resolved once is called at that address for as long as the name server is silent, and after a restart in the middle of it too.
func TestTheLastKnownAddressIsUsedWhileDNSIsSilent(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.hosts(s.ip + " trunk.example.com")
	s.boot(namedOne(), nil, nil)
	s.waitDNS("trunk.example.com", "1")
	const own, loopback = "at=own ruri=sip:15551234567@trunk.example.com:5091 to=<sip:callee@", "at=loopback ruri=sip:15551234567@trunk.example.com:5091 "
	if got := s.probe("named-call:5091"); !strings.HasPrefix(got, own) {
		t.Fatalf("resolved: %q", got)
	}

	s.hosts() // the name is gone, and the name server says nothing
	s.waitDNS("trunk.example.com", "2")
	if got := s.probe("silent-dns:20"); !strings.HasPrefix(got, "late=0 call=true ") {
		t.Errorf("during the outage: %q", got)
	}
	if got := s.probe("named-call:5091"); !strings.HasPrefix(got, own) {
		t.Errorf("during the outage: %q", got)
	}

	s.stopKamailio()
	s.startKamailio(false)
	start := time.Now()
	s.waitDNS("trunk.example.com", "2")
	t.Logf("the last known addresses were there %v after the service answered", time.Since(start))
	if got := s.probe("named-call:5091"); !strings.HasPrefix(got, own) {
		t.Errorf("after a restart during the outage: %q", got)
	}

	// it is back, with another address: the calls follow, and nothing goes to the old one
	s.hosts("127.0.0.1 trunk.example.com")
	s.waitDNS("trunk.example.com", "1")
	for range 3 {
		if got := s.probe("named-call:5091"); !strings.HasPrefix(got, loopback) {
			t.Errorf("after the address changed: %q", got)
		}
	}
	s.hosts(s.ip + " trunk.example.com") // and to the first one again
	for end := time.Now().Add(45 * time.Second); ; time.Sleep(time.Second) {
		got := s.probe("named-call:5091")
		if strings.HasPrefix(got, own) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the first address again: %q", got)
		}
	}
}

// The workers never ask: a name server on the loopback writes down every question, and the names a peer gives for itself are none of them, while the BYEs the
// SBC makes itself reach both sides at the addresses they signal from.
func TestAPeersOwnNameIsNeverLookedUp(t *testing.T) {
	for _, how := range []string{"contact", "route", "again"} {
		t.Run(how, func(t *testing.T) {
			skipWhenTopologyIsForced(t, "the names are read in the Contact and the Record-Route as the peers wrote them")
			s := newSBCWith(t, "--dns", "127.0.0.1")
			if out, err := run(30*time.Second, "", nil, "docker", "exec", "-d", s.name, "/work/siprobe", s.ip, "dns-sink"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			s.waitFor("dns-asked", 10*time.Second)
			s.boot(namedOne(), nil, nil)
			result := s.probeAsync("named-peers:" + how)
			s.waitFor("established", 15*time.Second)
			start := time.Now()
			d := dialogID.FindStringSubmatch(s.kamcmd("dlg.list"))
			if d == nil {
				t.Fatal("no dialog")
			}
			s.kamcmd("dlg.end_dlg", d[1], d[2])
			if got := result(); got != "trunk=BYE caller=BYE" {
				t.Errorf("the SBC's own BYEs: %q", got)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("the end of the call took %v", d)
			}
			s.waitDNS("trunk.example.com", "3")
			asked, err := os.ReadFile(filepath.Join(s.dir, "dns-asked"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(asked), "trunk.example.com") {
				t.Errorf("the name server was not asked for the trunk (so this test proves nothing): %q", asked)
			}
			if strings.Contains(string(asked), "peer.example") {
				t.Errorf("a peer's name was looked up:\n%s", asked)
			}
		})
	}
}
