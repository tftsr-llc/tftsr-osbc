// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
		sendToTheName(t, f, "trunk.example.com:5091")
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
			if out, err := s.exec("rm", "-f", hostdns.StatePath, hostdns.RunPath); err != nil {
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
	if out, err := s.exec("rm", "-f", hostdns.StatePath, hostdns.RunPath); err != nil {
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
	for _, how := range []string{"contact", "route", "again", "renamed", "shared", "answered"} {
		t.Run(how, func(t *testing.T) {
			skipWhenTopologyIsForced(t, "the names are read in the Contact and the Record-Route as the peers wrote them")
			s := newSBCWith(t, "--dns", "127.0.0.1")
			if out, err := run(30*time.Second, "", nil, "docker", "exec", "-d", s.name, "/work/siprobe", s.ip, "dns-sink"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			s.waitFor("dns-asked", 10*time.Second)
			s.boot(namedOne(), nil, nil)
			names := []string{"caller.peer.example", "trunk.peer.example"}
			if how == "answered" {
				names[1] = "first-trunk.peer.example" // the dialog, and so the BYE, stays with the name of the trunk's first answer
			}
			if how == "shared" {
				// another call has the caller's first name: this one gives up its own names only
				names = append(names, "first-caller.peer.example")
				s.kamcmd("htable.sets", "dnspeer", "first-caller.peer.example", s.ip)
				s.kamcmd("htable.sets", "dnspeerby", "first-caller.peer.example", "another")
				how = "renamed"
			}
			result := s.probeAsync("named-peers:" + how)
			s.waitFor("established", 15*time.Second)
			start := time.Now()
			d := dialogID.FindStringSubmatch(s.kamcmd("dlg.list"))
			if d == nil {
				t.Fatal("no dialog")
			}
			// each side has one name, or a peer could fill the tables with a new one in every INVITE of a call
			if out := s.kamcmd("htable.dump", "dnspeer"); strings.Count(out, ".peer.example") != len(names) || slices.ContainsFunc(names, func(n string) bool { return !strings.Contains(out, "name: "+n+"\n") }) {
				t.Errorf("the names of the two sides:\n%s", out)
			}
			if out := s.kamcmd("dns.lookup", "a", "first-caller.peer.example"); len(names) == 2 && strings.Contains(out, s.ip) {
				t.Errorf("a name that was given up is still in the cache:\n%s", out)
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

// movedShortlyBefore brings the names from this container's address to the loopback, and then DNS falls silent. The times of the file stay as they are: it all
// happens within the hour.
func (s *sbc) movedShortlyBefore(names ...string) {
	s.t.Helper()
	at := func(ip string) {
		var lines []string
		for _, n := range names {
			lines = append(lines, ip+" "+n)
		}
		s.hosts(lines...)
	}
	until := func(what string, is func(n *hostdns.Name) bool) {
		for end := time.Now().Add(80 * time.Second); ; time.Sleep(300 * time.Millisecond) {
			f, done := s.dnsState(), 0
			for _, n := range names {
				if e := f.Names[n]; e != nil && is(e) {
					done++
				}
			}
			if done == len(names) {
				return
			}
			if time.Now().After(end) {
				s.t.Fatalf("never %s: %+v", what, f.Names)
			}
		}
	}
	at(s.ip)
	until("resolved", func(n *hostdns.Name) bool { return n.Verdict == hostdns.Answered && n.Use.String() == s.ip })
	at("127.0.0.1")
	until("moved", func(n *hostdns.Name) bool { return n.Use.String() == "127.0.0.1" })
	s.hosts()
	until("silent", func(n *hostdns.Name) bool { return n.OldEnd != 0 })
}

// Nobody can tell a carrier that moved from a forged answer: until DNS answers again a call goes to the new address, and to the one before when that does not take it.
func TestACallGoesToTheOldAddressWhenTheNewOneDoesNotTakeIt(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.noLabCapture = true
	s.boot(namedOne(func(c *config.Config) {
		c.Trunks[1].MaxCalls = 1 // the call counts once, and its place is free after it
		c.Routing = []config.RoutingRule{{Name: "us", Prefix: "1555", To: []string{"one", "carrier-a"}}, {Name: "sos", Prefix: "911", To: []string{"one", "carrier-a"}}}
	}), func(f Files) {
		weaken(t, f, "route[CDR_SFX] {\n", "route[CDR_SFX] {\n\txlog(\"L_INFO\", \"RECORD $var(cdr_out) $var(cdr_du) end\\n\");\n")
	}, nil)
	s.movedShortlyBefore("trunk.example.com")
	for _, c := range []struct{ how, want string }{
		{"ok,ok", "went=new uris=1 final=200 bye=new"},
		{"silent,ok", "went=new,old uris=1 final=200 bye=old"},
		{"503,okbye", "went=new,old uris=1 final=200 bye=caller"},
		{"408,ok", "went=new,old uris=1 final=200 bye=old"},
		{"503,ok,911", "went=new,old uris=1 final=200 bye=old"},
		{"silent,okbye,911", "went=new,old uris=1 final=200 bye=caller"},
		{"503,503,911", "went=new,old,next uris=2 final=486"},
		{"silent,silent", "went=new,old,next uris=2 final=486"},
		{"404,ok", "went=new uris=1 final=404"},
		// an emergency call goes to the old address after every refusal but "busy" and "cancelled"
		{"403,ok,911", "went=new,old uris=1 final=200 bye=old"},
		{"404,ok,911", "went=new,old uris=1 final=200 bye=old"},
		{"500,ok,911", "went=new,old uris=1 final=200 bye=old"},
		{"603,ok,911", "went=new,old uris=1 final=200 bye=old"},
		{"486,ok,911", "went=new uris=1 final=486"},
		{"600,ok,911", "went=new uris=1 final=600"},
		{"487,ok,911", "went=new uris=1 final=487"},
		// the refusal of the new address does not hide what the old one says
		{"603,503,911", "went=new,old,next uris=2 final=486"},
		{"404,silent,911", "went=new,old,next uris=2 final=486"},
		{"603,404,911", "went=new,old uris=1 final=404"},
		// a challenge: another address may take the call without a password, and when none does the caller is asked for it
		{"407,ok,911", "went=new,old uris=1 final=200 bye=old"},
		{"407,486,911", "went=new,old uris=1 final=486"},
		{"407,404,911", "went=new,old,next uris=2 final=486"},
		{"404,407,911", "went=new,old uris=1 final=407 realm=old"},
		{"407,ok", "went=new uris=1 final=407 realm=new"},
		// who hung up is not called for again
		{"cancel487,ok,911", "went=new uris=1 final=487"},
		{"cancel403,ok,911", "went=new uris=1 final=403"},
		{"cancel603,ok,911", "went=new uris=1 final=603"},
		{"603,ok", "went=new uris=1 final=603"},
	} {
		if got := s.probe("old-address:" + c.how); got != c.want {
			t.Errorf("%s: got %q, want %q", c.how, got, c.want)
		}
	}
	if n := s.stat("dns_old_address"); n != 18 {
		t.Errorf("dns_old_address = %d, want 18", n)
	}
	// the record of each call has the address that took it, or refused it last
	log, err := os.ReadFile(filepath.Join(s.dir, "kamailio.log"))
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]int{}
	for _, m := range regexp.MustCompile(`RECORD (\S+) sip:([^:]+)`).FindAllStringSubmatch(string(log), -1) {
		records[m[1]+" "+m[2]]++
	}
	if want := map[string]int{"one 127.0.0.1": 10, "one " + s.ip: 13, "carrier-a " + s.ip: 5}; !maps.Equal(records, want) {
		t.Errorf("the records: %v, want %v", records, want)
	}
	// the same after a restart in the outage, before any lookup has ended
	s.stopKamailio()
	s.startKamailio(false)
	if got := s.probe("old-address:503,ok,911"); got != "went=new,old uris=1 final=200 bye=old" {
		t.Errorf("after a restart: %q", got)
	}
	// DNS answers again: the name has one address
	s.hosts("127.0.0.1 trunk.example.com")
	s.waitDNS("trunk.example.com", "1")
	if got := s.probe("old-address:503,ok"); got != "went=new,next uris=2 final=486" {
		t.Errorf("DNS answers: %q", got)
	}
}

// A call that rings at the new address stays there, for as long as it rings.
func TestACallThatRangDoesNotGoToTheOldAddress(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.noLabCapture = true
	s.boot(namedOne(func(c *config.Config) {
		c.Routing = append(c.Routing, config.RoutingRule{Name: "sos", Prefix: "911", To: []string{"one"}})
	}), nil, nil)
	s.movedShortlyBefore("trunk.example.com")
	if got := s.probe("old-address:ring,ok,911"); !strings.HasPrefix(got, "went=new uris=1 final=") || strings.Contains(got, "final=4") || strings.Contains(got, "final=5") {
		t.Errorf("911: %q", got)
	}
	if got := s.probe("old-address:ring,ok"); !strings.HasPrefix(got, "went=new uris=1 final=") || strings.Contains(got, "final=4") || strings.Contains(got, "final=5") {
		t.Errorf("%q", got)
	}
}

// The demand for a password is there for the caller also when the rule has more destinations and none of them can take the call: a trunk whose name has no address,
// and one nothing can be sent to. The caller calls again with the password, and the carrier takes the call.
func TestTheDemandStaysWhenNoOtherDestinationCanTakeTheCall(t *testing.T) {
	for _, to := range [][]string{{"one", "two"}, {"one", "two", "away"}} {
		t.Run(strings.Join(to, ","), func(t *testing.T) {
			s := newSBCWith(t, "--dns", silentNameServer, "--cap-add", "NET_ADMIN")
			s.noLabCapture = true
			s.boot(namedOne(func(c *config.Config) {
				// (a call to 911 is offered to the trunks that the rule does not name too, so there are no others)
				c.Trunks, c.Routes = append(c.Trunks[1:], config.Trunk{Name: "two", Host: "two.example.com", Port: 5091, Transport: "udp"}), nil
				if len(to) > 2 {
					c.Trunks = append(c.Trunks, config.Trunk{Name: "away", Host: "198.51.100.78", Port: 5091, Transport: "udp"})
				}
				c.Routing = append(c.Routing, config.RoutingRule{Name: "sos", Prefix: "911", To: to})
			}), nil, nil)
			if out, err := s.exec("ip", "route", "add", "unreachable", "198.51.100.78"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			s.movedShortlyBefore("trunk.example.com")
			for how, want := range map[string]string{"407,404,911": "went=new,old uris=1 final=407 realm=new", "407,silent,911": "went=new,old uris=1 final=407 realm=new",
				"403,404,911": "went=new,old uris=1 final=404", "407,486,911": "went=new,old uris=1 final=486"} {
				if got := s.probe("old-address:" + how); got != want {
					t.Errorf("%s: %q, want %q", how, got, want)
				}
			}
		})
	}
}

// A demand for a password from the new address does not end an emergency call, and with no other destination the caller gets it when the old one fails.
func TestTheCallerIsAskedForThePasswordOfTheNewAddress(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.noLabCapture = true
	s.boot(namedOne(func(c *config.Config) {
		c.Trunks, c.Routes = c.Trunks[1:], nil
		c.Routing = append(c.Routing, config.RoutingRule{Name: "sos", Prefix: "911", To: []string{"one"}})
	}), nil, nil)
	s.movedShortlyBefore("trunk.example.com")
	for how, want := range map[string]string{"407,ok,911": "went=new,old uris=1 final=200 bye=old",
		// an old address that says nothing has 3 s after a refusal of the new one, and one that says that it is working has the time of any call
		"407,silent,911": "went=new,old uris=1 final=407 realm=new", "403,silent,911": "went=new,old uris=1 final=408",
		"407,slow,911": "went=new,old uris=1 final=200 bye=old", "403,slow,911": "went=new,old uris=1 final=200 bye=old",
		// what the old address decided, and a caller who hangs up, end the call as if nobody had asked for a password
		"407,486,911": "went=new,old uris=1 final=486", "407,600,911": "went=new,old uris=1 final=600", "407,ring480,911": "went=new,old uris=1 final=480",
		"407,cancel487,911": "went=new,old uris=1 final=487", "403,486,911": "went=new,old uris=1 final=486",
		"401,404,911": "went=new,old uris=1 final=401 realm=new",
		// a demand of more than 8000 characters is left out, and without any other the old address's answer stands; a line break in one makes no header
		"407long,404,911": "went=new,old uris=1 final=407 realm=new demands=1", "407huge,404,911": "went=new,old uris=1 final=404",
		"407fold,404,911": "went=new,old uris=1 final=407 realm=new demands=1", "407lf,404,911": "went=new,old uris=1 final=407 realm=new demands=1",
		"407cr,404,911": "went=new,old uris=1 final=407 realm=new demands=1",
		"407,404,911":   "went=new,old uris=1 final=407 realm=new", "407,503,911": "went=new,old uris=1 final=407 realm=new", "404,407,911": "went=new,old uris=1 final=407 realm=old"} {
		if got := s.probe("old-address:" + how); got != want {
			t.Errorf("%s: %q, want %q", how, got, want)
		}
	}
}

// The new address cannot be reached at all: nothing is sent, so no answer and no timer moves the call on.
func TestANewAddressWithoutARouteIsOneThatDoesNotAnswer(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer, "--cap-add", "NET_ADMIN")
	s.noLabCapture = true
	s.boot(namedOne(func(c *config.Config) {
		c.Routing = append(c.Routing, config.RoutingRule{Name: "sos", Prefix: "911", To: []string{"one"}})
	}), nil, nil)
	s.movedShortlyBefore("trunk.example.com")
	s.kamcmd("htable.sets", "dnsname", "trunk.example.com", "198.51.100.77")
	if out, err := s.exec("ip", "route", "add", "unreachable", "198.51.100.77"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, how := range []string{"silent,ok", "silent,okbye,911"} {
		if got := s.probe("old-address:" + how); !strings.HasPrefix(got, "went=old uris=1 final=200 bye=") || strings.Contains(got, "lost") || strings.Contains(got, "none") {
			t.Errorf("%s: %q", how, got)
		}
	}
}

// A TLS trunk is called only where its certificate was seen, at the old address too: with nobody at the new one the calls go to the old one, and with a
// certificate of another name there they go nowhere.
func TestTheOldAddressOfATLSTrunkNeedsItsCertificate(t *testing.T) {
	for host, good := range map[string]bool{"pbx.test": true, "other.test": false} {
		t.Run(host, func(t *testing.T) {
			s := newSBCWith(t, "--dns", silentNameServer)
			s.boot(func(c *config.Config) {
				trunkConfig("")(c)
				c.Trunks[0].Host = host
				c.Security.AllowedSources = []string{c.Listen.Address}
			}, nil, prepPKI(t))
			s.movedShortlyBefore(host)
			got := s.probe("tls-trunk")
			if good {
				// both addresses have the certificate, and the new one leaves the INVITE without an answer
				if got := s.probe("tls-old"); got != "went=new,old final=486" {
					t.Errorf("both: %q", got)
				}
				time.Sleep(35 * time.Second) // what was seen of the certificates ends after 30 s
				if got := s.probe("tls-old-other"); !strings.HasPrefix(got, "went=new final=") || strings.Contains(got, "486") {
					t.Errorf("another certificate at the old address: %q", got)
				}
			}
			if good != (strings.Contains(got, "invite=true") && strings.Contains(got, "sni=pbx.test")) || !good && !strings.Contains(got, "caller=SIP/2.0_503") {
				t.Errorf("%q", got)
			}
		})
	}
}

// Trunks with names in a parallel rule: the requests of the call go to the address of the one that answered, and the call counts are its own. When none of them
// takes the call, the old addresses of those whose name moved are rung together.
func TestAParallelRuleOfTrunksWithNames(t *testing.T) {
	s := newSBCWith(t, "--dns", silentNameServer)
	s.noLabCapture = true
	names := []string{"one.example.com", "two.example.com", "three.example.com"}
	s.boot(forking(func(c *config.Config) {
		for i, n := range []string{"one", "two", "three"} {
			trunkNamed(c, n).Host = names[i]
			trunkNamed(c, n).MaxCalls = 1
		}
	}), nil, nil)
	s.hosts(s.ip+" "+names[0], s.ip+" "+names[1], s.ip+" "+names[2])
	for _, n := range names {
		s.waitDNS(n, "1")
	}
	const whole = "seen=one,two,three answered=true anchored=true ended=true cancelled="
	calls := func(what string, want map[string]string) {
		for answers, w := range want {
			if got := s.probe("fork:" + answers); got != w {
				t.Errorf("%s, %s: got %q, want %q", what, answers, got, w)
			}
		}
	}
	calls("resolved", map[string]string{"ring,ok,silent": whole + "one", "silent,ring,ok": whole + "two", "ok,late,late": whole + "two,three"})
	s.movedShortlyBefore(names...) // nobody listens on the loopback: every INVITE that arrives was sent to an old address
	started := s.stat("dns_old_address")
	calls("moved", map[string]string{"ring,ok,silent": whole + "one", "silent,ring,ok": whole + "two", "ok,late,late": whole + "two,three", "486,486,486": "seen=one,two,three final=486 cancelled=-"})
	if n := s.stat("dns_old_address") - started; n != 4 {
		t.Errorf("dns_old_address = %d, want 4", n)
	}
}

// The Route of a call to 911 that keeps its service URN names the trunk as the operator wrote it: a proxy of the ESInet compares it with its own name.
func TestTheRouteOfALoSTCallNamesTheTrunk(t *testing.T) {
	s := startLoST(t, 16, "", nil, func(c *config.Config) { c.Trunks[1].Host = "psap-b.example.org" })
	s.hosts(s.ip + " psap-b.example.org")
	s.waitDNS("psap-b.example.org", "1")
	got := s.probe("lost-call:urn:geo=10")
	wantCall(t, "geo", got, "psap-b")
	if field(got, "ruri") != "urn:service:sos" || !strings.Contains(got, "route=<sip:psap-b.example.org:5081;transport=udp;lr>") {
		t.Errorf("%q", got)
	}
}
