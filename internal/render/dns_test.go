// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// resolver runs the generated script offline: getent answers from a file, date says the time of the test, and kamcmd writes down what it is told.
type resolver struct {
	t           *testing.T
	dir, script string
	now         int
}

// step is what one run did.
type step struct{ out, commands, said string }

func newResolver(t *testing.T, c config.Config) *resolver {
	t.Helper()
	r := &resolver{t: t, dir: t.TempDir(), now: 1_800_000_000}
	r.script = strings.ReplaceAll(mustRender(t, c)["osbc-dns.sh"], DNSStatePath, filepath.Join(r.dir, "addresses"))
	r.write("timeout", "#!/bin/sh\n# -k 1 10 command...\necho \"$3\" >> "+filepath.Join(r.dir, "limits")+"\nshift 3\nexec \"$@\"\n")
	r.write("getent", "#!/bin/sh\nset -- "+r.dir+"/name-$2\n[ -f \"$1\" ] || exit 2\nwhile read -r ip; do printf '%s STREAM x\\n%s DGRAM\\n' \"$ip\" \"$ip\"; done < \"$1\"\n")
	r.write("kamcmd", "#!/bin/sh\n[ -f "+r.dir+"/down ] && exit 255\nexec cat > "+r.dir+"/commands\n")
	r.write("logger", "#!/bin/sh\ncat >/dev/null\n")
	r.write("sync", "#!/bin/sh\nexit 0\n")
	return r
}

func (r *resolver) write(name, body string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, name), []byte(body), 0o755); err != nil { //nolint:gosec // test stubs must be executable
		r.t.Fatal(err)
	}
}

// name sets the answer for a name; no address: it does not resolve.
func (r *resolver) name(name string, ips ...string) {
	r.t.Helper()
	if len(ips) == 0 {
		_ = os.Remove(filepath.Join(r.dir, "name-"+name))
		return
	}
	r.write("name-"+name, strings.Join(ips, "\n")+"\n")
}

func (r *resolver) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(r.dir, name)) //nolint:gosec // a file of the test's own directory
	return string(b)
}

// run runs the script after so many seconds.
func (r *resolver) run(after int, args ...string) step {
	r.t.Helper()
	r.now += after
	r.write("date", "#!/bin/sh\necho "+strconv.Itoa(r.now)+"\n")
	r.write("osbc-dns.sh", r.script)
	_ = os.Remove(filepath.Join(r.dir, "commands"))
	cmd := exec.CommandContext(context.Background(), "sh", append([]string{filepath.Join(r.dir, "osbc-dns.sh")}, args...)...) //nolint:gosec // runs the generated script on stubs
	cmd.Env = append(os.Environ(), "PATH="+r.dir+":/usr/bin:/bin")
	var se strings.Builder
	cmd.Stderr = &se
	out, err := cmd.Output()
	if err != nil {
		r.t.Fatalf("%v\n%s\n%s", err, out, se.String())
	}
	return step{strings.TrimSpace(string(out)), r.read("commands"), se.String()}
}

func (r *resolver) want(what string, s step, out string, commands ...string) {
	r.t.Helper()
	if s.out != out {
		r.t.Errorf("%s: it says %q, want %q", what, s.out, out)
	}
	for _, c := range commands {
		if no, ok := strings.CutPrefix(c, "!"); ok {
			if strings.Contains(s.commands, no) {
				r.t.Errorf("%s: %q must not be in\n%s", what, no, s.commands)
			}
		} else if !strings.Contains(s.commands, c+"\n") {
			r.t.Errorf("%s: %q is missing from\n%s", what, c, s.commands)
		}
	}
}

func namedTrunk(listen string, allowed ...string) config.Config {
	c := base()
	c.Listen.Address = listen
	c.Trunks = []config.Trunk{{Name: "t", Host: "Trunk.example.com", Port: 5060, Transport: "udp"}}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "t"}}
	c.Emergency = nil
	c.Security.AllowedSources = allowed
	return c
}

func TestTheResolverScriptTrustsEveryAddressOfEveryName(t *testing.T) {
	c := namedTrunk("192.0.2.1", "carrier.example.com", "big.example.com", "dead.example.com", "twin-a.example.com", "twin-b.example.com")
	r := newResolver(t, c)
	r.name("trunk.example.com", "198.51.100.9")
	r.name("carrier.example.com", "10.9.9.1", "10.9.9.2", "2001:db8::7", "0.0.0.0", "::", "10.9.9.3%eth0")
	var big []string
	for i := range 100 {
		big = append(big, fmt.Sprintf("172.16.1.%d", i+1))
	}
	r.name("big.example.com", big...)
	r.name("twin-a.example.com", "192.0.2.50")
	r.name("twin-b.example.com", "192.0.2.50")
	s := r.run(0)
	r.want("all", s, "incomplete", "htable.sets dnstrusted s:10.9.9.1 s:1", "htable.sets dnstrusted s:10.9.9.2 s:1", "htable.sets dnstrusted s:2001:db8::7 s:1", "htable.sets dnstrusted s:198.51.100.9 s:1", "!0.0.0.0", "! s:::", "!eth0")
	if n := strings.Count(s.commands, "172.16.1."); n != 64 { // 100 answers for one name: 64 are taken
		t.Errorf("at most 64 addresses per name, got %d", n)
	}
	if n := strings.Count(s.commands, "192.0.2.50"); n != 1 { // two names, one address
		t.Errorf("an address two names share is stored once, got %d", n)
	}
	if l := strings.Fields(r.read("limits")); len(l) != 6 || strings.Join(l, "") != strings.Repeat("10", 6) { // every lookup is bounded
		t.Errorf("each of the six lookups must run under timeout -k 1 10, saw %q", l)
	}
	if !strings.Contains(s.said, "dead.example.com did not resolve") {
		t.Errorf("a name without an address must be reported, got %q", s.said)
	}
	if s = r.run(30); strings.Contains(s.said, "did not resolve") {
		t.Errorf("the same is not said every 30 s: %q", s.said)
	}

	// The run cap is fair: when there are more addresses than the cap, every name keeps its first addresses
	// and the ones cut are each name's last, and the cut is reported.
	r.script = strings.Replace(r.script, "cap=4096", "cap=6", 1)
	s = r.run(30)
	if n := strings.Count(s.commands, "dnstrusted"); n != 6 {
		t.Errorf("a cap of 6 must store 6, got %d", n)
	}
	r.want("cap", s, "incomplete", "htable.sets dnstrusted s:10.9.9.1 s:1", "htable.sets dnstrusted s:172.16.1.1 s:1", "htable.sets dnstrusted s:192.0.2.50 s:1", "htable.sets dnstrusted s:198.51.100.9 s:1", "!172.16.1.60")
	if !strings.Contains(s.said, "not trusted") {
		t.Errorf("the cut must be reported: %q", s.said)
	}
}

// The address in use, and what a failed lookup takes away: nothing, for a week.
func TestTheResolverKeepsTheLastKnownAddress(t *testing.T) {
	r := newResolver(t, namedTrunk("192.0.2.1"))
	const a, b = "dns.add_a s:trunk.example.com 604800 s:198.51.100.9 0", "dns.add_a s:trunk.example.com 604800 s:198.51.100.10 0"
	r.want("a start with no file and nothing looked up", r.run(0, "last"), "incomplete", "htable.seti dnsname s:trunk.example.com 3", "!dns.add")
	s := r.run(1)
	r.want("never resolved", s, "incomplete", "htable.seti dnsname s:trunk.example.com 3", "!dns.")
	if !strings.Contains(s.said, "no address is known") {
		t.Errorf("said %q", s.said)
	}
	r.name("trunk.example.com", "198.51.100.9", "198.51.100.10")
	r.want("resolved", r.run(2), "ok", "htable.seti dnsname s:trunk.example.com 1", a, "!100.10 0")

	// the order of the answers changes: the address stays for five minutes
	r.name("trunk.example.com", "198.51.100.10", "198.51.100.9")
	r.want("another order", r.run(30), "ok", a, "!100.10 0")
	r.want("another order for long", r.run(300), "ok", b, "dns.add_a s:trunk.example.com 0 s:198.51.100.9 0")

	// the address is not in the answer any more: at once
	r.name("trunk.example.com", "198.51.100.9")
	s = r.run(30)
	r.want("the address changed", s, "ok", a, "dns.add_a s:trunk.example.com 0 s:198.51.100.10 0")
	if strings.Index(s.commands, a) > strings.Index(s.commands, "dns.add_a s:trunk.example.com 0 ") {
		t.Errorf("the new address comes before the old one ends:\n%s", s.commands)
	}

	r.name("trunk.example.com")
	s = r.run(30)
	r.want("an outage", s, "incomplete", "htable.seti dnsname s:trunk.example.com 2", "dns.add_a s:trunk.example.com 604770 s:198.51.100.9 0", "!dnstrusted")
	if !strings.Contains(s.said, "its last known address is used") {
		t.Errorf("said %q", s.said)
	}
	r.want("a restart after half an hour", r.run(1800, "last"), "incomplete", "htable.seti dnsname s:trunk.example.com 2", "htable.setxs dnstrusted s:198.51.100.9 s:1 1770", "dns.add_a s:trunk.example.com 602970 s:198.51.100.9 0")
	r.want("a restart after a day", r.run(86400, "last"), "incomplete", "htable.seti dnsname s:trunk.example.com 2", "!dnstrusted", "dns.add_a s:trunk.example.com 516570 s:198.51.100.9 0")
	r.want("the clock went back", r.run(-90*86400, "last"), "incomplete", "dns.add_a s:trunk.example.com 604800 s:198.51.100.9 0")
	r.want("six days", r.run(95*86400), "incomplete", "htable.seti dnsname s:trunk.example.com 2")
	r.want("eight days", r.run(2*86400), "incomplete", "htable.seti dnsname s:trunk.example.com 3", "dns.delete_a s:trunk.example.com", "!dns.add")
	r.name("trunk.example.com", "198.51.100.10")
	s = r.run(30)
	r.want("back", s, "ok", "htable.seti dnsname s:trunk.example.com 1", b)
	if !strings.Contains(s.said, "resolves again") {
		t.Errorf("said %q", s.said)
	}

	r.write("down", "")
	if s = r.run(30); s.out != "failed" {
		t.Errorf("Kamailio cannot be reached: %q", s.out)
	}
}

// The file is read by a script whose output is commands: what is not a name of the configuration, a number or an address is not taken from it.
func TestTheResolverTakesOnlyWhatItKnowsFromItsFile(t *testing.T) {
	r := newResolver(t, namedTrunk("192.0.2.1"))
	now := strconv.Itoa(r.now)
	for name, line := range map[string]string{
		"another name":     "k other.example.com " + now + " 1 0 0 198.51.100.9 198.51.100.9",
		"no time":          "k trunk.example.com x 1 0 0 198.51.100.9 198.51.100.9",
		"cut short":        "k trunk.example.com " + now + " 1 0",
		"not an address":   "k trunk.example.com " + now + " 1 0 0 $(reboot) core.kill",
		"the other family": "k trunk.example.com " + now + " 1 0 0 2001:db8::7 2001:db8::7",
		"garbage":          "\x00\x01\xff k k k",
	} {
		r.write("addresses", line+"\n")
		s := r.run(0, "last")
		r.want(name, s, "incomplete", "htable.seti dnsname s:trunk.example.com 3", "!dns.add", "!other", "!reboot", "!kill")
	}
	r.write("addresses", "k trunk.example.com "+now+" 1 0 0 198.51.100.9 198.51.100.9 $(reboot)\n")
	r.want("one bad address", r.run(0, "last"), "incomplete", "htable.setxs dnstrusted s:198.51.100.9 s:1 3600", "!reboot")
}

// The address is one of the family the SBC listens on, and IPv4 comes first where it has both.
func TestTheResolverTakesAnAddressTheSBCCanSendFrom(t *testing.T) {
	for listen, want := range map[string][]string{
		"192.0.2.1":    {"dns.add_a s:trunk.example.com 604800 s:198.51.100.9 0", "!add_aaaa"},
		"2001:db8::1a": {"dns.add_aaaa s:trunk.example.com 604800 s:2001:db8::7 0", "!add_a "},
	} {
		r := newResolver(t, namedTrunk(listen))
		r.name("trunk.example.com", "2001:db8::7", "198.51.100.9")
		r.want(listen, r.run(0), "ok", append(want, "htable.sets dnstrusted s:2001:db8::7 s:1", "htable.sets dnstrusted s:198.51.100.9 s:1")...)
		if b := r.read("addresses"); !strings.HasPrefix(b, "k trunk.example.com 1800000000 1 1800000000 0 ") {
			t.Errorf("%s: the file %q", listen, b)
		}
		before, _ := os.Stat(filepath.Join(r.dir, "addresses"))
		r.run(30)
		if after, _ := os.Stat(filepath.Join(r.dir, "addresses")); !after.ModTime().Equal(before.ModTime()) {
			t.Errorf("%s: the file is written though nothing changed", listen)
		}
	}
	r := newResolver(t, namedTrunk("192.0.2.1"))
	r.name("trunk.example.com", "2001:db8::7")
	r.want("no address of the family", r.run(0), "incomplete", "htable.seti dnsname s:trunk.example.com 3", "!dns.add")
}

// Kamailio's entry of a name keeps every address it ever had and has room for 255: it is made anew now and then.
func TestAnEntryOfTheCacheDoesNotGrowForEver(t *testing.T) {
	r := newResolver(t, namedTrunk("192.0.2.1"))
	anew := 0
	for i := range 130 {
		r.name("trunk.example.com", fmt.Sprintf("198.51.100.%d", i+1))
		if strings.Contains(r.run(30).commands, "dns.delete_a s:trunk.example.com\ndns.add_a s:trunk.example.com 604800 ") {
			anew++
		}
	}
	if anew != 2 {
		t.Errorf("made anew %d times in 129 changes, want 2", anew)
	}
}

// Every trunk with a host name has the gate, whether or not a rule names it, and the refusal goes the way of the others: to the next destination first.
func TestATrunkWithoutAnAddressIsNotSentTo(t *testing.T) {
	const gate = "if ($sht(dnsname=>trunk.example.com) == $null || $sht(dnsname=>trunk.example.com) == 3) {\n"
	c := namedTrunk("192.0.2.1")
	c.Trunks[0].MaxCalls = 4
	f := mustRender(t, c)
	inOrder(t, dispatchBlock(t, f["routes.cfg"], "t"), gate, "route(DNS_NONE);\n", `sl_send_reply("503", "Service Unavailable");`+"\n\t\t\texit;", "cap", "$du = \"sip:Trunk.example.com:5060;transport=udp\";")

	// a name that only a capture feed has is looked up for sending alone, and nobody is trusted by it
	c = namedTrunk("192.0.2.1")
	c.Trunks[0].Host = "203.0.113.5"
	c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "lab", Type: "hep", Transport: "udp", InsecurePlaintext: true, Address: "Capture.example.com:9060", SIP: true}}}
	inOrder(t, mustRender(t, c)["osbc-dns.sh"], "\ntrust=\"\"", "\nsend=\"capture.example.com\"\n")

	c = failingOver()
	for i := range c.Trunks {
		if c.Trunks[i].Name == "psap" {
			c.Trunks[i].Host = "trunk.example.com"
		}
	}
	f = mustRender(t, c)
	inOrder(t, dispatchBlock(t, f["routes.cfg"], "psap"), "$var(trunkdyn) = ", gate, "if ($var(rn1) =~ \".\") {", "route(NEXT_TRUNK);", "route(DNS_NONE);")
	alt := block(t, f["kamailio.cfg"]+f["routes.cfg"], "route[DISPATCH_ALT] {")
	inOrder(t, alt[strings.Index(alt, "# trunk psap"):], gate, "$var(ovfno) = 1;\n\t\t\treturn;", "$du = ")
	if strings.Contains(alt, "DNS_NONE") {
		t.Error("a destination passed over after a reply is not a refused call")
	}
}

// Nothing in the process that handles a packet asks a name server; only the media relay's module does at its start, when the relay has a name, and then briefly.
func TestKamailioHasNoNameServer(t *testing.T) {
	c := namedTrunk("192.0.2.1")
	if m := mustRender(t, c)["kamailio.cfg"]; !strings.Contains(m, "\ndns_servers_no=0\n") || strings.Contains(m, "dns_retr") {
		t.Error("dns_servers_no=0 is missing")
	}
	c.RTPEngine.Socket = "udp:relay.example.com:22222"
	if m := mustRender(t, c)["kamailio.cfg"]; strings.Contains(m, "dns_servers_no") || !strings.Contains(m, "\ndns_retr_time=1\ndns_retr_no=1\n") {
		t.Error("a relay with a name is looked up by its module, with a limit")
	}
}

// The service writes its file of addresses in a directory of its own, which is there after a reboot, and may write there.
func TestTheServiceMayKeepTheAddresses(t *testing.T) {
	dir := filepath.Dir(DNSStatePath)
	for file, line := range map[string]string{
		"osbc-tmpfiles.conf":  "\nd " + dir + " 0700 kamailio kamailio -\n",
		"osbc-hardening.conf": "\nReadWritePaths=/run/kamailio -" + dir + "\n",
	} {
		b, err := os.ReadFile("../../packaging/sbc/" + file) //nolint:gosec // a file of this repository
		if err != nil || !strings.Contains(string(b), line) {
			t.Errorf("%s lacks %q (%v)", file, line, err)
		}
	}
}

// The first lookup after a start gives each name two seconds only: a dead name does not keep the others waiting for its ten.
func TestTheFirstLookupIsQuick(t *testing.T) {
	r := newResolver(t, namedTrunk("192.0.2.1", "dead.example.com"))
	r.name("trunk.example.com", "198.51.100.9")
	r.want("quick", r.run(0, "quick"), "incomplete", "dns.add_a s:trunk.example.com 604800 s:198.51.100.9 0", "htable.seti dnsname s:trunk.example.com 1")
	if l := strings.Join(strings.Fields(r.read("limits")), ","); l != "2,2" {
		t.Errorf("limits %q, want 2 for each of the two names", l)
	}
}

// A file that cannot be written costs the memory over a restart, not the addresses.
func TestTheAddressesAreGivenWhenTheFileCannotBeWritten(t *testing.T) {
	r := newResolver(t, namedTrunk("192.0.2.1"))
	r.script = strings.ReplaceAll(r.script, filepath.Join(r.dir, "addresses"), filepath.Join(r.dir, "missing", "addresses"))
	r.name("trunk.example.com", "198.51.100.9")
	for range 2 {
		r.want("no directory", r.run(30), "ok", "htable.sets dnstrusted s:198.51.100.9 s:1", "dns.add_a s:trunk.example.com 604800 s:198.51.100.9 0", "htable.seti dnsname s:trunk.example.com 1")
	}
}
