// SPDX-License-Identifier: AGPL-3.0-only

package hostdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// world is a host with a signalling service whose tables end by the time of day, as Kamailio's do.
type world struct {
	t     *testing.T
	dir   string
	clock Clock
	dns   map[string]string // "NAME FAMILY" -> "answered IP...", "gone", "silent"
	c     Config

	trust map[string]int64 // address -> end, by the time of day
	send  map[string]string
	cache map[string]string
	calls []string
	said  []string
	rpc   error
	old   map[string]string
	bind  map[string]int64 // "NAME::ADDRESS" -> end, the addresses of the names of proxy sets
	copy  string           // the path of the copy in memory
}

const start = 1_800_000_000

func TestMain(m *testing.M) {
	syncFile = func(*os.File) error { return nil }
	os.Exit(m.Run())
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, dir: t.TempDir(), clock: Clock{"a", 1000, start}, dns: map[string]string{}, c: Config{Trust: []string{"c.example"}, Send: []string{"c.example"}, Families: []int{4}}}
	w.empty()
	return w
}

func (w *world) empty() {
	w.trust, w.send, w.cache, w.old, w.bind = map[string]int64{}, map[string]string{}, map[string]string{}, map[string]string{}, map[string]int64{}
}

func (w *world) runner() *Runner {
	return &Runner{Config: w.c, State: filepath.Join(w.dir, "sub", "addresses.json"), Copy: w.copy, Now: func() Clock { return w.clock }, Say: func(s string) { w.said = append(w.said, s) },
		Lookup: func(_ context.Context, name string, family int) Result {
			f := strings.Fields(w.dns[name+" "+strconv.Itoa(family)])
			if len(f) == 0 {
				return Result{Verdict: Gone}
			}
			r := Result{Verdict: Verdict(f[0])}
			for _, ip := range f[1:] {
				if ip == "hosts" {
					r.Hosts = true
					continue
				}
				r.Addrs = append(r.Addrs, netip.MustParseAddr(ip))
			}
			return r
		},
		RPC: func(method string, args ...any) ([]any, error) {
			w.calls = append(w.calls, strings.TrimSpace(method+" "+strings.Trim(fmt.Sprint(args), "[]")))
			if w.rpc != nil {
				return nil, w.rpc
			}
			switch method {
			case "htable.setxs":
				n := int64(args[3].(int)) // (the command takes no text here)
				if n < 1 || n > Lapse {
					w.t.Errorf("an entry of %d seconds", n)
				}
				if args[0] == TableBind {
					w.bind[args[1].(string)] = w.clock.Wall + n
					return nil, nil
				}
				w.trust[args[1].(string)] = w.clock.Wall + n
			case "htable.sets":
				if args[0] == TableOld {
					w.old[args[1].(string)] = args[2].(string)
				} else {
					w.send[args[1].(string)] = args[2].(string)
				}
			case "htable.delete":
				if args[0] == TableOld {
					delete(w.old, args[1].(string))
					return nil, nil
				}
				if args[0] == TableBind {
					delete(w.bind, args[1].(string))
					return nil, nil
				}
				if _, ok := w.trust[args[1].(string)]; !ok {
					return nil, &binrpc.Fault{Code: 500, Reason: "no such key"}
				}
				delete(w.trust, args[1].(string))
			case "dns.add_a", "dns.add_aaaa":
				w.cache[args[0].(string)] = args[2].(string)
			case "dns.delete_a", "dns.delete_aaaa":
				delete(w.cache, args[0].(string))
			default:
				w.t.Errorf("unknown command %s", method)
			}
			return nil, nil
		}}
}

func (w *world) run() string { w.calls = nil; return w.runner().Run(context.Background()) }

// pass lets so many seconds go by with a run every 30, or every 120 or 600 when they are many.
func (w *world) pass(seconds int64) {
	step := int64(30)
	if seconds > 600 {
		step = 120
	}
	if seconds > 48*hour {
		step = 600
	}
	for s := int64(0); s < seconds; s += step {
		d := min(step, seconds-s)
		w.clock.Uptime += d
		w.clock.Wall += d
		w.run()
	}
}

func (w *world) trusted(ip string) bool { return w.trust[ip] > w.clock.Wall }

func (w *world) want(what string, trusted bool, ip, send string) {
	w.t.Helper()
	if w.trusted(ip) != trusted {
		w.t.Errorf("%s: %s is trusted: %v, want %v", what, ip, !trusted, trusted)
	}
	if w.send["c.example"] != send {
		w.t.Errorf("%s: calls go to %q, want %q", what, w.send["c.example"], send)
	}
}

// restart empties the tables, as a restart of the signalling service does, and loads what is known.
func (w *world) restart() []string {
	w.t.Helper()
	w.empty()
	lines, err := w.runner().Known()
	if err != nil && len(lines) == 0 {
		w.t.Fatal(err)
	}
	for _, l := range lines {
		f := strings.Split(l, "|")
		switch f[0] {
		case "b":
			n, _ := strconv.ParseInt(f[3], 10, 64)
			if n < 1 || n > Lapse {
				w.t.Errorf("%q", l)
			}
			w.bind[f[1]+"::"+f[2]] = w.clock.Wall + n
		case "s":
			w.send[f[1]] = f[2]
		case "o":
			w.old[f[1]] = f[2]
		default:
			n, _ := strconv.ParseInt(f[2], 10, 64)
			if n < 1 || n > Lapse {
				w.t.Errorf("%q", l)
			}
			w.trust[f[1]] = w.clock.Wall + n
		}
	}
	return lines
}

func (w *world) reboot(boot string, off int64) {
	w.clock = Clock{boot, 20, w.clock.Wall + off}
	if w.copy != "" {
		_ = os.Remove(w.copy) // the memory of the host
	}
	w.restart()
}

const (
	hour = 3600
	ip1  = "198.51.100.1"
	ip2  = "198.51.100.2"
)

// aged is a world whose carrier has been seen for two hours, at ip1.
func aged(t *testing.T) *world {
	w := newWorld(t)
	w.dns["c.example 4"] = "answered " + ip1
	if out := w.run(); out != "ok" {
		t.Fatal(out)
	}
	w.pass(2 * hour)
	w.want("at the start", true, ip1, ip1)
	return w
}

func TestSilenceTrustsTheLastKnownAddressForADay(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "silent"
	w.pass(23 * hour)
	w.want("after 23 hours", true, ip1, ip1)
	w.pass(hour - 60)
	w.want("a minute before the day ends", true, ip1, ip1)
	w.pass(120)
	w.want("after a day: calls still go to it", false, ip1, ip1)
	w.pass(5 * 24 * hour)
	w.want("after 6 days", false, ip1, ip1)
	w.pass(24 * hour)
	w.want("after 7 days", false, ip1, NoAddress)
	w.dns["c.example 4"] = "answered " + ip1
	w.pass(30)
	w.want("back", true, ip1, ip1)
}

func TestAnAnswerEndsTheTrustWithinTheHour(t *testing.T) {
	for what, says := range map[string]string{"gone": "gone", "moved": "answered " + ip2} {
		t.Run(what, func(t *testing.T) {
			to, stood := ip1, func(w *world) {
				w.dns["c.example 4"] = says
				w.pass(stands) // that it is gone counts only then
			}
			if what == "moved" {
				to, stood = ip2, func(*world) {}
			}
			w := aged(t)
			stood(w)
			w.dns["c.example 4"] = says
			w.pass(hour - 60)
			w.want("within the hour", true, ip1, to)
			w.pass(120)
			w.want("after it", false, ip1, to)

			// the verdict stays when the name server falls silent after it
			w = aged(t)
			stood(w)
			w.dns["c.example 4"] = says
			w.pass(600)
			w.dns["c.example 4"] = "silent"
			w.pass(hour - 700)
			w.want("silent, within the hour", true, ip1, to)
			w.pass(200)
			w.want("silent, after it", false, ip1, to)
			w.restart()
			w.pass(hour)
			w.want("silent, and a restart", false, ip1, to)
		})
	}
}

func TestDNSComesBackLateWithAnotherAddress(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "silent"
	w.pass(23 * hour)
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(30)
	w.want("the new address at once", true, ip2, ip2)
	w.pass(hour + 30)
	w.want("the old one is over", false, ip1, ip2)
}

func TestAnAddressSeenForAShortTimeIsNotTrustedForADay(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "answered 203.0.113.66" // one forged answer, and then silence
	w.pass(30)
	w.dns["c.example 4"] = "silent"
	w.pass(hour - 60)
	if !w.trusted("203.0.113.66") {
		t.Error("an address keeps its hour")
	}
	w.pass(120)
	if w.trusted("203.0.113.66") {
		t.Error("an address seen once is trusted for more than an hour")
	}
	// time between two answers is not time in which the address was seen
	w = newWorld(t)
	w.dns["c.example 4"] = "answered " + ip1
	w.run()
	w.dns["c.example 4"] = "silent"
	w.pass(50 * 60)
	w.dns["c.example 4"] = "answered " + ip1
	w.pass(30)
	w.dns["c.example 4"] = "silent"
	w.pass(hour + 60)
	w.want("seen twice", false, ip1, ip1)
	w = newWorld(t)
	for range 3 {
		w.dns["c.example 4"] = "answered " + ip1
		w.pass(30)
		w.dns["c.example 4"] = "silent"
		w.pass(50 * 60)
	}
	w.pass(11 * 60)
	w.want("seen three times in two and a half hours", false, ip1, ip1)
}

func TestARestartGoesOnWithTheTimeThatIsLeft(t *testing.T) {
	for _, how := range []string{"the service", "the host"} {
		t.Run(how, func(t *testing.T) {
			again := func(w *world) {
				if how == "the host" {
					w.reboot("b"+strconv.FormatInt(w.clock.Wall, 10), 60)
				} else {
					w.restart()
				}
			}
			w := aged(t)
			w.dns["c.example 4"] = "silent"
			w.pass(2 * hour)
			again(w)
			w.want("hour 2, before any lookup", true, ip1, ip1)
			w.pass(21 * hour)
			again(w)
			w.want("hour 23", true, ip1, ip1)
			w.pass(hour + 60)
			w.want("after the day", false, ip1, ip1)
			again(w)
			w.want("hour 25", false, ip1, ip1)
			w.pass(60)
			w.want("hour 25, looked up", false, ip1, ip1)
		})
	}
	w := aged(t)
	w.dns["c.example 4"] = "silent"
	w.reboot("b", 23*hour)
	w.want("switched off for 23 hours", true, ip1, ip1)
	w.reboot("c", 2*hour)
	w.want("and for 2 more", false, ip1, ip1)
	w.reboot("d", 8*24*hour)
	if _, ok := w.send["c.example"]; ok {
		t.Errorf("an address of 9 days is loaded: %v", w.send)
	}
}

// The time of day jumps in a running host, both ways, for one run and for good.
func TestAClockThatJumpsTakesNothingAwayAndGivesNothing(t *testing.T) {
	const days = 24 * hour
	for _, jump := range []int64{10 * days, -10 * days, 30 * hour, -30 * hour} {
		w := aged(t)
		w.dns["c.example 4"] = "silent"
		w.pass(2 * hour)
		w.clock.Wall += jump
		w.pass(30)
		w.want(fmt.Sprintf("jump of %d", jump), true, ip1, ip1)
		w.pass(21 * hour)
		w.want(fmt.Sprintf("jump of %d, hour 23", jump), true, ip1, ip1)
		w.pass(hour + 60)
		w.want(fmt.Sprintf("jump of %d, after the day", jump), false, ip1, ip1)
		w.clock.Wall -= jump
		w.pass(30)
		w.want(fmt.Sprintf("jump of %d and back, after the day", jump), false, ip1, ip1)
	}
	// a host that starts with a time that is too early and has it put right a little later, or some hours later (its time server is behind the same dead link)
	for _, late := range []int64{60, 5 * hour} {
		w := aged(t)
		w.dns["c.example 4"] = "silent"
		w.reboot("b", 600-10*days)
		w.pass(late)
		w.clock.Wall += 10 * days
		w.pass(30)
		w.want("started early", true, ip1, ip1)
		w.pass(23*hour - late)
		w.want("started early, hour 23", true, ip1, ip1)
		w.pass(hour)
		w.want("started early, after the day", false, ip1, ip1)
	}
	// switched off for 30 hours with a clock that says one: the correction ends the trust, in the first hours
	w := aged(t)
	w.dns["c.example 4"] = "silent"
	w.reboot("b", hour)
	w.pass(5 * hour)
	w.want("off for one hour, says the clock", true, ip1, ip1)
	w.clock.Wall += 29 * hour
	w.pass(30)
	w.want("it was 30", false, ip1, ip1)
	// later a jump is the clock's own business
	w = aged(t)
	w.dns["c.example 4"] = "silent"
	w.reboot("b", hour)
	w.pass(7 * hour)
	w.clock.Wall += 29 * hour
	w.pass(30)
	w.want("a jump in the eighth hour", true, ip1, ip1)
	// a trust that has ended is not begun again by a clock that is put back: only an answer does it. Calls go on to the address.
	w = aged(t)
	w.dns["c.example 4"] = "silent"
	w.reboot("b", 30*hour)
	w.pass(60)
	w.want("off for 30 hours", false, ip1, ip1)
	w.clock.Wall -= 30 * hour
	w.pass(60)
	w.want("put back", false, ip1, ip1)
	w.restart()
	w.want("put back, and a restart", false, ip1, ip1)
	w.reboot("c", 60)
	w.pass(60)
	w.want("put back, and another boot", false, ip1, ip1)
	w.dns["c.example 4"] = "answered " + ip1
	w.pass(30)
	w.want("an answer", true, ip1, ip1)
	// moved, and then the time of day goes back: the entry of the table would live on
	w = aged(t)
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(60)
	w.clock.Wall -= days
	w.pass(hour)
	w.want("moved and the clock back", false, ip1, ip2)
}

func TestEachFamilyIsJudgedForItself(t *testing.T) {
	const six = "2001:db8::1"
	w := newWorld(t)
	w.c.Families = []int{4, 6}
	w.dns["c.example 4"], w.dns["c.example 6"] = "answered "+ip1, "answered "+six
	w.run()
	w.pass(2 * hour)
	w.want("both", true, six, ip1)
	w.dns["c.example 6"] = "silent"
	w.pass(23 * hour)
	w.want("IPv6 silent", true, six, ip1)
	if n := w.name(); n.Verdict != Silent || n.FromEnd-w.clock.Wall > hour+60 {
		t.Errorf("the end of the trust in the IPv6 address must be told: %+v", n)
	}
	w.pass(hour + 60)
	w.want("IPv6 silent for a day", false, six, ip1)
	if !w.trusted(ip1) {
		t.Error("the IPv4 address is in every answer")
	}
	w.dns["c.example 4"] = "gone"
	w.dns["c.example 6"] = "answered " + six
	w.pass(30 + stands)
	w.want("IPv6 alone", true, six, "["+six+"]")
	// a name without IPv6 whose server drops those questions works
	w = aged(t)
	w.c.Families = []int{4, 6}
	w.dns["c.example 6"] = "silent"
	if out := w.run(); out != "ok" || w.name().Verdict != Answered {
		t.Errorf("%s %+v", out, w.name())
	}
}

func (w *world) name() *Name {
	w.t.Helper()
	f, err := Read(w.runner().State)
	if err != nil {
		w.t.Fatal(err)
	}
	return f.Names["c.example"]
}

func TestTheEndsAreTimesOfDayThatDoNotMove(t *testing.T) {
	w := aged(t)
	stop := w.clock.Wall
	w.dns["c.example 4"] = "silent"
	w.pass(30)
	n := w.name()
	if n.Verdict != Silent || n.Since != stop+30 || n.FromEnd != stop+Trust || n.SendEnd != stop+Keep {
		t.Errorf("%+v, stopped at %d", n, stop)
	}
	w.pass(5 * hour)
	if m := w.name(); m.FromEnd != n.FromEnd || m.SendEnd != n.SendEnd || m.Since != n.Since {
		t.Errorf("%+v became %+v", n, m)
	}
	w.dns["c.example 4"] = "gone"
	w.pass(30)
	if m := w.name(); m.Verdict != Silent || m.FromEnd != n.FromEnd {
		t.Errorf("a server says that it is gone, for the first time: %+v", m)
	}
	w.pass(stands)
	if m := w.name(); m.Verdict != Gone || m.FromEnd > w.clock.Wall+Lapse {
		t.Errorf("gone: %+v at %d", m, w.clock.Wall)
	}
	if len(w.said) != 2 || !strings.Contains(w.said[0], "no name server answers") || !strings.Contains(w.said[1], "it has no address") {
		t.Errorf("said %q", w.said)
	}
}

func TestTheAddressInUseStaysForAWhile(t *testing.T) {
	w := newWorld(t)
	w.dns["c.example 4"] = "answered " + ip1 + " " + ip2
	w.run()
	w.dns["c.example 4"] = "answered " + ip2 + " " + ip1
	w.pass(240)
	w.want("four minutes", true, ip2, ip1)
	w.pass(120)
	w.want("six minutes", true, ip1, ip2)
	if w.cache["c.example"] != ip2 {
		t.Errorf("Kamailio's cache has %v", w.cache)
	}
	w.dns["c.example 4"] = "answered " + ip1
	w.pass(30)
	w.want("the address in use is gone from the answer", true, ip2, ip1)
}

func TestAddressesNoDNSMayGiveAreNotUsed(t *testing.T) {
	w := newWorld(t)
	w.c.Families, w.c.Own = []int{4, 6}, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::99")}
	bad := []string{"127.0.0.1", "169.254.1.1", "224.0.0.5", "255.255.255.255", "0.0.0.0", "0.1.2.3", "192.0.2.1"}
	bad6 := []string{"::1", "::", "fe80::1", "ff02::1", "2001:db8::99", "::ffff:198.51.100.1"}
	w.dns["c.example 4"] = "answered " + strings.Join(bad, " ") + " " + ip1
	w.dns["c.example 6"] = "answered " + strings.Join(bad6, " ")
	w.run()
	w.want("one good", true, ip1, ip1)
	if len(w.trust) != 1 {
		t.Errorf("trusted: %v", w.trust)
	}
	w.dns["c.example 4"] = "answered 127.0.0.1"
	if out := w.run(); out != "incomplete" || w.name().Verdict != Silent {
		t.Errorf("%s %+v", out, w.name())
	}
	// a filter that answers 0.0.0.0 for a blocked name has not said where the carrier is
	w = aged(t)
	w.dns["c.example 4"] = "answered 0.0.0.0"
	w.pass(23 * hour)
	w.want("blocked for 23 hours", true, ip1, ip1)
	w = newWorld(t)
	w.c.Own = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	// what the host's own file says is not DNS
	w.dns["c.example 4"] = "answered hosts 127.0.0.1"
	w.run()
	w.want("the hosts file", true, "127.0.0.1", "127.0.0.1")
}

// Each name is given to the signalling service when it is known, not when the last one is.
func TestANameDoesNotWaitForAnother(t *testing.T) {
	w := newWorld(t)
	w.c = Config{Trust: []string{"c.example", "dead.example"}, Send: []string{"c.example", "dead.example"}, Families: []int{4}}
	w.dns["c.example 4"], w.dns["dead.example 4"] = "answered "+ip1, "silent"
	r := w.runner()
	published := make(chan struct{})
	look, rpc := r.Lookup, r.RPC
	r.Lookup = func(ctx context.Context, name string, family int) Result {
		if name == "dead.example" {
			<-published // without the fix this never comes, and the test ends by its time limit
		}
		return look(ctx, name, family)
	}
	r.RPC = func(method string, args ...any) ([]any, error) {
		out, err := rpc(method, args...)
		if method == "htable.setxs" {
			close(published)
		}
		return out, err
	}
	if out := r.Run(context.Background()); out != "incomplete" {
		t.Error(out)
	}
	if w.send["dead.example"] != NoAddress {
		t.Errorf("a name that was looked up and has none: %v", w.send)
	}
}

func TestTheCapTakesEveryNameItsLastAddresses(t *testing.T) {
	w := newWorld(t)
	w.c = Config{Families: []int{4}}
	for i := range 100 {
		n := fmt.Sprintf("n%d.example", i)
		w.c.Trust = append(w.c.Trust, n)
		w.dns[n+" 4"] = "answered"
		for j := range 64 {
			w.dns[n+" 4"] += fmt.Sprintf(" 10.%d.0.%d", i, j+1)
		}
	}
	w.run()
	if len(w.trust) != trustCap {
		t.Errorf("%d addresses", len(w.trust))
	}
	for i := range 100 {
		if !w.trusted(fmt.Sprintf("10.%d.0.40", i)) || w.trusted(fmt.Sprintf("10.%d.0.42", i)) {
			t.Fatalf("name %d", i)
		}
	}
	if !slices.ContainsFunc(w.said, func(s string) bool { return strings.Contains(s, "more than 4096") }) {
		t.Errorf("%q", w.said)
	}
}

func TestTwoNamesOfOneAddress(t *testing.T) {
	w := aged(t)
	w.c.Trust = append(w.c.Trust, "d.example")
	w.dns["d.example 4"] = "answered " + ip1
	w.pass(30)
	w.dns["c.example 4"] = "gone"
	w.pass(2 * hour)
	w.want("the other name still has it", true, ip1, ip1)
}

func TestASignallingServiceThatDoesNotAnswerEndsTheRun(t *testing.T) {
	w := aged(t)
	done := func() int64 {
		f, err := Read(w.runner().State)
		if err != nil {
			t.Fatal(err)
		}
		return f.Done
	}
	was := done()
	for i := range 20 {
		n := fmt.Sprintf("n%d.example", i)
		w.c.Send = append(w.c.Send, n)
		w.dns[n+" 4"] = "answered " + ip2
	}
	w.rpc = errors.New("timeout")
	w.clock.Uptime, w.clock.Wall = w.clock.Uptime+30, w.clock.Wall+30
	if out := w.run(); out != "failed" || len(w.calls) != maxRefused || done() != was {
		t.Errorf("%s after %d commands, done %d (was %d)", out, len(w.calls), done(), was)
	}
	w.rpc = &binrpc.Fault{Code: 500, Reason: "No such htable"}
	if out := w.run(); out != "failed" || done() != was {
		t.Errorf("a command that was refused: %s", out)
	}
	w.rpc = nil
	if out := w.run(); out != "ok" || done() == was {
		t.Errorf("%s", out)
	}
}

func TestAStateThatCannotBeRead(t *testing.T) {
	w := aged(t)
	path := w.runner().State
	for _, b := range []string{"", "{", `{"version":2,"names":{}}`, `{"version":1}`, `{"version":1,"names":{"c.example":null}}`, `{"version":1,"names":{"c.example":{"addrs":[{"ip":""}]}}}`} {
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if out := w.run(); out != "ok" {
			t.Errorf("%q: %s", b, out)
		}
		w.want(b, true, ip1, ip1)
		if kept, err := os.ReadFile(path + ".bad"); err != nil || string(kept) != b { //nolint:gosec // a file of the test
			t.Errorf("%q: beside it %q %v", b, kept, err)
		}
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o007 != 0 {
		t.Errorf("%v %v", fi, err)
	}
}

// One entry that is damaged takes nothing from the other names, in the middle of an outage and over a restart.
func TestADamagedEntryIsLeftOut(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "silent"
	w.pass(60)
	path := w.runner().State
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`null`, `7`, `{}`, `{"verdict":"silent","use":"x"}`, `{"verdict":"silent","addrs":[{"ip":""}]}`, `{"verdict":"silent","old":{"ip":""}}`, `{"verdict":"silent","none":{"4":null}}`} {
		text := strings.Replace(string(b), `"names":{`, `"names":{"bad.example":`+bad+`,`, 1)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil { //nolint:gosec // a file of the test
			t.Fatal(err)
		}
		w.said = nil
		w.empty()
		lines, err := w.runner().Known()
		if err == nil || !strings.Contains(err.Error(), "bad.example") || len(lines) != 2 {
			t.Errorf("%s: %q %v", bad, lines, err)
		}
		w.run()
		w.want(bad, true, ip1, ip1)
		if kept, err := os.ReadFile(path + ".bad"); err != nil || string(kept) != text || len(w.said) != 1 { //nolint:gosec // a file of the test
			t.Errorf("%s: %v %q", bad, err, w.said)
		}
	}
}

// block makes the directory of a file one that nobody can write to, root included: it is a file.
func block(t *testing.T, path string) (free func()) {
	t.Helper()
	dir := filepath.Dir(path)
	if err := errors.Join(os.Rename(dir, dir+".away"), os.WriteFile(dir, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := errors.Join(os.Remove(dir), os.Rename(dir+".away", dir)); err != nil {
			t.Fatal(err)
		}
	}
}

// With a disk that cannot be written every run would begin with the state of hours ago, and the first silence would end every trust.
func TestADiskThatCannotBeWrittenTakesNoTrustAway(t *testing.T) {
	for _, how := range []string{"cannot be opened", "is read-only"} {
		t.Run(how, func(t *testing.T) {
			w := aged(t)
			w.copy = filepath.Join(w.dir, "run", "osbc-dns.json")
			w.pass(30)
			disk := w.runner().State
			old, err := os.ReadFile(disk) //nolint:gosec // a file of the test
			if err != nil {
				t.Fatal(err)
			}
			free := block(t, disk)
			look := func(seconds int64) {
				if how == "cannot be opened" {
					w.pass(seconds)
					return
				}
				// the old file can be read, and not replaced
				for range seconds / 120 {
					free()
					if err := os.WriteFile(disk, old, 0o600); err != nil { //nolint:gosec // a file of the test
						t.Fatal(err)
					}
					r := w.runner()
					r.Lookup = func(ctx context.Context, name string, family int) Result {
						if fi, err := os.Stat(filepath.Dir(disk)); err == nil && fi.IsDir() {
							free = block(t, disk)
						}
						return w.runner().Lookup(ctx, name, family)
					}
					w.clock.Uptime, w.clock.Wall = w.clock.Uptime+120, w.clock.Wall+120
					r.Run(context.Background())
				}
			}
			w.said = nil
			look(30 * hour)
			at := w.clock.Wall
			w.dns["c.example 4"] = "silent"
			look(23 * hour)
			w.want("silent for 23 hours", true, ip1, ip1)
			w.restart()
			w.want("and a restart of the service", true, ip1, ip1)
			f, _ := Newest(disk, w.copy)
			if f.Unkept == 0 || f.Unkept > at-29*hour || f.Done != w.clock.Wall {
				t.Errorf("unkept since %d, done %d, now %d", f.Unkept, f.Done, w.clock.Wall)
			}
			if n := len(slices.DeleteFunc(slices.Clone(w.said), func(s string) bool { return !strings.Contains(s, "cannot be kept on the disk") })); n != 1 {
				t.Errorf("said %d times", n)
			}
			look(hour + 240)
			w.want("a day", false, ip1, ip1)
			free()
			w.run()
			if f, err := Read(disk); err != nil || f.Unkept != 0 {
				t.Errorf("the disk is back: %+v %v", f, err)
			}
		})
	}
	w := aged(t)
	w.copy = filepath.Join(w.dir, "run", "osbc-dns.json")
	w.run()
	block(t, w.runner().State)
	block(t, w.copy)
	if out := w.run(); out != "failed" {
		t.Error(out)
	}
	w.want("with no file at all", true, ip1, ip1)
}

func TestANameThatLeftTheConfigurationIsKeptForAWeek(t *testing.T) {
	w := aged(t)
	both := w.c
	w.c = Config{Trust: []string{"d.example"}, Families: []int{4}}
	w.dns["d.example 4"] = "answered " + ip2
	w.pass(30)
	w.dns["c.example 4"] = "silent"
	if lines := w.restart(); len(lines) != 1 || !strings.Contains(lines[0], ip2) {
		t.Errorf("loaded: %q", lines)
	}
	w.pass(6 * 24 * hour)
	if len(w.send) != 0 || w.trusted(ip1) {
		t.Errorf("published: %v %v", w.send, w.trust)
	}
	if w.name() == nil {
		t.Fatal("forgotten after six days")
	}
	w.c = both
	w.run()
	w.want("back in the configuration", false, ip1, ip1)
	w.c = Config{Trust: []string{"d.example"}, Families: []int{4}}
	w.pass(24*hour + 60)
	if w.name() != nil {
		t.Errorf("%+v", w.name())
	}
	// the names of a thousand mistakes do not grow the file without an end
	f := &File{Version: 1, Names: map[string]*Name{}}
	for i := range maxRemoved + 5 {
		f.Names[fmt.Sprintf("x%d.example", i)] = &Name{Addrs: []Addr{{Good: int64(1000 + i)}}}
	}
	s := &session{Runner: w.runner(), f: f, now: 5000}
	s.removed()
	if len(f.Names) != maxRemoved || f.Names["x4.example"] != nil || f.Names["x5.example"] == nil {
		t.Errorf("%d names", len(f.Names))
	}
}

// One wrong answer that a name is gone, or a zone that is being loaded, ends no trust.
func TestThatANameIsGoneCountsWhenItHasStood(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "gone"
	w.pass(30)
	w.dns["c.example 4"] = "silent"
	w.pass(22 * hour)
	w.want("one answer that it is gone, and silence", true, ip1, ip1)
	w.dns["c.example 4"] = "gone"
	w.pass(30)
	w.want("and one more, hours later", true, ip1, ip1)
	w.pass(30)
	if w.name().Verdict != Silent {
		t.Errorf("%+v", w.name())
	}
	w = aged(t)
	for range 100 {
		w.dns["c.example 4"] = "gone"
		w.pass(240)
		if v := w.name().Verdict; v != Silent {
			t.Fatalf("the minutes of two outages were added up: %s", v)
		}
		w.dns["c.example 4"] = "answered " + ip1
		w.pass(30)
	}
	w.want("a server that knows it now and then", true, ip1, ip1)
	// a family that a name gives up is no outage of the name
	w = aged(t)
	w.c.Families = []int{4, 6}
	w.dns["c.example 6"] = "answered 2001:db8::1"
	w.pass(30)
	w.dns["c.example 6"] = "gone"
	if out := w.run(); out != "ok" || w.name().Verdict != Answered {
		t.Errorf("%s %+v", out, w.name())
	}
}

func (w *world) wantOld(what, old string) {
	w.t.Helper()
	if w.old["c.example"] != old {
		w.t.Errorf("%s: the second address is %q, want %q", what, w.old["c.example"], old)
	}
	left := int64(0)
	if n := w.name(); n.OldEnd != 0 {
		left = n.OldEnd - w.clock.Wall
	}
	if (left > 0) != (old != "") {
		w.t.Errorf("%s: %d seconds are left, says the file", what, left)
	}
}

// Nobody can tell a carrier that moved shortly before an outage from a forged answer: both addresses are tried until DNS answers again.
func TestTheOldAddressIsTheSecondOneWhenANameMovedShortlyBeforeTheOutage(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(30)
	w.wantOld("moved, and DNS answers", "")
	w.pass(50 * 60)
	w.dns["c.example 4"] = "silent"
	w.pass(30)
	w.wantOld("silent within the hour", ip1)
	w.want("the new one is first", true, ip1, ip2)
	if len(w.said) != 1 || !strings.Contains(w.said[0], ip2) || !strings.Contains(w.said[0], ip1) {
		t.Errorf("said %q", w.said)
	}
	w.restart()
	if w.old["c.example"] != ip1 {
		t.Errorf("after a restart: %v", w.old)
	}
	w.pass(hour)
	w.want("the old one sends no calls after its hour", false, ip1, ip2)
	w.wantOld("but gets them", ip1)
	w.reboot("b", 2*24*hour)
	w.run()
	w.wantOld("after a reboot", ip1)
	w.pass(4*24*hour + 20*hour)
	w.wantOld("before its week is over", ip1)
	w.pass(3 * hour)
	w.wantOld("after its week", "")
	w.want("the new one has a little more", false, ip1, NoAddress)

	w = aged(t)
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(30)
	w.dns["c.example 4"] = "silent"
	w.pass(300)
	w.wantOld("silent", ip1)
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(30)
	w.wantOld("DNS answers again", "")
	w.pass(hour)
	w.dns["c.example 4"] = "silent"
	w.pass(300)
	w.wantOld("silent more than an hour after the change", "")

	// forged, and forged again: the old one is the carrier's
	w = aged(t)
	w.dns["c.example 4"] = "answered 203.0.113.66"
	w.pass(60)
	w.dns["c.example 4"] = "answered 203.0.113.67"
	w.pass(60)
	w.dns["c.example 4"] = "silent"
	w.pass(30)
	w.wantOld("forged twice", ip1)
	w.want("forged twice", true, ip1, "203.0.113.67")
	// forged and put right: nothing is sent to the forged one
	w = aged(t)
	w.dns["c.example 4"] = "answered 203.0.113.66"
	w.pass(60)
	w.dns["c.example 4"] = "answered " + ip1
	w.pass(30)
	w.dns["c.example 4"] = "silent"
	w.pass(30)
	w.wantOld("forged and put right", "")
	w.want("forged and put right", true, ip1, ip1)
	// an address that is still in the answers has not been left
	w = newWorld(t)
	w.dns["c.example 4"] = "answered " + ip1 + " " + ip2
	w.pass(30)
	w.dns["c.example 4"] = "answered " + ip2 + " " + ip1
	w.pass(400)
	w.dns["c.example 4"] = "silent"
	w.pass(30)
	w.wantOld("two addresses in another order", "")
}

// Times in the file that lie in the future (a file from a copied disk, a clock that was wrong) give no address more than its time.
func TestTimesInTheFutureGiveNoMoreTime(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(60)
	w.dns["c.example 4"] = "silent"
	w.pass(30)
	path := w.runner().State
	f, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	const far = 1000 * 24 * hour
	n := f.Names["c.example"]
	n.Taken, n.Old.Good, n.Old.At = n.Taken+far, n.Old.Good+far, n.Old.At+far
	for i := range n.Addrs {
		n.Addrs[i].Good, n.Addrs[i].Until = n.Addrs[i].Good+far, n.Addrs[i].Until+far
	}
	if err := f.write(path); err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.want("loaded", true, ip2, ip2)
	w.pass(hour + 120)
	w.want("the old one", false, ip1, ip2)
	w.pass(24 * hour)
	w.want("a day", false, ip2, ip2)
	w.pass(6 * 24 * hour)
	w.want("a week", false, ip2, NoAddress)
	w.wantOld("a week", "")
	// and a file that was written while the clock of the host was years ahead
	w = aged(t)
	w.dns["c.example 4"] = "silent"
	path = w.runner().State
	if f, err = Read(path); err != nil {
		t.Fatal(err)
	}
	f.Wall += far
	if err := f.write(path); err != nil {
		t.Fatal(err)
	}
	w.reboot("b", 60)
	w.pass(24*hour + 300)
	w.want("a file from the future", false, ip1, ip1)
}

// A run that a stopped service left behind writes at the same time as the first run of the next one: the file is always whole.
func TestTwoRunsMayWriteAtTheSameTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "addresses.json")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			f := &File{Version: 1, Names: map[string]*Name{}}
			for i := range 300 {
				f.Names[fmt.Sprintf("name%d.example.com", i)] = &Name{Verdict: Silent}
				if err := f.write(path); err != nil {
					t.Error(err)
					return
				}
				if _, err := Read(path); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if left, _ := filepath.Glob(filepath.Dir(path) + "/*"); len(left) != 1 {
		t.Errorf("%v", left)
	}
	old := path + ".new-1"
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(old, time.Time{}, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := (&File{Version: 1, Names: map[string]*Name{}}).write(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("what a power cut left behind stays for ever")
	}
}

// The uptime and the time of day do not change their second at the same moment: a time that was said once stays the same, and only a real change moves it.
func TestATimeThatWasSaidStands(t *testing.T) {
	for _, c := range []struct{ before, t, now, wall, want int64 }{
		{0, 5000, 1000, 100_000, 104_000}, {104_000, 5000, 1001, 100_000, 104_000}, {104_000, 5000, 1000, 100_001, 104_000},
		{104_000, 5000, 1000, 100_000 + drift, 104_000 + drift}, {104_000, 5000 - drift, 1000, 100_000, 104_000 - drift}, {104_000, 0, 1000, 100_000, 0},
	} {
		if got := stable(c.before, c.t, c.now, c.wall); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

// The hint of a name that needs the search list is looked for once, when the name is said to have no address, after the addresses of every name were given.
func TestANameThatNeedsTheSearchListIsSaidInFull(t *testing.T) {
	w := newWorld(t)
	w.c.Trust, w.c.Send = append(w.c.Trust, "trunk.site"), append(w.c.Send, "trunk.site")
	w.dns["c.example 4"] = "answered " + ip1
	asked := 0
	full := "trunk.site.corp.example"
	run := func() {
		w.calls = nil
		r := w.runner()
		r.InFull = func(_ context.Context, name string, families []int) string {
			if asked++; name != "trunk.site" || len(families) != 1 || w.send["c.example"] != ip1 || !w.trusted(ip1) {
				t.Errorf("%s %v, before the addresses were given: %v", name, families, w.send)
			}
			return full
		}
		r.Run(context.Background())
		w.clock.Uptime, w.clock.Wall = w.clock.Uptime+30, w.clock.Wall+30
	}
	hint := func() string {
		f, err := Read(w.runner().State)
		if err != nil {
			t.Fatal(err)
		}
		return f.Names["trunk.site"].Full
	}
	run()
	run()
	if asked != 1 || w.send["trunk.site"] != NoAddress || hint() != full || !strings.Contains(strings.Join(w.said, "\n"), "trunk.site is not completed with the search list any more, write it in full: "+full) {
		t.Errorf("asked %d times, calls go to %q, said %q", asked, w.send["trunk.site"], w.said)
	}
	w.dns["trunk.site 4"] = "silent" // nobody says that it has no address
	run()
	if asked != 1 || hint() != "" {
		t.Errorf("silent: asked %d times, %q", asked, hint())
	}
	delete(w.dns, "trunk.site 4")
	full = ""
	w.said = nil
	run()
	if asked != 2 || hint() != "" || strings.Contains(strings.Join(w.said, "\n"), "in full") {
		t.Errorf("no such name: asked %d times, said %q", asked, w.said)
	}
}

// An entry that cannot be read in the newer copy is taken from the other one, and is not known for longer by that.
func TestADamagedEntryIsTakenFromTheOtherCopy(t *testing.T) {
	for _, damaged := range []string{"disk", "memory"} {
		w := newWorld(t)
		w.copy = filepath.Join(w.dir, "run", "osbc-dns.json")
		w.dns["c.example 4"] = "answered " + ip1
		w.pass(2 * hour)
		w.dns["c.example 4"] = "silent"
		w.pass(hour)
		disk := w.runner().State
		newer, older := disk, w.copy
		if damaged == "memory" {
			newer, older = older, newer
		}
		f, err := Read(newer)
		if err != nil {
			t.Fatal(err)
		}
		f.Seq++
		f.Names["gone.example"] = &Name{Verdict: Gone}
		if err := f.write(newer); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(newer) //nolint:gosec // a file of the test
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(newer, []byte(strings.Replace(string(b), `"c.example":{"verdict"`, `"c.example":{"verdict":7,"was"`, 1)), 0o600); err != nil { //nolint:gosec // as above
			t.Fatal(err)
		}
		if f, err := Newest(older, newer); err == nil || f.Seq == 0 || f.Names["c.example"] == nil || f.Names["gone.example"] == nil {
			t.Errorf("%s: %v %+v", damaged, err, f.Names)
		}
		w.restart()
		w.want(damaged+": loaded", true, ip1, ip1)
		w.pass(22 * hour)
		w.want(damaged+": within the day", true, ip1, ip1)
		w.pass(hour + 300)
		w.want(damaged+": after the day", false, ip1, ip1)
		w.pass(6 * 24 * hour)
		w.want(damaged+": after the week", false, ip1, NoAddress)
	}
}

// Of two copies of one boot the times of each follow the gap that copy knew: an entry taken over keeps its age.
func TestAnEntryOfTheOtherCopyKeepsItsAge(t *testing.T) {
	entry := func(at int64) map[string]*Name {
		return map[string]*Name{"c.example": {Verdict: Silent, Use: netip.MustParseAddr(ip1), Addrs: []Addr{{IP: netip.MustParseAddr(ip1), State: In, Good: at, Seen: 2 * hour, Until: at + hour}}}}
	}
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	// the clock was a day ahead when the first copy was written, and right for the second
	if err := (&File{Version: 1, Boot: "x", Base: 1000, Gap: 24 * hour, Clock: 1000 + 24*hour + 60, Seq: 1, Names: entry(1000 + 24*hour + 60)}).write(a); err != nil {
		t.Fatal(err)
	}
	if err := (&File{Version: 1, Boot: "x", Base: 1000, Gap: 100, Clock: 1000 + 100 + 90, Seq: 2, Names: map[string]*Name{}}).write(b); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(b) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte(strings.Replace(string(text), `"names":{`, `"names":{"c.example":null`, 1)), 0o600); err != nil { //nolint:gosec // a file of the test
		t.Fatal(err)
	}
	f, err := Newest(a, b)
	if err == nil || f.Seq != 2 || f.Names["c.example"] == nil {
		t.Fatalf("%v %+v", err, f)
	}
	if got := f.Names["c.example"].Addrs[0]; got.Good != 1000+100+60 || got.Until != 1000+100+60+hour {
		t.Errorf("%+v", got)
	}
}

// A call must not find the new address of a name that moved without the second one: at a run and at the start the second address is given first, or at once.
func TestTheSecondAddressIsGivenBeforeTheNewOne(t *testing.T) {
	w := aged(t)
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(30)
	w.dns["c.example 4"] = "silent"
	w.pass(30)
	at := func(prefix string) int {
		return slices.IndexFunc(w.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
	}
	if old, name := at("htable.sets "+TableOld+" c.example "+ip1), at("htable.sets "+TableSend+" c.example "+ip2); old < 0 || name < 0 || old > name {
		t.Errorf("%q", w.calls)
	}
	w.dns["c.example 4"] = "answered " + ip2
	w.pass(30)
	if old, name := at("htable.delete "+TableOld+" c.example"), at("htable.sets "+TableSend+" c.example "+ip2); old < 0 || name < 0 || old > name {
		t.Errorf("%q", w.calls)
	}
}

// A name of a proxy set is told with each of its addresses, is not trusted by them alone, and keeps its trust through an outage of DNS as the others do.
func TestTheNamesOfProxySetsAreBoundToTheirAddresses(t *testing.T) {
	w := newWorld(t)
	w.c = Config{Bind: []string{"m.example"}, Families: []int{4}}
	w.dns["m.example 4"] = "answered 198.51.100.1 198.51.100.2"
	held := func() []string {
		var out []string
		for k, end := range w.bind {
			if end > w.clock.Wall {
				out = append(out, k)
			}
		}
		slices.Sort(out)
		return out
	}
	want := []string{"m.example::198.51.100.1", "m.example::198.51.100.2"}
	if got := w.run(); got != "ok" || !slices.Equal(held(), want) || len(w.trust) != 0 {
		t.Fatalf("%s %q, trusted %v", got, held(), w.trust)
	}
	w.restart()
	if !slices.Equal(held(), want) || len(w.trust) != 0 {
		t.Fatalf("after a restart %q, trusted %v", held(), w.trust)
	}
	w.pass(2 * hour) // seen long enough for the day
	w.dns["m.example 4"] = "silent"
	w.pass(23 * hour)
	if !slices.Equal(held(), want) {
		t.Fatalf("23 hours into an outage %q", held())
	}
	w.pass(3 * hour)
	if got := held(); len(got) != 0 {
		t.Fatalf("26 hours into an outage %q", got)
	}
}
