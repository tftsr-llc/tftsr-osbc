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
	w.trust, w.send, w.cache = map[string]int64{}, map[string]string{}, map[string]string{}
}

func (w *world) runner() *Runner {
	return &Runner{Config: w.c, State: filepath.Join(w.dir, "sub", "addresses.json"), Now: func() Clock { return w.clock }, Say: func(s string) { w.said = append(w.said, s) },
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
				w.trust[args[1].(string)] = w.clock.Wall + n
			case "htable.sets":
				w.send[args[1].(string)] = args[2].(string)
			case "htable.delete":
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

// pass lets so many seconds go by with a run every 30, or every 120 when they are many.
func (w *world) pass(seconds int64) {
	step := int64(30)
	if seconds > 600 {
		step = 120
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
	if err != nil {
		w.t.Fatal(err)
	}
	for _, l := range lines {
		f := strings.Split(l, "|")
		if f[0] == "s" {
			w.send[f[1]] = f[2]
		} else {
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
			to := ip1
			if what == "moved" {
				to = ip2
			}
			w := aged(t)
			w.dns["c.example 4"] = says
			w.pass(hour - 60)
			w.want("within the hour", true, ip1, to)
			w.pass(120)
			w.want("after it", false, ip1, to)

			// the verdict stays when the name server falls silent after it
			w = aged(t)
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
	// a host that starts with a wrong time and has it put right a little later
	for _, wrong := range []int64{10 * days, -10 * days} {
		w := aged(t)
		w.dns["c.example 4"] = "silent"
		w.reboot("b", 600+wrong)
		w.pass(60)
		w.clock.Wall -= wrong
		w.pass(30)
		w.want(fmt.Sprintf("started %d wrong", wrong), true, ip1, ip1)
		w.pass(23 * hour)
		w.want(fmt.Sprintf("started %d wrong, hour 23", wrong), true, ip1, ip1)
		w.pass(hour)
		w.want(fmt.Sprintf("started %d wrong, after the day", wrong), false, ip1, ip1)
	}
	// moved, and then the time of day goes back: the entry of the table would live on
	w := aged(t)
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
	w.pass(30)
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
	if out := w.run(); out != "incomplete" || w.name().Verdict != Gone {
		t.Errorf("%s %+v", out, w.name())
	}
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

func TestAStateThatCannotBeReadOrWritten(t *testing.T) {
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
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o007 != 0 {
		t.Errorf("%v %v", fi, err)
	}
	if err := errors.Join(os.RemoveAll(filepath.Dir(path)), os.WriteFile(filepath.Dir(path), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if out := w.run(); out != "failed" {
		t.Error(out)
	}
	w.want("with no file", true, ip1, ip1)
}

func TestANameThatLeftTheConfigurationIsForgotten(t *testing.T) {
	w := aged(t)
	w.c = Config{Trust: []string{"d.example"}, Families: []int{4}}
	w.dns["d.example 4"] = "answered " + ip2
	w.pass(30)
	if w.name() != nil {
		t.Errorf("%+v", w.name())
	}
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
