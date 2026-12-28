// SPDX-License-Identifier: AGPL-3.0-only

package hostdns

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// Config is what the program looks up: the file osbc-dns.json beside kamailio.cfg, written with it.
type Config struct {
	Trust    []string     `json:"trust"`          // the names whose addresses may send calls
	Send     []string     `json:"send"`           // the names the SBC sends to
	Bind     []string     `json:"bind,omitempty"` // the names of proxy set elements: their addresses are told with the name, for as long as trusted ones
	Families []int        `json:"families"`       // 4, 6: the families of the listeners, the preferred one first
	Own      []netip.Addr `json:"own,omitempty"`  // the addresses of the SBC itself
}

// ReadConfig reads the file.
func ReadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path) //nolint:gosec // named by the generated configuration
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	for _, f := range c.Families {
		if f != 4 && f != 6 {
			return c, fmt.Errorf("hostdns: no family %d", f)
		}
	}
	if len(c.Families) == 0 {
		return c, errors.New("hostdns: no family of addresses")
	}
	return c, nil
}

// StatePath is where the addresses are kept: they survive a restart of the service and of the host. The directory is the service user's
// (packaging/sbc/osbc-tmpfiles.conf).
const StatePath = "/var/lib/osbc-dns/addresses.json"

// RunPath is a second copy, in the memory of the host. A disk that cannot be written (full, or read-only after an error) would otherwise take every run back to the
// last state that was written, and the trust in the addresses would end the moment DNS falls silent.
const RunPath = "/run/kamailio/osbc-dns.json"

// The tables of Kamailio this package writes (internal/render).
const (
	TableTrust = "dnstrusted"
	TableSend  = "dnsname"
	TableOld   = "dnsold" // the address a call goes to when the one of TableSend does not answer; no entry: there is none
	TableBind  = "dnsby"  // "NAME::ADDRESS" for each trusted address of a name of Config.Bind
	NoAddress  = "-"      // in TableSend: the name was looked up and no address is known; no entry: it was not looked up yet
)

const (
	trustCap   = 4096
	bindCap    = 1024 // the lines of names and addresses given at the start: the script reads a bounded number of lines
	parallel   = 256
	nameLimit  = 12 * time.Second // of one name, all its families, servers and tries
	fullLimit  = 5 * time.Second  // of all looks for names in full
	maxRefused = 3                // commands that found nobody, after which a run gives up
)

// Runner does one run.
type Runner struct {
	Config Config
	State  string // the path of the file
	Copy   string // and of the one in memory, "" for none
	Lookup func(ctx context.Context, name string, family int) Result
	InFull func(ctx context.Context, name string, families []int) string // for the message about a name that needs the search list, nil for none
	RPC    binrpc.RPC
	Now    func() Clock
	Say    func(string)
}

// names are all of them, each once.
func (c Config) names() []string {
	out := slices.Concat(c.Trust, c.Send, c.Bind)
	slices.Sort(out)
	return slices.Compact(out)
}

// refused says whether an address is one no DNS answer may give: calls sent there would go to this host, or to nobody, and trusting it would let in whatever runs here.
func (c Config) refused(ip netip.Addr) bool {
	return !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.Is4In6() ||
		ip.Is4() && (ip.As4()[0] == 0 || ip.As4()[0] >= 240) || slices.Contains(c.Own, ip)
}

// clean takes out of an answer what no DNS may give. One that has nothing else says nothing about the name: a filter that blocks a name answers 0.0.0.0, and the
// carrier is still where it was.
func (c Config) clean(name string, r Result, say func(string)) Result {
	if r.Hosts { // the host's own file, written by who runs it
		return r
	}
	n := len(r.Addrs)
	r.Addrs = slices.DeleteFunc(slices.Clone(r.Addrs), c.refused)
	if len(r.Addrs) < n {
		say(fmt.Sprintf("%s: %d of its addresses are not used (loopback, link-local, multicast or the SBC's own)", name, n-len(r.Addrs)))
		if len(r.Addrs) == 0 {
			r.Verdict = Silent
		}
	}
	return r
}

type session struct {
	*Runner
	f      *File
	now    int64
	trusts map[string]bool
	sends  map[string]bool
	binds  map[string]bool
	dead   int   // commands in a row that did not reach the signalling service
	failed error // the first command that failed
	given  map[netip.Addr]bool
}

func (r *Runner) begin() (*session, error) {
	paths := []string{r.State}
	if r.Copy != "" {
		paths = append(paths, r.Copy)
	}
	f, err := Newest(paths...)
	s := &session{Runner: r, f: f, trusts: map[string]bool{}, sends: map[string]bool{}, binds: map[string]bool{}, given: map[netip.Addr]bool{}}
	for _, n := range r.Config.Trust {
		s.trusts[n] = true
	}
	for _, n := range r.Config.Send {
		s.sends[n] = true
	}
	for _, n := range r.Config.Bind {
		s.binds[n] = true
	}
	s.now = f.start(r.Now())
	s.removed()
	return s, err
}

// removed forgets the names the configuration no longer has, but not at once: one that is taken out by mistake and put back, or renamed and renamed again, still has
// its last known address. Nothing is looked up or published for them.
func (s *session) removed() {
	last := func(name string) int64 {
		t := int64(0)
		for _, a := range s.f.Names[name].Addrs {
			t = max(t, a.Good)
		}
		return t
	}
	var out []string
	for n := range s.f.Names {
		switch {
		case s.trusts[n] || s.sends[n] || s.binds[n]:
		case s.now-last(n) >= Keep:
			delete(s.f.Names, n)
		default:
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(last(b), last(a)) })
	for i, n := range out {
		if i >= maxRemoved {
			delete(s.f.Names, n)
		}
	}
}

// keep writes the state to both places, and says so once when the one on the disk cannot be written. It fails only when neither could be.
func (s *session) keep(bad error) error {
	if bad != nil { // what could not be read is kept for whoever looks for the reason
		for _, p := range []string{s.State, s.Copy} {
			if _, err := Read(p); p != "" && err != nil && !errors.Is(err, fs.ErrNotExist) {
				_ = os.Rename(p, p+".bad")
			}
		}
	}
	s.f.Seq++
	was := s.f.Unkept
	s.f.Unkept = 0
	err := s.f.write(s.State)
	if err != nil {
		if s.f.Unkept = was; was == 0 {
			s.f.Unkept = s.f.wall
			s.Say("the last known addresses cannot be kept on the disk: " + err.Error())
		}
	}
	if s.Copy == "" {
		return err
	}
	if err2 := s.f.write(s.Copy); err2 != nil {
		if err != nil {
			return err2
		}
		s.Say("the last known addresses cannot be kept in memory: " + err2.Error())
	}
	return nil
}

// Known gives the last known addresses for the start of the signalling service, before it takes its first packet: one line for each,
// "s|NAME|ADDRESS IN A URI|ADDRESS|a or aaaa|SECONDS" for one calls go to, "o|NAME|ADDRESS IN A URI" for the one they go to when that does not answer,
// "b|NAME|ADDRESS|SECONDS" for an address of a name of a proxy set, and "t|ADDRESS|SECONDS" for one that may send calls. No name server is asked. What can be read is given with an error too.
func (r *Runner) Known() ([]string, error) {
	s, err := r.begin()
	var out []string
	for _, n := range r.Config.names() {
		if e := s.f.Names[n]; e != nil && s.sends[n] {
			if i := slices.IndexFunc(e.Addrs, func(a Addr) bool { return a.IP == e.Use }); i >= 0 && s.now-e.Addrs[i].Good < Keep {
				out = append(out, fmt.Sprintf("s|%s|%s|%s|%s|%d", n, inURI(e.Use), e.Use, record(e.Use), Keep-(s.now-e.Addrs[i].Good)))
				if old, left := e.second(s.now); left > 0 {
					out = append(out, fmt.Sprintf("o|%s|%s", n, inURI(old)))
				}
			}
		}
	}
	out = append(out, s.bound()...)
	for _, ip := range s.trustOrder() {
		if left := s.left(ip); left > 0 && len(s.given) < trustCap {
			s.given[ip] = true
			out = append(out, fmt.Sprintf("t|%s|%d", ip, left))
		}
	}
	return out, err
}

// bound are the lines of the names of proxy sets: the first address of every name, then the second of every name, up to bindCap.
func (s *session) bound() []string {
	var out []string
	for rank := range 2 * maxAddrs {
		for _, name := range s.Config.Bind {
			e := s.f.Names[name]
			if e == nil || rank >= len(e.Addrs) || len(out) >= bindCap {
				continue
			}
			if a := e.Addrs[rank]; a.left(s.now) > 0 {
				out = append(out, fmt.Sprintf("b|%s|%s|%d", name, a.IP, min(Lapse, a.left(s.now))))
			}
		}
	}
	return out
}

// trustOrder are the addresses of the trusted names: the first of every name, then the second of every name, so that a cut takes every name its last ones.
func (s *session) trustOrder() []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for rank := range 2 * maxAddrs {
		for _, n := range s.Config.Trust {
			if e := s.f.Names[n]; e != nil && rank < len(e.Addrs) && !seen[e.Addrs[rank].IP] {
				seen[e.Addrs[rank].IP] = true
				out = append(out, e.Addrs[rank].IP)
			}
		}
	}
	return out
}

// left is for how long an address may send calls: two names may have it, and the longer time counts.
func (s *session) left(ip netip.Addr) int64 {
	most := int64(0)
	for n := range s.trusts {
		if e := s.f.Names[n]; e != nil {
			for _, a := range e.Addrs {
				if a.IP == ip {
					most = max(most, min(Lapse, a.left(s.now)))
				}
			}
		}
	}
	return most
}

// call gives the signalling service a command. When it does not answer, the run ends early: each command waits for its own limit.
func (s *session) call(method string, args ...any) {
	if s.dead >= maxRefused {
		return
	}
	_, err := s.RPC(method, args...)
	var refused *binrpc.Fault
	switch {
	case err == nil:
		s.dead = 0
	case errors.As(err, &refused):
		s.dead = 0
		if method != "dns.delete_a" && method != "dns.delete_aaaa" && method != "htable.delete" { // (nothing to delete is no failure)
			s.fail(method, err)
		}
	default:
		s.dead++
		s.fail(method, err)
	}
}

func (s *session) fail(method string, err error) {
	if s.failed == nil {
		s.failed = fmt.Errorf("%s: %w", method, err)
	}
}

func (s *session) trust(ip netip.Addr) {
	if left := s.left(ip); left > 0 {
		s.given[ip] = true
		s.call("htable.setxs", TableTrust, ip.String(), "1", int(left))
	} else {
		// an entry ends by the time of day, which may have been put back
		s.call("htable.delete", TableTrust, ip.String())
	}
}

// inURI is an address as it is written in a URI.
func inURI(ip netip.Addr) string {
	if familyOf(ip) == 6 {
		return "[" + ip.String() + "]"
	}
	return ip.String()
}

// record is the type of the DNS record of an address.
func record(ip netip.Addr) string {
	if familyOf(ip) == 6 {
		return "aaaa"
	}
	return "a"
}

// publish gives the signalling service what is known of a name. each is the number of its addresses that are trusted at once; the rest follow when all names are done.
func (s *session) publish(name string, was netip.Addr, old *Past, each int) {
	n := s.f.Names[name]
	if s.sends[name] {
		value := NoAddress
		if n.Use.IsValid() {
			value = inURI(n.Use)
		}
		// the second address first when there is one: a call must not find the new address without it
		if second, left := n.second(s.now); left > 0 {
			s.call("htable.sets", TableOld, name, inURI(second))
		} else if old != nil {
			s.call("htable.delete", TableOld, name)
		}
		s.call("htable.sets", TableSend, name, value)
		// Kamailio's own cache, for what is sent to a name without the script: a capture feed, and the BYE to a trunk whose Contact has the name
		if was.IsValid() && was != n.Use {
			s.call("dns.delete_"+record(was), name)
		}
		if n.Use.IsValid() {
			left := int64(Keep)
			for _, a := range n.Addrs {
				if a.IP == n.Use {
					left = Keep - (s.now - a.Good)
				}
			}
			s.call("dns.add_"+record(n.Use), name, int(left), n.Use.String(), 0)
		}
	}
	if s.binds[name] {
		for _, a := range n.Addrs {
			key := name + "::" + a.IP.String()
			if left := min(Lapse, a.left(s.now)); left > 0 {
				s.call("htable.setxs", TableBind, key, "1", int(left))
			} else {
				s.call("htable.delete", TableBind, key)
			}
		}
	}
	if s.trusts[name] {
		for i, a := range n.Addrs {
			if i < each || a.left(s.now) <= 0 {
				s.trust(a.IP)
			}
		}
	}
}

// Run looks every name up and gives the signalling service each one as soon as it is known. It says "ok" when every name has an answer, "incomplete" when some have
// none and "failed" when the signalling service did not take them or the file could not be written.
func (r *Runner) Run(ctx context.Context) string {
	s, bad := r.begin()
	if bad != nil {
		r.Say("the last known addresses cannot be read: " + bad.Error())
	}
	type done struct {
		name string
		got  map[int]Result
	}
	names := r.Config.names()
	results := make(chan done)
	free := make(chan struct{}, parallel)
	go func() {
		for _, n := range names {
			free <- struct{}{}
			go func() {
				defer func() { <-free }()
				ctx, cancel := context.WithTimeout(ctx, nameLimit)
				defer cancel()
				got := map[int]Result{}
				var mu sync.Mutex
				var wg sync.WaitGroup
				for _, f := range r.Config.Families {
					wg.Go(func() {
						res := r.Lookup(ctx, n, f)
						mu.Lock()
						defer mu.Unlock()
						got[f] = res
					})
				}
				wg.Wait()
				results <- done{n, got}
			}()
		}
	}()
	complete := true
	var gone []string // since this run
	each := maxAddrs
	if len(r.Config.Trust) > 0 {
		each = max(1, min(maxAddrs, trustCap/len(r.Config.Trust)))
	}
	for range names {
		d := <-results
		for f, res := range d.got {
			d.got[f] = r.Config.clean(d.name, res, r.Say)
		}
		n := s.f.Names[d.name]
		if n == nil {
			n = &Name{}
			s.f.Names[d.name] = n
		}
		before, was, old := n.Verdict, n.Use, n.Old
		n.update(s.now, s.f.wall, r.Config.Families, d.got)
		if n.Verdict != Gone {
			n.Full = ""
		} else if before != Gone {
			gone = append(gone, d.name)
		}
		if n.Verdict != before {
			r.report(d.name, s.now, before, n, s.sends[d.name])
		}
		complete = complete && n.Verdict == Answered
		s.publish(d.name, was, old, each)
	}
	for _, ip := range s.trustOrder() {
		if s.given[ip] {
			continue
		}
		if len(s.given) >= trustCap {
			r.Say(fmt.Sprintf("more than %d addresses, the rest are not trusted", trustCap))
			break
		}
		if s.left(ip) > 0 {
			s.trust(ip)
		}
	}
	if s.failed != nil {
		r.Say("the signalling service did not take the addresses: " + s.failed.Error())
	} else {
		s.f.Done = s.f.wall
	}
	s.inFull(ctx, gone)
	if err := s.keep(bad); err != nil {
		r.Say("the last known addresses cannot be kept: " + err.Error())
		return "failed"
	}
	switch {
	case s.failed != nil:
		return "failed"
	case complete:
		return "ok"
	}
	return "incomplete"
}

// inFull says of the names that have no address since this run how they are written in full, when the search list has them. It is looked for once, after everything
// else was done.
func (s *session) inFull(ctx context.Context, names []string) {
	if s.InFull == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, fullLimit)
	defer cancel()
	free := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for _, name := range names {
		free <- struct{}{}
		wg.Go(func() {
			defer func() { <-free }()
			s.f.Names[name].Full = s.InFull(ctx, name, s.Config.Families) // (each its own entry)
		})
	}
	wg.Wait()
	for _, name := range names {
		if full := s.f.Names[name].Full; full != "" {
			s.Say(name + " is not completed with the search list any more, write it in full: " + full)
		}
	}
}

func (r *Runner) report(name string, now int64, before Verdict, n *Name, sends bool) {
	why := map[Verdict]string{Silent: "no name server answers for it", Gone: "it has no address, says the name server"}[n.Verdict]
	if n.doubt {
		why = "a name server says that it has no address, which counts when it has said so for some minutes"
	}
	second, left := n.second(now)
	switch {
	case n.Verdict == Answered && before != "":
		r.Say(name + " resolves again")
	case n.Verdict == Answered:
	case !sends:
		r.Say(name + " did not resolve: " + why)
	case left > 0:
		r.Say(name + " did not resolve: " + why + "; it moved shortly before: calls go to " + n.Use.String() + ", and to " + second.String() + " when that does not answer")
	case n.Use.IsValid():
		r.Say(name + " did not resolve: " + why + "; its last known address is used")
	default:
		r.Say(name + " did not resolve: " + why + "; no address is known, nothing can be sent to it")
	}
}
