// SPDX-License-Identifier: AGPL-3.0-only

package hostdns

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// How long a last known address is used, in seconds.
const (
	// Keep is how long calls go TO it after the last answer that had it: longer than an outage of DNS lasts, and short enough that a carrier whose name was given
	// up is not called at an address that is by then someone else's.
	Keep = 7 * 24 * 3600
	// Trust is how long calls are taken FROM it after the last answer that had it, while the name servers are silent (owner's decision).
	Trust = 24 * 3600
	// Lapse is that time when the servers do answer, and the address or the name is gone. No entry of Kamailio's table is ever given more: a resolver that hangs, or
	// a DNS that comes back, ends every trust within it.
	Lapse = 3600
	// seenFor is how long an address must have been seen before it is trusted longer than Lapse in silence: one forged answer and then silence gives no day of trust.
	seenFor = 3600
	// seenGap is the most time between two answers that counts as seen.
	seenGap = 120
	// stay is how long an address in use stays in use while the answer still has it, whatever the order of the answer.
	stay = 300
	// settle is how long after the first look of a boot the clock of the host may still be put right forwards (a host whose clock has no battery).
	settle = 600
	// drift is how far a time computed again may be from the one stored: below it the stored one stays, so that an alarm's text does.
	drift = 120

	maxStateFile = 8 << 20
)

// The state of an address.
const (
	In    = "in"    // the last answer had it (it stays in when no answer came since)
	Moved = "moved" // an answer had others
	Ended = "gone"  // the name has none, by an answer
)

// Addr is an address of a name. The times are seconds of the file's own clock (File.now).
type Addr struct {
	IP    netip.Addr `json:"ip"`
	State string     `json:"state"`
	Good  int64      `json:"good"`  // the last answer that had it
	Seen  int64      `json:"seen"`  // for how long answers have had it
	Until int64      `json:"until"` // the end of its entry in the table of addresses that may send calls
}

// Name is what is known of a host name.
type Name struct {
	Verdict Verdict    `json:"verdict"`         // of the last run: Answered while the name works
	Since   int64      `json:"since,omitempty"` // when it stopped working (time of day, as the two that follow)
	SendEnd int64      `json:"send_end,omitempty"`
	FromEnd int64      `json:"from_end,omitempty"` // the end of the trust; 0 when no address of it was ever trusted
	Use     netip.Addr `json:"use"`                // the address calls go to
	Taken   int64      `json:"taken"`              // since when
	Addrs   []Addr     `json:"addrs,omitempty"`
}

// File is the state between two runs. Kamailio and the host may restart in between.
//
// Its clock runs with the uptime of the host, which nobody sets; the time of day counts only the time between two boots. A time of day that jumps therefore ages
// nothing in a running host, and a gap that turns out to have been measured with a wrong clock is measured again.
type File struct {
	Version int              `json:"version"`
	Boot    string           `json:"boot"`
	Clock   int64            `json:"clock"` // at the time of writing
	Wall    int64            `json:"wall"`
	Base    int64            `json:"base"` // the clock when this boot's first run looked, without the gap
	Gap     int64            `json:"gap"`  // the time from the last run of the boot before
	Before  int64            `json:"before"`
	First   int64            `json:"first"`         // the uptime of this boot's first run
	New     bool             `json:"new,omitempty"` // made in this boot: there is no gap before it
	Done    int64            `json:"done"`          // the time of day of the last run that did all its work
	Names   map[string]*Name `json:"names"`

	wall int64 // of this run
}

// Clock is the time of this run.
type Clock struct {
	Boot         string
	Uptime, Wall int64
}

// Now reads the clock of the host.
func Now() Clock {
	c := Clock{Wall: time.Now().Unix()}
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	up, err2 := os.ReadFile("/proc/uptime")
	s, _, _ := strings.Cut(string(up), ".")
	n, err3 := strconv.ParseInt(s, 10, 64)
	if errors.Join(err, err2, err3) != nil {
		return Clock{Boot: "unknown", Uptime: c.Wall, Wall: c.Wall}
	}
	c.Boot, c.Uptime = strings.TrimSpace(string(id)), n
	return c
}

// start brings the file's clock to this run and returns it.
func (f *File) start(c Clock) int64 {
	f.wall = c.Wall
	switch {
	case f.Boot == "":
		f.Base, f.Gap, f.Before, f.First, f.New = c.Wall, 0, c.Wall, c.Uptime, true
	case f.Boot != c.Boot:
		f.Base, f.Before, f.First, f.New = f.Clock, f.Wall, c.Uptime, false
		f.Gap = max(0, c.Wall-f.Before)
	default:
		run := max(0, c.Uptime-f.First)
		if gap := max(0, c.Wall-run-f.Before); gap < f.Gap || !f.New && run < settle {
			f.shift(f.Base+f.Gap, gap-f.Gap)
			f.Gap = gap
		}
	}
	f.Boot = c.Boot
	f.Clock, f.Wall = f.Base+f.Gap+max(0, c.Uptime-f.First), c.Wall
	f.each(func(t *int64) { *t = min(*t, f.Clock) }, func(t *int64) { *t = min(*t, f.Clock+Lapse) })
	return f.Clock
}

// shift moves the times of this boot when the gap before it is measured anew.
func (f *File) shift(from, by int64) {
	move := func(t *int64) {
		if *t >= from {
			*t += by
		}
	}
	f.each(move, move)
}

func (f *File) each(past, future func(*int64)) {
	for _, n := range f.Names {
		past(&n.Taken)
		for i := range n.Addrs {
			past(&n.Addrs[i].Good)
			future(&n.Addrs[i].Until)
		}
	}
}

// left is for how long an address may still send calls when nothing is known beyond the last answer.
func (a *Addr) left(now int64) int64 {
	if a.State != In {
		return a.Until - now
	}
	return min(Lapse, a.end()-now)
}

// end is when the trust in the address ends if no answer comes any more.
func (a *Addr) end() int64 {
	if a.State != In {
		return a.Until
	}
	if a.Seen < seenFor {
		return a.Good + Lapse
	}
	return a.Good + Trust
}

// update puts the answers of a run into what is known of the name. families are those the SBC uses, the preferred one first.
func (n *Name) update(now, wall int64, families []int, got map[int]Result) {
	answered, silent, old := false, false, false // old: a family with a last known address got no answer
	var fresh []Addr                             // in the order of the answers
	was := n.Addrs
	for _, fam := range families {
		r := got[fam]
		for _, ip := range r.Addrs {
			a := Addr{IP: ip, State: In}
			if i := slices.IndexFunc(was, func(o Addr) bool { return o.IP == ip }); i >= 0 {
				if o := was[i]; o.State == In || now-o.Good <= Lapse {
					a.Seen = o.Seen + min(now-o.Good, seenGap)
				}
			}
			a.Good, a.Until = now, now+Lapse
			fresh = append(fresh, a)
			answered = true
		}
		for _, o := range was {
			if familyOf(o.IP) != fam || slices.Contains(r.Addrs, o.IP) {
				continue
			}
			switch {
			case r.Verdict == Silent:
				old = old || o.State == In
				o.Until = now + max(0, o.left(now))
			case r.Verdict == Answered && o.State != Moved:
				o.State, o.Until = Moved, min(o.Until, now+Lapse)
			case r.Verdict == Gone && o.State == In:
				o.State, o.Until = Ended, min(o.Until, now+Lapse)
			}
			fresh = append(fresh, o)
		}
		silent = silent || r.Verdict == Silent
	}
	// what moved away and may send no more is forgotten; everything else is kept for as long as the configuration has the name, so that a clock that was wrong takes
	// nothing away for good
	n.Addrs = slices.DeleteFunc(fresh, func(a Addr) bool { return a.State == Moved && a.Until <= now })
	if len(n.Addrs) > 2*maxAddrs {
		n.Addrs = n.Addrs[:2*maxAddrs]
	}
	n.choose(now, families)
	switch {
	case old || silent && !answered:
		n.Verdict = Silent
	case answered:
		n.Verdict = Answered
	default:
		n.Verdict = Gone
	}
	if n.Verdict == Answered {
		n.Since, n.SendEnd, n.FromEnd = 0, 0, 0
		return
	}
	if n.Since == 0 || n.Since > wall {
		n.Since = wall
	}
	send, from := int64(0), int64(0)
	for _, a := range n.Addrs {
		if a.Good == now {
			continue // of the family that was answered for
		}
		from = max(from, a.end())
		if a.State != Moved {
			send = max(send, a.Good+Keep)
		}
	}
	n.SendEnd, n.FromEnd = stable(n.SendEnd, send, now, wall), stable(n.FromEnd, from, now, wall)
}

// stable turns a time of the file's clock into a time of day, and keeps the one that was said before when it is about the same.
func stable(before, t, now, wall int64) int64 {
	if t == 0 {
		return 0
	}
	if d := wall + t - now - before; before != 0 && d < drift && d > -drift {
		return before
	}
	return wall + t - now
}

// choose sets the address calls go to: the one in use while an answer still has it, for some minutes at least; then the first one of the answer.
func (n *Name) choose(now int64, families []int) {
	best := netip.Addr{}
	for _, state := range []string{In, Ended} {
		for _, fam := range families {
			for _, a := range n.Addrs {
				if !best.IsValid() && a.State == state && familyOf(a.IP) == fam && now-a.Good < Keep {
					best = a.IP
				}
			}
		}
	}
	if best == n.Use {
		return
	}
	if n.Use.IsValid() && best.IsValid() && familyOf(best) == familyOf(n.Use) {
		silentOrNew := func(a Addr) bool {
			return a.IP == n.Use && a.State == In && now-a.Good < Keep && (now-n.Taken < stay || a.Good != now)
		}
		if slices.ContainsFunc(n.Addrs, silentOrNew) {
			return
		}
	}
	n.Use, n.Taken = best, now
}

// Read reads the state. A file that is not there, or cannot be read as one, is an empty state and an error that says why.
func Read(path string) (*File, error) {
	empty := &File{Version: 1, Names: map[string]*Name{}}
	f, err := os.Open(path) //nolint:gosec // the program's own file
	if err != nil {
		return empty, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil {
		return empty, err
	}
	s := &File{}
	if len(b) > maxStateFile {
		return empty, errors.New("hostdns: the state is too large")
	}
	if err := json.Unmarshal(b, s); err != nil {
		return empty, err
	}
	if s.Version != 1 || s.Names == nil {
		return empty, errors.New("hostdns: the state is of another version")
	}
	for _, n := range s.Names {
		if n == nil || len(n.Addrs) > 2*maxAddrs || slices.ContainsFunc(n.Addrs, func(a Addr) bool { return !a.IP.IsValid() || a.IP.Zone() != "" }) {
			return empty, errors.New("hostdns: the state has a name that cannot be read")
		}
	}
	return s, nil
}

// syncFile puts a file on the disk; the tests, which let months go by, leave it out.
var syncFile = (*os.File).Sync

// write replaces the file; a power cut leaves the old one or the new one. Two runs may write at once (one that a stopped service left behind, and the first of the
// next service), so each has a file of its own. The group (the signalling service's) may read it.
func (f *File) write(path string) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	left, _ := filepath.Glob(path + ".new-*")
	for _, p := range left {
		if st, err := os.Stat(p); err == nil && time.Since(st.ModTime()) > 10*time.Minute {
			_ = os.Remove(p)
		}
	}
	t, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}
	_, werr := t.Write(b)
	err = errors.Join(werr, t.Chmod(0o640), syncFile(t), t.Close())
	if err == nil {
		err = os.Rename(t.Name(), path)
	}
	if err != nil {
		_ = os.Remove(t.Name())
	}
	return err
}
