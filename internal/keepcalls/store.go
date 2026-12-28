// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// MaxAge is how old a save or a copy may be. After two minutes both sides have given up on what they sent meanwhile, and calls have ended unseen.
	MaxAge = 2 * time.Minute
	// never is the deadline a call gets when it is brought back, in seconds from the start: nothing ends a call but a BYE and a person (render.neverSeconds).
	never = 315360000
	// fileCopy is the copy made while the service runs, and its next version while it is written. Its first line is copyHead and the time of the boot clock.
	fileCopy, fileCopyNew = "copy", "copy.new"
	copyHead              = "#up "
	// fileState is what is remembered of the last start (see state).
	fileState = "state"
	// StateFile is where it is: numbers and digests, nothing of a caller.
	StateFile = StateDir + "/" + fileState
	// fileAsked says that the last end was asked for, fileEnded when it was.
	fileAsked, fileEnded = "asked", "ended"
	// fileLook begins the names of the listings that Look, EndLost and Missing ask for.
	fileLook = "look."
	// fileLock keeps a start and the confirmation of the one before apart.
	fileLock = "lock"
	lockWait = 5 * time.Second
	// fileHeld begins the names of the tables a script did not start with. They are kept while it is not known whether the script or the calls are to blame.
	fileHeld = "held."
	// tries is how often one script may fail to start with calls before it is started without them.
	tries = 2
	// A call may also be what ends the service again and again, each time after a start that was confirmed. After endsLimit ends within endsWindow that nobody asked for it
	// is started without the calls. systemd gives up at the fifth start in ten seconds.
	endsLimit  = 3
	endsWindow = 2 * time.Minute
	// fileAside holds what could not be used, for whoever looks into it (root only, in memory, for asideFor at most and never more than asideMax a file).
	fileAside = "aside"
	asideFor  = time.Hour
	asideMax  = 64 << 20
	// maxFile is above what the largest SBC writes (6000 calls with everything are 24 MB). No copy is made that is larger, or that leaves less than half of what is free.
	maxFile = 256 << 20
	// ResultFile is what the last start brought back, for the alarm. The directory is the signalling service's; its group may read it. It names no call.
	ResultFile = "/run/kamailio/osbc-calls.json"
	// EmptyDir is a set of tables without a call, in the image: what the service starts on when not even an empty table can be written.
	EmptyDir = "/usr/share/osbc/no-calls"
	// deletedFor is above the time the media relay still lists a session after its end (delete-delay in rtpengine.conf).
	deletedFor = 7 * time.Second
	// comingFor is how long after a start a relay may still come before its calls are taken for lost: above the time its unit has for a start (60 s).
	comingFor = 90 * time.Second
	// heardEvery is the least time between two questions about the calls without audio: each takes a listing of the calls.
	heardEvery = time.Minute
)

// Where the calls of a start came from.
const (
	FromNothing = "nothing"
	FromSave    = "save"
	FromCopy    = "copy"
	FromBoth    = "save and copy"
	FromPeer    = "peer" // a standby takes nothing of its own: the active node sends the calls
)

// Result is what a start brought back.
type Result struct {
	Time time.Time `json:"time"`
	From string    `json:"from"`
	// Calls is the number brought back, LeftOut the number of those that were there and could not be.
	Calls   int `json:"calls"`
	LeftOut int `json:"left_out"`
	// Ended is the number of calls that are not brought back, or were ended after it, because their media session is gone: they ended after the copy was made.
	Ended int `json:"ended,omitempty"`
	// Silent is how many of Calls go on without audio: the media relay does not hold their sessions. Nothing ends them.
	Silent int `json:"silent,omitempty"`
	// Problem says why calls were lost that should not have been; empty when all went well. Unknown says that there may have been more than LeftOut: what would tell
	// is damaged.
	Problem string `json:"problem,omitempty"`
	Unknown bool   `json:"unknown,omitempty"`
	// Earlier is what a start shortly before this one lost: a service that keeps ending starts again within seconds, and its next start has nothing left to lose.
	Earlier *Loss `json:"earlier,omitempty"`
}

// Loss is calls that a start did not bring back, as in Result.
type Loss struct {
	Time    time.Time `json:"time"`
	LeftOut int       `json:"left_out"`
	Unknown bool      `json:"unknown,omitempty"`
	Problem string    `json:"problem"`
}

// LossHold is how long calls that a start lost are said: the alarm signalling.calls.lost stays that long.
const LossHold = time.Hour

// Carry takes over from the result of the start before what that one lost, or had taken over itself, so that writing this one does not forget it.
func (r *Result) Carry(before Result) {
	recent := func(at time.Time) bool { return r.Time.Sub(at) < LossHold }
	var l *Loss
	if e := before.Earlier; e != nil && recent(e.Time) {
		c := *e
		l = &c
	}
	if before.Problem != "" && recent(before.Time) {
		n := Loss{Time: before.Time, LeftOut: before.LeftOut, Unknown: before.Unknown, Problem: before.Problem}
		if l != nil {
			n.LeftOut, n.Unknown = n.LeftOut+l.LeftOut, n.Unknown || l.Unknown
		}
		l = &n
	}
	r.Earlier = l
}

// Looked adds what the second look found: calls that had ended, and calls whose audio is gone.
func (r *Result) Looked(ended, silent int) {
	r.Calls, r.Ended, r.Silent = max(r.Calls-ended, 0), r.Ended+ended, r.Silent+silent
}

// Spared takes back what was said of calls that have their audio after all.
func (r *Result) Spared(n int) { r.Silent -= min(n, r.Silent) }

// place is where the dialog module files a call: its entry and its number there.
type place struct {
	Entry int   `json:"e"`
	ID    int64 `json:"i"`
}

// state is what is remembered of a start.
type state struct {
	// Start names it: whoever confirms it says which one he means.
	Start     string `json:"start"`
	Confirmed bool   `json:"confirmed,omitempty"`
	Digest    string `json:"digest"` // of the tables of the calls that were given to it
	Script    string `json:"script"` // the digest of the script that was started
	Tries     int    `json:"tries"`  // the starts of this script in a row that nobody confirmed, with this one
	Held      bool   `json:"held,omitempty"`
	// Up is when it was, Saved when its calls were saved, Ends when the service has ended lately without being asked to; all by the boot clock, in seconds, which
	// nobody sets.
	Up    float64   `json:"up"`
	Saved float64   `json:"saved"`
	Ends  []float64 `json:"ends,omitempty"`
	// Calls is where the calls are that were given to it. Doubt is those of them that may have ended, which the media relay knows in a few seconds. Silent is those whose
	// audio seems to be gone with the relay: it is asked once more when the service is up (Heard).
	Calls  []place `json:"calls,omitempty"`
	Doubt  []place `json:"doubt,omitempty"`
	Silent []place `json:"silent,omitempty"`
	// Dests is Configured.Dests of each trunk of the plan of this start, Before that of the last one that was confirmed before it.
	Dests  map[string][]string `json:"dests,omitempty"`
	Before map[string][]string `json:"before,omitempty"`
	// Had is those whose session the relay held: only such a session says by its absence that its call has ended.
	Had []place `json:"had,omitempty"`
}

// Store is the directory of the calls.
type Store struct {
	Dir string
	// Empty is a directory with a set of empty tables (EmptyDir).
	Empty string
	// Script is a digest of the script that is started: calls that one script does not start with may do no harm to another (a commit that fails is rolled back).
	Script string
	Now    func() time.Time
	// Up is the time since the host started: ages are told by it, since the clock of the day may be set at any time.
	Up func() time.Duration
	// Sessions lists the Call-IDs the media relay of this host holds, and those of the calls that ended in the last seconds (deletedFor).
	Sessions func(context.Context) ([]string, error)
	// RelayUp is how long the relay runs. One that was started after the calls were saved has lost their sessions, but for those it found in its database (on a pair).
	RelayUp func(context.Context) (time.Duration, error)
	// build makes the tables (Plan.build, but in a test).
	build func(Plan, []*Call) map[string][]byte
	// create makes a file with a content (os.WriteFile, but in a test).
	create func(name string, b []byte, mode os.FileMode) error
	// heardOf and heardAt are the start Heard last asked about, and when.
	heardOf string
	heardAt time.Time
}

// ErrRelayGone is the answer of Sessions when the media relay does not run: nothing has audio. ErrRelayComing is the one when it is about to: with a database it may have the
// sessions again.
var (
	ErrRelayGone   = errors.New("the media relay is not running")
	ErrRelayComing = errors.New("the media relay is still starting")
)

func (s *Store) up() float64 { return s.Up().Seconds() }

// Restore writes what Kamailio reads when it starts. Whatever it finds, every table of the plan is there afterwards. An error is only that this was not possible.
func (s *Store) Restore(ctx context.Context, p Plan, standby bool) (Result, error) {
	defer s.lock()()
	r := Result{Time: s.Now(), From: FromNothing}
	prev := s.state()
	next := state{Start: rand.Text(), Script: s.Script, Tries: 1, Up: s.up(), Saved: s.up(), Ends: s.ends(prev)}
	if p.before = prev.Before; prev.Confirmed {
		p.before = prev.Dests
	}
	next.Before, next.Dests = p.before, p.dests()
	var calls []*Call
	files := p.build(nil)
	func() {
		// whatever is wrong with the state, the SBC starts
		defer func() {
			if x := recover(); x != nil {
				r.LeftOut += len(calls)
				calls, files, r.Unknown, r.Problem = nil, p.build(nil), true, fmt.Sprintf("the calls could not be read (%v)", x)
			}
		}()
		if standby {
			r.From = FromPeer
			return
		}
		calls = s.find(ctx, p, prev, &r, &next)
		if len(calls) > 0 && len(next.Ends) >= endsLimit {
			r.LeftOut += len(calls)
			calls, r.From = nil, FromNothing
			r.Problem = fmt.Sprintf("the signalling service has ended %d times within %.0f minutes: it starts without the calls that were up", len(next.Ends), endsWindow.Minutes())
		}
		calls = slices.DeleteFunc(calls, func(c *Call) bool {
			c.trim(r.Time)
			if p.writable(c) {
				return false
			}
			r.LeftOut++
			r.Problem = "a call is too long for the tables the signalling service reads"
			return true
		})
		p.now = r.Time.Unix()
		var left int
		if calls, left = p.fit(calls); left > 0 {
			r.LeftOut += left
			r.Problem = fmt.Sprintf("the shared memory of %d MB (security.limits.shared_memory_mb) has no room for all calls that were up", p.memory())
		}
		build := s.build
		if build == nil {
			build = Plan.build
		}
		files = build(p, calls)
		// Kamailio wrote this one itself (htable.store, and when it ended). A part of one would keep it from starting.
		if p.Refer && !standby && !next.Held {
			if b, age, err := s.read(ExpectTable, r.Time); err == nil && age <= MaxAge && wholeTable(b) {
				files[ExpectTable] = b
			}
		}
	}()
	next.Digest = digest(files[fileDialogs], files[fileVars])
	for _, c := range calls {
		at := place{c.Entry, c.ID}
		if c.silent {
			next.Silent = append(next.Silent, at)
		}
		next.Calls = append(next.Calls, at)
		if c.doubt {
			next.Doubt = append(next.Doubt, at)
		}
		if c.had {
			next.Had = append(next.Had, at)
		}
	}
	r.Calls, r.Silent = len(next.Calls), len(next.Silent)
	err := s.install(files, next, r.Problem != "", prev)
	if err == nil {
		return r, nil
	}
	// No room, most likely. What is only of use to somebody who looks into it goes first, then the copy, whose calls are in the tables by now.
	for _, n := range s.names() {
		if n == fileCopy || n == fileCopyNew || n == "drain" || strings.HasSuffix(n, ".new") || strings.HasPrefix(n, fileAside) || strings.HasPrefix(n, fileHeld) {
			_ = os.RemoveAll(filepath.Join(s.Dir, n))
		}
	}
	next.Held = false
	if s.install(files, next, false, prev) == nil {
		return r, nil
	}
	r.LeftOut, r.Silent = r.LeftOut+r.Calls, 0
	next.Silent, next.Doubt, next.Had = nil, nil, nil
	r.Calls, r.From, r.Problem = 0, FromNothing, "the tables of the calls could not be written: "+plain(err)
	next.Calls, files = nil, p.build(nil)
	next.Digest = digest(files[fileDialogs], files[fileVars])
	if s.install(files, next, false, prev) == nil {
		return r, nil
	}
	return r, s.lastResort(files)
}

func wholeTable(b []byte) bool {
	t, err := parseTable(b)
	return err == nil && t.bad == 0 && !t.cut
}

// install puts a set of tables in place: all of it is written before anything that is there goes.
func (s *Store) install(files map[string][]byte, next state, aside bool, prev state) error {
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	all := maps.Clone(files)
	all[fileState] = b
	defer func() {
		for n := range all {
			_ = os.Remove(filepath.Join(s.Dir, n+".new"))
		}
	}()
	for _, n := range sorted(all) {
		if err := s.fresh(n+".new", all[n]); err != nil {
			return err
		}
	}
	keep := func(prefix string, names ...string) {
		for _, n := range names {
			at := filepath.Join(s.Dir, prefix+n)
			_ = os.RemoveAll(at)
			if fi, err := os.Lstat(filepath.Join(s.Dir, n)); err == nil && (!fi.Mode().IsRegular() || fi.Size() <= asideMax) {
				_ = os.Link(filepath.Join(s.Dir, n), at) // a link: there is no moment without the table
			}
		}
	}
	for _, n := range s.names() {
		if strings.HasPrefix(n, fileAside) {
			_ = os.RemoveAll(filepath.Join(s.Dir, n))
		}
	}
	if next.Held && !prev.Held {
		keep(fileHeld, fileDialogs, fileVars)
	}
	if aside {
		keep(fileAside+".", fileDialogs, fileVars, fileCopy)
	}
	for _, n := range append([]string{fileState}, sorted(files)...) {
		if err := s.replace(n+".new", n); err != nil {
			return err
		}
	}
	// what is left is of the start before
	for _, n := range s.names() {
		if _, is := all[n]; is || n == fileLock || strings.HasPrefix(n, fileAside) || next.Held && strings.HasPrefix(n, fileHeld) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(s.Dir, n))
	}
	return nil
}

// lastResort lets every table be the empty one of the image: a link takes no room. If even that fails, the file that is there is written over in place.
func (s *Store) lastResort(files map[string][]byte) error {
	for _, n := range []string{fileState, fileAsked, fileEnded} { // they would say something about these tables that is not so
		_ = os.Remove(filepath.Join(s.Dir, n))
	}
	var errs []error
	for _, n := range sorted(files) {
		from := n
		if n != fileVersion && n != fileDialogs && n != fileVars {
			from = emptyTable
		}
		_ = os.RemoveAll(filepath.Join(s.Dir, n+".new"))
		err := os.Symlink(filepath.Join(s.Empty, from), filepath.Join(s.Dir, n+".new"))
		if err == nil {
			err = s.replace(n+".new", n)
		}
		if err != nil {
			err = overwrite(filepath.Join(s.Dir, n), files[n])
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// emptyTable is the file of EmptyDir for every table of the script (they have the same columns).
const emptyTable = "table"

// EmptyTables is what EmptyDir holds.
func EmptyTables() map[string][]byte {
	f := Plan{}.build(nil)
	return map[string][]byte{fileVersion: f[fileVersion], fileDialogs: f[fileDialogs], fileVars: f[fileVars], emptyTable: f[SlotTable]}
}

// ends is when the service has ended lately without being asked to, with the end before this start when it was up (a start that failed is counted by tries).
func (s *Store) ends(prev state) []float64 {
	now := s.up()
	out := slices.DeleteFunc(slices.Clone(prev.Ends), func(at float64) bool { return at > now || now-at > endsWindow.Seconds() })
	if _, err := os.Lstat(filepath.Join(s.Dir, fileAsked)); !prev.Confirmed || err == nil {
		return out
	}
	return append(out, now)
}

// saveAge is how long ago the service ended.
func (s *Store) saveAge(byClock time.Duration) time.Duration {
	if b, _, err := s.read(fileEnded, s.Now()); err == nil {
		if at, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil && at <= s.up() {
			return since(s.up(), at)
		}
	}
	return byClock
}

func since(now, at float64) time.Duration { return time.Duration((now - at) * float64(time.Second)) }

func (s *Store) find(ctx context.Context, p Plan, prev state, r *Result, next *state) []*Call {
	now := s.Now()
	dialogs, age, derr := s.read(fileDialogs, now)
	vars, _, verr := s.read(fileVars, now)
	age = s.saveAge(age)
	// The tables are read once: what this program wrote last time is still there when nobody confirmed that start, and is no save. It is given to the service
	// again, unless this very script has failed with it before.
	again := false
	if prev.Start != "" && !prev.Confirmed {
		ours := derr == nil && verr == nil && prev.Digest == digest(dialogs, vars)
		if prev.Script == s.Script {
			next.Tries = prev.Tries + 1
			if _, err := os.Lstat(filepath.Join(s.Dir, fileAsked)); err == nil { // it ran, and somebody ended it before it was confirmed: it has not failed
				next.Tries = max(prev.Tries, 1)
			}
		}
		if prev.Script == s.Script && (ours && prev.Held || next.Tries > tries && (!ours || len(prev.Calls) > 0)) {
			next.Held = true
			// those of the tables it did not start with; when they are not the ones this program wrote, there may have been others
			r.LeftOut, r.Unknown = len(prev.Calls), !ours
			r.Problem = "the signalling service did not start with the calls that were kept: it starts without them"
			return nil
		}
		if ours {
			again = true
			age = since(s.up(), prev.Saved)
			if prev.Held {
				dialogs, _, derr = s.read(fileHeld+fileDialogs, now)
				vars, _, verr = s.read(fileHeld+fileVars, now)
			}
		}
	}
	next.Saved = s.up() - age.Seconds()
	var good []*Call
	// saved says that the service has said itself which calls were up when it ended: nothing else is asked then
	saved := false
	switch {
	case errors.Is(derr, os.ErrNotExist) && errors.Is(verr, os.ErrNotExist):
		// the first start
	case derr == nil && verr == nil && !again && unread(vars):
		// it was killed: the tables are those it was started with
	default:
		var bad int
		calls, bad, cut, err := parseSaved(dialogs, vars)
		switch {
		case derr != nil || verr != nil || err != nil:
			r.Problem, r.Unknown = "what the signalling service wrote when it ended is damaged", true
		case age > MaxAge:
			saved = true
			if n := len(calls) + bad; n > 0 {
				r.LeftOut = n
				r.Problem = fmt.Sprintf("the signalling service was down for %.0f minutes, so the calls that were up are taken for ended", age.Minutes())
			}
		default:
			for _, c := range calls {
				c.shorten()
				if c.check() != nil {
					if c.up() {
						bad++
					}
					continue
				}
				good = append(good, c)
			}
			r.LeftOut += bad
			saved = bad == 0 && !cut
			if !saved {
				r.Problem, r.Unknown = "what the signalling service wrote when it ended is not whole", cut
			}
			if len(good) > 0 {
				r.From = FromSave
			}
		}
	}
	good = s.stillHeld(ctx, p, prev, good, next.Saved, again, r)
	if !saved {
		good = s.fromCopy(ctx, p, prev, good, r)
	}
	good = unique(good)
	for _, c := range good {
		c.reachCaller(p.TLSCallers)
		c.Timeout = min(now.Unix()+never, math.MaxInt32) // the dialog module's column is 32 bits
	}
	return good
}

func (s *Store) state() state {
	var m state
	b, _, err := s.read(fileState, s.Now())
	if err != nil || json.Unmarshal(b, &m) != nil {
		return state{}
	}
	return m
}

// stillHeld looks what the relay says of saved calls with audio. Those that a new relay does not hold are marked: they go on without their audio. When the start before
// was not confirmed, the service may have been up for a moment and a call may have ended in it: one without a session is left out, if the relay held it at that start.
// Otherwise nothing else is concluded from the answer, and a relay that gives none changes nothing.
//
// What was still open for a call of the start before stays so: it is looked at again.
func (s *Store) stillHeld(ctx context.Context, p Plan, prev state, calls []*Call, saved float64, again bool, r *Result) []*Call {
	if p.Relay == "" || s.Sessions == nil || !slices.ContainsFunc(calls, (*Call).audio) {
		return calls
	}
	held, renewed, err := s.media(ctx, saved, nil)
	return slices.DeleteFunc(calls, func(c *Call) bool {
		at, there := place{c.Entry, c.ID}, held[c.CallID]
		silent, asked, had := slices.Contains(prev.Silent, at), slices.Contains(prev.Doubt, at), slices.Contains(prev.Had, at)
		doubt := asked || again && had
		switch {
		case !c.audio():
		case err != nil:
			c.silent, c.doubt, c.had = silent, asked, had
		case there:
			c.doubt, c.had = silent || again || asked, true
		case renewed || silent:
			c.silent = true
		case doubt:
			r.Ended++
			return true
		}
		return false
	})
}

// media is the sessions the relay holds, and whether it has forgotten those of the time at: it was started since, or does not run (yet). Only when it does not say how long
// it runs is it taken for a new one because it holds none of the calls with audio it is asked for: they may just all have ended. A relay with a database (on a pair) has read
// it before it gives its first answer.
func (s *Store) media(ctx context.Context, at float64, of []*Call) (held map[string]bool, renewed bool, err error) {
	held, err = s.held(ctx)
	if errors.Is(err, ErrRelayGone) || errors.Is(err, ErrRelayComing) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if s.RelayUp != nil {
		if up, err := s.RelayUp(ctx); err == nil {
			return held, up.Seconds() < s.up()-at, nil
		}
	}
	asked, there := false, false
	for _, c := range of {
		if c.audio() {
			asked, there = true, there || held[c.CallID]
		}
	}
	return held, asked && !there, nil
}

func (s *Store) held(ctx context.Context) (map[string]bool, error) {
	if s.Sessions == nil {
		return nil, errors.New("there is no media relay to ask")
	}
	ids, err := s.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	held := make(map[string]bool, len(ids))
	for _, id := range ids {
		held[id] = true
	}
	return held, nil
}

// heldNow is held for a service that is up since the start m. A relay that is still coming is waited for (ErrRelayComing), but not for ever.
func (s *Store) heldNow(ctx context.Context, m state) (map[string]bool, error) {
	held, err := s.held(ctx)
	if errors.Is(err, ErrRelayGone) || errors.Is(err, ErrRelayComing) && since(s.up(), m.Up) > comingFor {
		return nil, nil
	}
	return held, err
}

// audio says that the media relay has a session for the call.
func (c *Call) audio() bool { return c.Vars["media"] == "1" || c.Vars["media"] == "2" }

// fromCopy adds the calls of the copy that are not in what was saved. One whose session the media relay held when the copy was made, and has dropped since, has ended.
// One that ended just now may still have one, so each with a session is in doubt (Look). Every other call comes back: only a BYE or a person ends a call. When its
// audio is gone, or was not there before, or the relay does not answer, it comes back without it (Heard).
func (s *Store) fromCopy(ctx context.Context, p Plan, prev state, have []*Call, r *Result) []*Call {
	b, age, err := s.read(fileCopy, s.Now())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			r.Problem, r.Unknown = "the copy of the calls cannot be read: "+plain(err), true
		}
		return have
	}
	if head, rest, _ := bytes.Cut(b, []byte("\n")); bytes.HasPrefix(head, []byte(copyHead)) {
		b = rest
		if at, err := strconv.ParseFloat(strings.TrimPrefix(string(head), copyHead), 64); err == nil {
			age = since(s.up(), at).Abs()
		}
	}
	all, bad := parseCopy(b)
	known := map[string]bool{}
	for _, c := range have {
		known[c.CallID] = true
	}
	listed := slices.DeleteFunc(all, func(c *Call) bool { return !c.up() || known[c.CallID] })
	if len(listed)+bad == 0 {
		return have
	}
	lose := func(why string) []*Call {
		r.LeftOut += len(listed) + bad
		r.Problem = why
		return have
	}
	if age > MaxAge {
		return lose(fmt.Sprintf("the signalling service was killed, and the last copy of the calls is %.0f minutes old", age.Minutes()))
	}
	if p.Relay == "" || s.Sessions == nil {
		all := len(listed)
		listed = slices.DeleteFunc(listed, (*Call).audio)
		if n := all - len(listed); n > 0 {
			r.LeftOut += n
			r.Problem = "the media relay is on another host, so it is not known which calls are still up"
		}
	}
	var held map[string]bool
	renewed := false
	if slices.ContainsFunc(listed, (*Call).audio) { // the others have no session: nobody waits for the relay for them
		if held, renewed, err = s.media(ctx, s.up()-age.Seconds(), listed); err != nil {
			renewed = true
		}
	}
	n := 0
	for _, c := range listed {
		there := held[c.CallID]
		c.silent = c.audio() && !there && (renewed || !c.had || slices.Contains(prev.Silent, place{c.Entry, c.ID}))
		c.shorten()
		switch {
		case c.audio() && !c.silent && !there:
			r.Ended++
		case c.check() != nil:
			bad++
		default:
			c.doubt, c.had = there, there
			have = append(have, c)
			n++
		}
	}
	if r.LeftOut += bad; bad > 0 && r.Problem == "" {
		r.Problem = "the copy of the calls is not whole"
	}
	if n > 0 {
		if r.From == FromSave {
			r.From = FromBoth
		} else {
			r.From = FromCopy
		}
	}
	return have
}

// unique leaves one call for a Call-ID, and one for a place in the table: two would count twice, and the second could never be ended.
func unique(calls []*Call) []*Call {
	ids, places := map[string]bool{}, map[string]bool{}
	return slices.DeleteFunc(calls, func(c *Call) bool {
		at := fmt.Sprint(c.Entry, ".", c.ID)
		if ids[c.CallID] || places[at] {
			return true
		}
		ids[c.CallID], places[at] = true, true
		return false
	})
}

// Started names the last start, for Confirm.
func (s *Store) Started() string { return s.state().Start }

// Confirm says that the service is up on the tables of that start. They are emptied: they are read once, and hold data of callers. When there has been another start
// since, nothing is touched: its tables may not have been read yet.
func (s *Store) Confirm(start string) error {
	defer s.lock()()
	m := s.state()
	if m.Start == start && !m.Confirmed && start != "" {
		d, _, derr := s.read(fileDialogs, s.Now())
		v, _, verr := s.read(fileVars, s.Now())
		empty := Plan{}.build(nil)
		// the service may have ended again meanwhile and written its calls: those are not touched
		if derr == nil && verr == nil && m.Digest == digest(d, v) {
			for _, n := range s.names() {
				var err error
				switch {
				case n == fileDialogs || n == fileVars:
					err = s.put(n, empty[n])
				case n == fileVersion || n == fileCopy || n == fileCopyNew || n == fileState || n == fileAsked || n == fileEnded || n == fileLock || n == "drain" || strings.HasSuffix(n, ".new") || strings.HasPrefix(n, fileAside):
				case strings.HasPrefix(n, fileHeld): // it is up, and without them: they are to blame
					err = os.Rename(filepath.Join(s.Dir, n), filepath.Join(s.Dir, fileAside+"."+strings.TrimPrefix(n, fileHeld)))
				default:
					err = s.put(n, []byte(htableHeader+"\n"))
				}
				if err != nil {
					return err
				}
			}
		}
		m.Confirmed, m.Held, m.Digest = true, false, digest(empty[fileDialogs], empty[fileVars])
		b, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return s.put(fileState, b)
	}
	// links to the tables of the image (lastResort) are files again as soon as there is room, or the service could not write its calls when it ends
	empty := EmptyTables()
	for _, n := range s.names() {
		if fi, err := os.Lstat(filepath.Join(s.Dir, n)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		b, is := empty[n]
		if !is {
			b = empty[emptyTable]
		}
		if err := s.write(n, b); err != nil {
			return err
		}
	}
	return nil
}

// Missing counts the calls that were given to that start and that the service does not have, or has without what their requests need: its memory was too small for
// them. A call that has ended since is not one of them.
func (s *Store) Missing(start string, dump func(path string) error) (int, error) {
	m := s.state()
	if m.Start != start || len(m.Calls) == 0 {
		return 0, nil
	}
	calls, err := s.listing(dump)
	if err != nil {
		return 0, err
	}
	whole := map[place]bool{}
	for _, c := range calls {
		whole[place{c.Entry, c.ID}] = !c.up() || c.check() == nil
	}
	n := 0
	for _, at := range m.Calls {
		if !whole[at] {
			n++
		}
	}
	return n, nil
}

// listing is the calls the service has now. Two programs may ask at once (confirm and watch): each has a file of its own.
func (s *Store) listing(dump func(path string) error) ([]*Call, error) {
	name := fmt.Sprintf("%s%d.new", fileLook, os.Getpid())
	defer func() { _ = os.Remove(filepath.Join(s.Dir, name)) }()
	return s.list(dump, name)
}

// Look ends the calls in doubt of that start whose media session is gone by now: after a kill a call may come back that ended in the last seconds before it, and the relay goes
// on listing its session for some seconds. It waits until those are over. Only the relay that held the session before can say so, by having dropped it: a BYE or a person
// ended the call. A relay that was started since, does not run or does not say since when it runs proves nothing: no call is ended, and those it does not hold are counted
// as without audio.
func (s *Store) Look(ctx context.Context, start string, dump func(path string) error, end func(entry int, id int64) error, sleep func(time.Duration)) (ended, silent int, err error) {
	m := s.state()
	if m.Start != start || len(m.Doubt) == 0 {
		return 0, 0, nil
	}
	if d := deletedFor - since(s.up(), m.Up); d > 0 {
		sleep(d)
	}
	calls, err := s.listing(dump)
	if err != nil {
		return 0, 0, err
	}
	held, err := s.heldNow(ctx, m) // after the listing: a call that is not in it is not looked for
	if err != nil {
		return 0, 0, err
	}
	same := false
	if held != nil && s.RelayUp != nil {
		up, err := s.RelayUp(ctx)
		same = err == nil && up.Seconds() >= since(s.up(), m.Up).Seconds()
	}
	over := slices.DeleteFunc(calls, func(c *Call) bool {
		return !slices.Contains(m.Doubt, place{c.Entry, c.ID}) || !c.up() || !c.audio() || held[c.CallID]
	})
	if !same {
		_, err = s.end(start, nil, end, func(m *state, _ []place) bool {
			m.Doubt = nil
			return true
		})
		return 0, len(over), err
	}
	n, err := s.end(start, over, end, func(m *state, failed []place) bool {
		was := len(m.Doubt) > 0
		m.Doubt = failed
		return was
	})
	return n, 0, err
}

// Heard asks the relay once more, when the start is confirmed, of the calls that were taken to be without audio: it may have come later than the start waited for it, with the
// sessions of its database, or a call may have got a new one since. Those it holds are heard, and are in doubt from then on. The others stay marked, for the next start, and are
// asked for again a minute later at the soonest. A relay that is still coming, or gives no answer, is an error: whoever called tries again.
func (s *Store) Heard(ctx context.Context, start string, dump func(path string) error) (heard int, err error) {
	m := s.state()
	if m.Start != start || !m.Confirmed || len(m.Silent) == 0 || start == s.heardOf && s.Now().Sub(s.heardAt).Abs() < heardEvery {
		return 0, nil
	}
	calls, err := s.listing(dump)
	if err != nil {
		return 0, err
	}
	held, err := s.heldNow(ctx, m)
	if err != nil {
		return 0, err
	}
	up := map[place]bool{} // and whether the relay holds its session
	for _, c := range calls {
		if c.up() {
			up[place{c.Entry, c.ID}] = held[c.CallID]
		}
	}
	_, err = s.end(start, nil, nil, func(m *state, _ []place) bool {
		m.Silent = slices.DeleteFunc(m.Silent, func(at place) bool {
			there, is := up[at]
			if there {
				heard++
				m.Doubt, m.Had = append(m.Doubt, at), append(m.Had, at)
			}
			return there || !is
		})
		return true
	})
	if err == nil {
		s.heardOf, s.heardAt = start, s.Now()
	}
	return heard, err
}

// end ends calls of that start and has done note it, with those that could not be ended: they are tried again. When there has been another start meanwhile nothing is ended or
// noted. The number is 0 when done says that somebody else was first.
func (s *Store) end(start string, calls []*Call, end func(entry int, id int64) error, done func(m *state, failed []place) bool) (n int, err error) {
	if s.state().Start != start {
		return 0, nil
	}
	var errs []error
	var failed []place
	for _, c := range calls {
		if err := end(c.Entry, c.ID); err != nil {
			if failed = append(failed, place{c.Entry, c.ID}); len(errs) < 3 {
				errs = append(errs, err)
			}
			continue
		}
		n++
	}
	defer s.lock()()
	m := s.state()
	if m.Start != start {
		return 0, errors.Join(errs...)
	}
	if !done(&m, failed) {
		n = 0
	}
	b, err := json.Marshal(m)
	if err != nil {
		return n, err
	}
	return n, errors.Join(append(errs, s.put(fileState, b))...)
}

// Asked notes that the end that follows was asked for.
func (s *Store) Asked() error { return s.put(fileAsked, nil) }

// Ended notes when the service ended.
func (s *Store) Ended() error {
	return s.put(fileEnded, []byte(strconv.FormatFloat(s.up(), 'f', 2, 64)))
}

// Copy makes the copy: dump has the service write the listing of its calls to the path it is given.
func (s *Store) Copy(p Plan, dump func(path string) error) (Now, error) {
	n := Now{Time: s.Now()}
	at := filepath.Join(s.Dir, fileCopy)
	for _, x := range s.names() {
		if fi, err := os.Lstat(filepath.Join(s.Dir, x)); err == nil && (strings.HasPrefix(x, fileAside) || strings.HasPrefix(x, fileLook)) && n.Time.Sub(fi.ModTime()).Abs() > asideFor {
			_ = os.RemoveAll(filepath.Join(s.Dir, x))
		}
	}
	var last int64
	stale := false
	if fi, err := os.Lstat(at); err == nil {
		last, stale = fi.Size(), n.Time.Sub(fi.ModTime()).Abs() > MaxAge
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(s.Dir, &fs); err == nil && int64(fs.Bavail)*int64(fs.Bsize) < 2*last { //nolint:gosec,unconvert,nolintlint // the types differ by system
		// An old copy is of no use, and holds the room for what the service writes when it ends. It goes when the service answers only: while it is down, the
		// next start has to be able to say what it lost.
		if stale && dump(os.DevNull) == nil {
			defer s.lock()()
			_ = os.Remove(at)
		}
		return n, errors.New("there is no room for a copy of the calls")
	}
	calls, err := s.list(dump, fileCopyNew)
	if err != nil {
		_ = os.Remove(filepath.Join(s.Dir, fileCopyNew))
		return n, err
	}
	for _, c := range calls {
		switch {
		case c.up():
			n.Up++
			if !c.reachCaller(p.TLSCallers) {
				n.OneWay++
			}
		case c.State < stateAnswered:
			n.SetUp++
			if c.Vars["urgent"] == "1" {
				n.Urgent++
			}
		}
	}
	return n, os.Rename(filepath.Join(s.Dir, fileCopyNew), at)
}

// Now is the calls there are, for whoever is about to restart the service. It names no call.
type Now struct {
	Time time.Time `json:"time"`
	// Up is the calls that are up: a restart keeps them. OneWay of them have a caller on TCP or TLS that cannot be called back: when the other side hangs up after a
	// restart, this caller is not told, unless it has sent something on a new connection before.
	Up     int `json:"up"`
	OneWay int `json:"one_way"`
	// SetUp is the calls that are being set up: a restart ends those that are not answered in the time it waits. Urgent of them are calls to 911 or have an
	// emergency marker.
	SetUp  int `json:"set_up"`
	Urgent int `json:"urgent"`
}

// heldMark begins a line of the copy that names a call whose session the relay held when the copy was made.
const heldMark = "#held "

// Mark notes that in the copy, for the calls with audio. It is asked after the listing: a call whose session the relay does not hold then is never ended for that.
func (s *Store) Mark(ctx context.Context) error {
	b, _, err := s.read(fileCopy, s.Now())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, b, _ = bytes.Cut(b, []byte("\n"))
	calls, _ := parseCopy(b)
	if !slices.ContainsFunc(calls, (*Call).audio) {
		return nil
	}
	held, err := s.held(ctx)
	if errors.Is(err, ErrRelayGone) || errors.Is(err, ErrRelayComing) {
		return nil
	}
	if err != nil {
		return err
	}
	var marks bytes.Buffer
	for _, c := range calls {
		if c.audio() && held[c.CallID] {
			fmt.Fprintf(&marks, "%s%d:%d;\n", heldMark, c.Entry, c.ID)
		}
	}
	defer s.lock()()
	f, err := os.OpenFile(filepath.Join(s.Dir, fileCopy), os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a name of this package in its own directory
	if errors.Is(err, os.ErrNotExist) {                                                                                     // a start has taken it meanwhile
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.Write(marks.Bytes())
	return errors.Join(err, f.Close())
}

// NowFile is where the running copy says it.
const NowFile = "/run/kamailio/osbc-calls-now.json"

// lock keeps the other programs of this package out while the tables change. A start does not wait for long: it is not kept back by anything.
func (s *Store) lock() (unlock func()) {
	f, err := os.OpenFile(filepath.Join(s.Dir, fileLock), os.O_CREATE|os.O_RDONLY|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // a name of this package in its own directory
	if err != nil {
		return func() {}
	}
	for end := time.Now().Add(lockWait); syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil && time.Now().Before(end); { //nolint:gosec // a file descriptor
		time.Sleep(20 * time.Millisecond)
	}
	return func() { _ = f.Close() }
}

func (s *Store) names() []string {
	es, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// read reads a plain file of the directory, and says how old it is.
func (s *Store) read(name string, now time.Time) ([]byte, time.Duration, error) {
	f, err := os.OpenFile(filepath.Join(s.Dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a name of this package in its own directory
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, 0, errors.New("it is not a plain file of a sane size")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile))
	return b, now.Sub(fi.ModTime()).Abs(), err
}

// fresh makes a file that is not there yet.
func (s *Store) fresh(name string, b []byte) error {
	at := filepath.Join(s.Dir, name)
	if err := os.RemoveAll(at); err != nil {
		return err
	}
	create := s.create
	if create == nil {
		create = os.WriteFile
	}
	if err := create(at, b, 0o600); err != nil {
		_ = os.Remove(at)
		return err
	}
	return nil
}

// replace gives a file the name of another one, whatever that is.
func (s *Store) replace(from, to string) error {
	at := filepath.Join(s.Dir, to)
	if fi, err := os.Lstat(at); err == nil && fi.IsDir() {
		_ = os.RemoveAll(at)
	}
	return os.Rename(filepath.Join(s.Dir, from), at)
}

// write puts a file in place whole.
func (s *Store) write(name string, b []byte) error {
	if err := s.fresh(name+".new", b); err != nil {
		return err
	}
	return s.replace(name+".new", name)
}

// put is write, and writes over the file that is there when there is no room for another one.
func (s *Store) put(name string, b []byte) error {
	if err := s.write(name, b); err != nil {
		return overwrite(filepath.Join(s.Dir, name), b)
	}
	return nil
}

// overwrite changes a file in place: what it holds is room enough for something that is not larger.
func overwrite(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the path is the program's
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.Join(errors.New("keepcalls: not a plain file"), err)
	}
	if _, err := f.WriteAt(b, 0); err != nil {
		return err
	}
	return f.Truncate(int64(len(b)))
}

// plain is an error without the path, which says nothing to a reader of the alarm.
func plain(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func digest(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%d:", len(p))
		_, _ = h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sorted(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// WriteJSON publishes a state for the group of the directory it is in.
func WriteJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o640); err != nil { //nolint:gosec // numbers and a reason; the group reads it for the alarm
		_ = os.Remove(tmp)
		return overwrite(path, b) // no room: the alarm is worth more than a whole file at every moment
	}
	return os.Rename(tmp, path)
}

// ReadJSON reads a state WriteJSON published.
func ReadJSON(path string, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the path is the program's
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.Join(errors.New("keepcalls: not a plain file"), err)
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
