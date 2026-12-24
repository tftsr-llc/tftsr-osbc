// SPDX-License-Identifier: AGPL-3.0-only

package keepcalls

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	// MaxAge is how old a save or a copy may be. After two minutes both sides have given up on what they sent meanwhile, and calls have ended unseen.
	MaxAge = 2 * time.Minute
	// endSoon is the least time a call brought back has left: one whose longest time ran out while the service was down is then ended as such a call is, with a
	// BYE to both sides, and not dropped without a word.
	endSoon = 5 * time.Second
	// fileCopy is the copy made while the service runs, and its next version while it is written.
	fileCopy, fileCopyNew = "copy", "copy.new"
	// fileLoading marks tables that were given to a start nobody has confirmed yet (see mark).
	fileLoading = "loading"
	// fileHeld begins the names of the tables a script did not start with. They are kept while it is not known whether the script or the calls are to blame.
	fileHeld = "held."
	// tries is how often one script may fail to start with the same calls before it is started without them.
	tries = 2
	// fileAside holds what could not be used, for whoever looks into it (root only, in memory; the next restore that works removes it).
	fileAside = "aside"
	// maxFile is far above what the largest SBC writes (6000 calls are 12 MB).
	maxFile = 512 << 20
	// ResultFile is what the last start brought back, for the alarm. The directory is the signalling service's; its group may read it. It names no call.
	ResultFile = "/run/kamailio/osbc-calls.json"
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
	// Ended is the number of calls in the copy whose media session is gone: they ended after the copy was made.
	Ended int `json:"ended,omitempty"`
	// Problem says why calls were lost that should not have been; empty when all went well.
	Problem string `json:"problem,omitempty"`
}

// mark is what is remembered of a start until it is confirmed.
type mark struct {
	Digest string    `json:"digest"` // of the tables of the calls that were given to it
	Script string    `json:"script"` // the digest of the script that was started
	Tries  int       `json:"tries"`
	Held   bool      `json:"held,omitempty"` // it was started without the calls, which are held
	Saved  time.Time `json:"saved"`          // when the calls were saved
}

// Store is the directory of the calls.
type Store struct {
	Dir string
	// Script is a digest of the script that is started: calls that one script does not start with may do no harm to another (a commit that fails is rolled back).
	Script string
	Now    func() time.Time
	// Sessions lists the Call-IDs the media relay of this host holds.
	Sessions func(context.Context) ([]string, error)
}

// Restore writes what Kamailio reads when it starts. It always writes every table of the plan, whatever it finds, and an error is only that this was not possible.
func (s *Store) Restore(ctx context.Context, p Plan, standby bool) (Result, error) {
	r := Result{Time: s.Now(), From: FromNothing}
	next := mark{Script: s.Script, Tries: 1, Saved: s.Now()}
	var calls []*Call
	func() {
		// whatever is wrong with the state, the SBC starts
		defer func() {
			if x := recover(); x != nil {
				calls, r.Problem = nil, fmt.Sprintf("the calls could not be read (%v)", x)
			}
		}()
		if standby {
			r.From = FromPeer
			return
		}
		calls = s.find(ctx, p, &r, &next)
	}()
	files := p.build(calls)
	r.Calls = len(calls)
	if next.Held {
		for _, n := range []string{fileDialogs, fileVars} {
			if _, err := os.Lstat(filepath.Join(s.Dir, fileHeld+n)); err != nil {
				_ = os.Rename(filepath.Join(s.Dir, n), filepath.Join(s.Dir, fileHeld+n))
			}
		}
	}
	if err := s.clear(r.Problem != "", next.Held); err != nil && r.Problem == "" {
		r.Problem = "the state before could not be removed: " + plain(err)
	}
	// the mark first: a start on half of the tables is one that nobody confirms
	if len(calls) > 0 || next.Held {
		next.Digest = digest(files[fileDialogs], files[fileVars])
		b, err := json.Marshal(next)
		if err != nil {
			return r, err
		}
		if err := s.write(fileLoading, b); err != nil {
			return r, err
		}
	}
	for _, n := range sorted(files) {
		if err := s.write(n, files[n]); err != nil {
			return r, err
		}
	}
	return r, nil
}

func (s *Store) find(ctx context.Context, p Plan, r *Result, next *mark) []*Call {
	now := s.Now()
	again := false
	dialogs, age, derr := s.read(fileDialogs, now)
	vars, _, verr := s.read(fileVars, now)
	saved := now.Add(-age)
	// The tables are read once: what this program wrote last time is still there when nobody confirmed that start, and is no save. It is given to the service
	// again, unless this very script has failed with it before.
	if m, err := s.mark(); err == nil && derr == nil && verr == nil && m.Digest == digest(dialogs, vars) {
		again = true
		next.Saved, saved, age = m.Saved, m.Saved, now.Sub(m.Saved).Abs()
		if m.Script == s.Script {
			next.Tries = m.Tries + 1
		}
		if m.Held || next.Tries > tries {
			if m.Script == s.Script {
				next.Held = true
				r.Problem = "the signalling service did not start with the calls that were kept: it starts without them"
				return nil
			}
			dialogs, _, derr = s.read(fileHeld+fileDialogs, now)
			vars, _, verr = s.read(fileHeld+fileVars, now)
		}
	}
	next.Saved = saved
	var good []*Call
	complete := false
	if derr == nil && len(dialogs) > 0 {
		calls, bad, cut, err := parseSaved(dialogs, vars)
		switch {
		case err != nil || verr != nil && len(calls) > 0:
			r.Problem = "what the signalling service wrote when it ended is damaged"
		case len(calls)+bad == 0 && !cut:
			// no save, or no call was up: the copy tells
		case age > MaxAge:
			r.LeftOut, complete = len(calls)+bad, true // the service was down for longer: those calls are over
		default:
			for _, c := range calls {
				if c.check() != nil {
					if c.up() {
						bad++
					}
					continue
				}
				good = append(good, c)
			}
			r.LeftOut += bad
			complete = bad == 0 && !cut
			if !complete {
				r.Problem = "what the signalling service wrote when it ended is not whole"
			}
			if len(good) > 0 {
				r.From = FromSave
			}
		}
	}
	if again {
		good = s.stillHeld(ctx, p, good, r)
	}
	if !complete {
		good = s.fromCopy(ctx, p, now, good, r)
	}
	good = unique(good)
	for _, c := range good {
		c.reachCaller(p.TLSCallers)
		c.Timeout = max(c.Timeout, now.Add(endSoon).Unix())
	}
	return good
}

func (s *Store) mark() (mark, error) {
	var m mark
	b, _, err := s.read(fileLoading, s.Now())
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

// stillHeld leaves out the calls with audio whose media session is gone. It is asked when a start that nobody confirmed is made again: the service may have been
// up for a moment, and a call may have ended in it.
func (s *Store) stillHeld(ctx context.Context, p Plan, calls []*Call, r *Result) []*Call {
	if p.Relay == "" || s.Sessions == nil {
		return calls
	}
	ids, err := s.Sessions(ctx)
	if err != nil {
		return calls
	}
	return slices.DeleteFunc(calls, func(c *Call) bool {
		gone := (c.Vars["media"] == "1" || c.Vars["media"] == "2") && !slices.Contains(ids, c.CallID)
		if gone {
			r.Ended++
		}
		return gone
	})
}

// fromCopy adds the calls of the copy that are not in what was saved, when the media relay still holds their session: a call that ended after the copy was
// made has none any more.
func (s *Store) fromCopy(ctx context.Context, p Plan, now time.Time, have []*Call, r *Result) []*Call {
	b, age, err := s.read(fileCopy, now)
	if err != nil || len(b) == 0 || age > MaxAge {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			r.Problem = "the copy of the calls cannot be read: " + plain(err)
		}
		return have
	}
	listed, bad := parseCopy(b)
	if len(listed) == 0 && bad == 0 {
		return have
	}
	if p.Relay == "" || s.Sessions == nil {
		r.LeftOut += len(listed) + bad
		r.Problem = "the media relay is on another host, so it is not known which calls are still up"
		return have
	}
	ids, err := s.Sessions(ctx)
	if err != nil {
		r.LeftOut += len(listed) + bad
		r.Problem = "the media relay did not say which calls are still up"
		return have
	}
	r.LeftOut += bad
	known := map[string]bool{}
	for _, c := range have {
		known[c.CallID] = true
	}
	held := map[string]bool{}
	for _, id := range ids {
		held[id] = true
	}
	n := 0
	for _, c := range listed {
		switch {
		case !c.up() || known[c.CallID]:
		case !held[c.CallID]:
			r.Ended++
		case c.check() != nil:
			r.LeftOut++
		default:
			have = append(have, c)
			n++
		}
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

// Confirm says that the service is up on the tables of the last Restore. They are emptied: they are read once, and hold data of callers.
func (s *Store) Confirm() error {
	m, err := s.mark()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	d, _, derr := s.read(fileDialogs, s.Now())
	v, _, verr := s.read(fileVars, s.Now())
	// the service may have ended again meanwhile and written its calls: those are not touched
	if err == nil && derr == nil && verr == nil && m.Digest == digest(d, v) {
		empty := Plan{}.build(nil)
		for _, n := range s.names() {
			switch {
			case n == fileDialogs || n == fileVars:
				err = s.write(n, empty[n])
			case n == fileVersion || n == fileCopy || n == fileCopyNew || n == fileLoading || strings.HasPrefix(n, fileAside):
			case strings.HasPrefix(n, fileHeld): // it is up, and without them: they are to blame
				err = os.Rename(filepath.Join(s.Dir, n), filepath.Join(s.Dir, fileAside+"."+strings.TrimPrefix(n, fileHeld)))
			default:
				err = s.write(n, []byte(htableHeader+"\n"))
			}
			if err != nil {
				return err
			}
		}
	}
	return os.Remove(filepath.Join(s.Dir, fileLoading))
}

// Copy makes the copy: dump has the service write the listing of its calls to the path it is given.
func (s *Store) Copy(p Plan, dump func(path string) error) (Now, error) {
	n := Now{Time: s.Now()}
	tmp := filepath.Join(s.Dir, fileCopyNew)
	calls, err := s.list(dump, fileCopyNew)
	if err != nil {
		_ = os.Remove(tmp)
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
	return n, os.Rename(tmp, filepath.Join(s.Dir, fileCopy))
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

// NowFile is where the running copy says it.
const NowFile = "/run/kamailio/osbc-calls-now.json"

// clear removes the state that was used, or sets it aside when something was wrong with it.
func (s *Store) clear(keep, held bool) error {
	var errs []error
	drop := func(n string) {
		if err := os.RemoveAll(filepath.Join(s.Dir, n)); err != nil {
			errs = append(errs, err)
		}
	}
	for _, n := range s.names() {
		if strings.HasPrefix(n, fileAside) {
			drop(n)
		}
	}
	for _, n := range s.names() {
		if held && strings.HasPrefix(n, fileHeld) {
			continue
		}
		if keep && (n == fileDialogs || n == fileVars || n == fileCopy) {
			if os.Rename(filepath.Join(s.Dir, n), filepath.Join(s.Dir, fileAside+"."+n)) == nil {
				continue
			}
		}
		drop(n)
	}
	return errors.Join(errs...)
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

// write puts a file in place whole.
func (s *Store) write(name string, b []byte) error {
	tmp := filepath.Join(s.Dir, name+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, filepath.Join(s.Dir, name))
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
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil { //nolint:gosec // numbers and a reason; the group reads it for the alarm
		return err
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
