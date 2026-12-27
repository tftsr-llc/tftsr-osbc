// SPDX-License-Identifier: AGPL-3.0-only

// Package shutdown is the wait before a shutdown or a reboot that somebody asked for (docs/MAINTENANCE.md, "Shutdown and reboot"): no call is cut that can be
// kept. A node of a pair hands its calls to the standby once that has the media of all of them; an SBC on its own refuses new calls, 911 included, so that
// the other side takes another route, and waits for those that are up to end. The wait has a limit, and a second, forced command ends it. A forced power off
// runs none of this.
package shutdown

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// The files, under the root of the host. Dir is in memory: a boot removes all of it.
const (
	Dir          = "run/osbc-shutdown"
	forceFile    = Dir + "/force"  // when a person said not to wait
	passedFile   = Dir + "/passed" // when a wait came to its end
	statusFile   = Dir + "/status.json"
	cancelFile   = Dir + "/cancel"   // when a person cancelled, or took calls again
	refusingFile = Dir + "/refusing" // while new calls are refused: written again at every step of a wait
	resultFile   = Dir + "/result.json"
	// SettingFile holds the limit in seconds (timers.shutdown_wait_seconds); absent for the default.
	SettingFile = "etc/osbc-shutdown/wait_seconds"
)

// The limit of the wait, and the bounds of the setting.
const (
	DefaultWait = 15 * time.Minute
	MinWait     = time.Minute
	MaxWait     = time.Hour
)

const (
	poll = time.Second
	// settle is how long calls are refused before "no call" is believed: one admitted just before has no dialog yet.
	settle = 5 * time.Second
	// believed is how long a force or a wait that ended counts for: the shutdown that follows comes within seconds, and one that never came must not let a
	// later one skip its wait.
	believed = 5 * time.Minute
	// passedFor is how long a wait that ended counts for: the stop that follows it comes within seconds.
	passedFor = time.Minute
	// noStandby is how long no standby must be there before the active node of a pair refuses calls: one status that cannot be read is not a lost standby.
	noStandby = 5 * time.Second
	// leftFor is how long a refusal stays with no wait running before it is taken back: the shutdown it was for has not come.
	leftFor = 2 * time.Minute
	// fresh is how old the status of a wait may be for another wait to take its limit over.
	fresh      = 10 * time.Second
	sayEvery   = 30 * time.Second
	statusSize = 4096
)

// beat is how often the status is written again while the relay is asked, which can take longer than a status counts (fresh).
var beat = poll

// Outcome is how a wait ended.
type Outcome string

// The outcomes.
const (
	Drained  Outcome = "drained"   // no call is left
	HandOver Outcome = "hand-over" // the standby can take every call
	Standby  Outcome = "standby"   // this node carries none
	Forced   Outcome = "forced"
	Limit    Outcome = "limit"
	Passed   Outcome = "passed" // a wait ended a moment ago
	Aborted  Outcome = "aborted"
	// Cancelled: a person cancelled the wait, or took calls again.
	Cancelled Outcome = "cancelled"
)

// Result is how a wait ended and how many calls were up then (-1: not known).
type Result struct {
	Outcome Outcome
	Calls   int
}

// Status is what a wait publishes while it runs.
type Status struct {
	Time  time.Time `json:"time"`
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	Calls int       `json:"calls"` // -1: not known
}

// Env is the machine.
type Env struct {
	Root string
	// Stopping says that systemd has queued the shutdown: it cannot be cancelled, and calls that a person takes again stay taken while the wait goes on.
	Stopping bool
	Now      func() time.Time
	Sleep    func(time.Duration)
	// Node says whether this host is a node of a pair, and what its HA service says (the zero value when it says nothing).
	Node func() (bool, ha.NodeStatus)
	// Calls is how many calls are up (-1: not known).
	Calls func() int
	// Leftovers is how many sessions of the media relay without a call record carry audio now (relay.CountLeftovers). It is asked only when no
	// call would be cut otherwise.
	Leftovers func() relay.Leftovers
	// Refuse refuses new calls (again and again: a signalling service that restarted has forgotten it), Allow takes them as before.
	Refuse, Allow func() error
	Say           func(format string, a ...any)
}

// Wait waits, limit at most, until the host can go down. It always ends with the calls refused, or handed to the standby, except when ctx ends: the calls are
// then taken again.
func (e Env) Wait(ctx context.Context, limit time.Duration) Result {
	start := e.Now()
	if e.within(passedFile, passedFor) {
		return Result{Passed, -1}
	}
	since, until := start, start.Add(limit)
	if s, ok := ReadStatus(e.Root, start); ok && s.Until.Before(until) && !s.Since.After(start) {
		since, until = s.Since, s.Until
	}
	var (
		marked          bool // the refusal is noted, and may be in force: it was asked
		refusing        bool
		refusedAt, said time.Time
		zeros, last     = 0, -2
		lastErr         string
		alone           time.Time // since when no standby is there (zero: one is)
		resumed         bool
	)
	end := func(o Outcome, calls int) Result {
		_ = os.Remove(filepath.Join(e.Root, statusFile))
		if o == Aborted || o == Cancelled {
			if marked {
				if err := e.allow(); err != nil {
					e.Say("new calls may still be refused: %v (maintenance resume takes them again)", err)
				}
			}
		} else if err := writeTime(e.Root, passedFile, e.Now()); err != nil {
			e.Say("%v", err)
		}
		// written last: whoever reads how the wait ended finds the calls taken again, or the note that they are not
		if b, err := json.Marshal(ended{e.Now().UTC(), o, calls}); err == nil {
			if err := writeFile(e.Root, resultFile, b); err != nil {
				e.Say("%v", err)
			}
		}
		return Result{o, calls}
	}
	for {
		if ctx.Err() != nil {
			return end(Aborted, last)
		}
		pair, node := e.Node()
		if pair && node.Role == "standby" {
			return end(Standby, 0)
		}
		read := e.Now() // before the count, which may be taken at any moment of the asking
		calls := e.Calls()
		now := e.Now()
		if !resumed && CancelledSince(e.Root, start) {
			if !e.Stopping {
				e.Say("cancelled: nothing is restarted or powered off, and new calls are taken as before")
				return end(Cancelled, calls)
			}
			resumed = true
			if marked && e.allow() == nil {
				refusing, marked = false, false
			}
			e.Say("new calls are taken again, as a person asked; the shutdown is queued and still comes, after the calls that are up or at the limit")
		}
		// stamped when it is written: a status that is older than fresh says that no wait runs
		publish := func() {
			if err := writeStatus(e.Root, Status{Time: e.Now().UTC(), Since: since.UTC(), Until: until.UTC(), Calls: calls}); err != nil && err.Error() != lastErr {
				lastErr = err.Error()
				e.Say("%v", err)
			}
		}
		takes := pair && ha.StandbyTakesOver(node)
		if !pair || takes {
			alone = time.Time{}
		} else if alone.IsZero() {
			alone = now
		}
		var what string
		if takes {
			if marked { // the standby is back: it takes the new calls with the role, or this node does until then
				if err := e.allow(); err == nil {
					refusing, marked = false, false
				}
			}
			loss := ha.HandoverAudioLoss(true, node, calls)
			if loss.None() { // the standby is compared over the calls with a record only
				left := e.leftovers(ctx, publish)
				if ctx.Err() != nil || !resumed && CancelledSince(e.Root, start) {
					continue // said while the relay was asked: it comes before what the relay says
				}
				loss, now = loss.WithLeftovers(true, node, left), e.Now()
			}
			if loss.None() {
				e.Say("the standby takes the role with every call: the shutdown goes on")
				return end(HandOver, calls)
			}
			zeros = 0
			what = "waiting for the standby to have the media: " + loss.String()
		} else if pair && !refusing && now.Sub(alone) < noStandby {
			zeros = 0
			what = "waiting: the pair does not say that a standby is there"
		} else {
			if !resumed {
				// noted first: a wait that is killed between the two leaves a refusal that Tidy takes back
				if err := writeTime(e.Root, refusingFile, now); err != nil {
					if err.Error() != lastErr {
						lastErr = err.Error()
						e.Say("%v", err)
					}
				}
				marked = true
				if err := e.Refuse(); err != nil {
					if err.Error() != lastErr {
						lastErr = err.Error()
						e.Say("new calls are not refused yet: %v", err)
					}
				} else if !refusing {
					refusing, refusedAt = true, e.Now() // in force from now: the refusal itself may take long
					e.Say("new calls are refused, emergency (911) calls included: the other side takes another route")
				}
			}
			var left relay.Leftovers // not asked while calls are counted
			if calls == 0 {
				left = e.leftovers(ctx, publish)
				if ctx.Err() != nil || !resumed && CancelledSince(e.Root, start) {
					continue
				}
				now = e.Now()
			}
			if calls == 0 && left.Sessions == 0 && (refusing || resumed) {
				zeros++
				if zeros >= 2 && (resumed || read.Sub(refusedAt) >= settle) {
					e.Say("no call is left: the shutdown goes on")
					return end(Drained, 0)
				}
			} else {
				zeros = 0
			}
			switch {
			case calls < 0:
				what = "waiting for the calls to end: how many are up is not known"
			case left.Sessions < 0:
				what = "waiting: no call is counted, and it is not known whether the media relay carries audio"
			case left.Sessions > 0:
				what = "waiting: no call is counted, and " + strconv.Itoa(left.Sessions) + " sessions of the media relay without a call record had audio lately"
				if left.Emergency > 0 {
					what += ", of an emergency (911) call " + strconv.Itoa(left.Emergency)
				}
			case calls == 0:
				what = "waiting: no call is counted"
			default:
				what = "waiting for " + strconv.Itoa(calls) + " calls to end"
			}
		}
		if e.within(forceFile, believed) {
			e.Say("forced: the shutdown goes on with the calls that are up")
			return end(Forced, calls)
		}
		if !now.Before(until) {
			e.Say("the limit of the wait is reached: the shutdown goes on")
			return end(Limit, calls)
		}
		if calls != last || now.Sub(said) >= sayEvery {
			last, said = calls, now
			keep := ""
			if !e.Stopping {
				keep = ". To keep the SBC running: restart cancel, or poweroff cancel"
			}
			e.Say("%s; %s left. To go on now: restart anyway, or poweroff anyway%s", what, until.Sub(now).Round(time.Second), keep)
		}
		publish()
		e.Sleep(poll)
	}
}

// leftovers asks the relay, and keeps the status of the wait fresh until it has answered. When ctx ends first, the answer is not waited for.
func (e Env) leftovers(ctx context.Context, publish func()) relay.Leftovers {
	publish()
	answer := make(chan relay.Leftovers, 1)
	go func() { answer <- e.Leftovers() }()
	t := time.NewTicker(beat)
	defer t.Stop()
	for {
		select {
		case l := <-answer:
			return l
		case <-ctx.Done():
			return relay.Leftovers{Sessions: -1}
		case <-t.C:
			publish()
		}
	}
}

// allow takes calls again and forgets that they were refused.
func (e Env) allow() error {
	if err := e.Allow(); err != nil {
		return err
	}
	return remove(e.Root, refusingFile)
}

// within says whether the time in the file is less than span away.
func (e Env) within(name string, span time.Duration) bool {
	at, ok := readTime(e.Root, name)
	age := e.Now().Sub(at)
	return ok && age < span && age > -span
}

func readTime(root, name string) (time.Time, bool) {
	b, err := readFile(filepath.Join(root, name))
	if err != nil {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	return at, err == nil
}

func remove(root string, names ...string) error {
	var errs []error
	for _, name := range names {
		if err := os.Remove(filepath.Join(root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Tidy takes back a refusal that nobody waits for: the wait was killed, or systemd did not carry out the shutdown that followed it. It is called only while the
// system runs. It says whether it did.
func (e Env) Tidy() (bool, error) {
	// (within looks both ways: a clock that was set back does not keep a refusal for ever)
	if _, ok := readTime(e.Root, refusingFile); !ok || e.within(refusingFile, leftFor) {
		return false, nil
	}
	if _, running := ReadStatus(e.Root, e.Now()); running {
		return false, nil
	}
	if err := e.Allow(); err != nil {
		return false, err
	}
	return true, remove(e.Root, refusingFile, forceFile, passedFile)
}

// Force says that nobody waits: the wait that runs, or the next within some minutes, ends at once.
func Force(root string, now time.Time) error { return writeTime(root, forceFile, now) }

// ForcedLately says whether a command said a moment ago not to wait.
func ForcedLately(root string, now time.Time) bool {
	return Env{Root: root, Now: func() time.Time { return now }}.within(forceFile, believed)
}

// Cancel ends the waits that run now: a console wait does nothing more, one of a queued shutdown refuses no calls any more.
func Cancel(root string, now time.Time) error { return writeTime(root, cancelFile, now) }

// CancelledSince says whether Cancel was called at since or later.
func CancelledSince(root string, since time.Time) bool {
	at, ok := readTime(root, cancelFile)
	return ok && !at.Before(since)
}

// ended is the file that says how the last wait ended.
type ended struct {
	Time    time.Time `json:"time"`
	Outcome Outcome   `json:"outcome"`
	Calls   int       `json:"calls"`
}

// ResultSince is how the last wait ended, when it ended at since or later.
func ResultSince(root string, since time.Time) (Result, bool) {
	var v ended
	b, err := readFile(filepath.Join(root, resultFile))
	if err != nil || json.Unmarshal(b, &v) != nil || v.Time.Before(since) {
		return Result{}, false
	}
	return Result{v.Outcome, v.Calls}, true
}

// TakeBack is for a shutdown that was asked for and does not come: a force and a wait that ended count no more, and calls are taken again. The note of the refusal
// stays when that fails, so that Tidy tries again.
func (e Env) TakeBack() error {
	return errors.Join(remove(e.Root, forceFile, passedFile), e.allow())
}

// Refusing says whether the note of a refusal is there.
func Refusing(root string) bool {
	_, err := os.Lstat(filepath.Join(root, refusingFile))
	return err == nil
}

// ReadStatus is the status of a wait that runs now.
func ReadStatus(root string, now time.Time) (Status, bool) {
	var s Status
	b, err := readFile(filepath.Join(root, statusFile))
	if err != nil || json.Unmarshal(b, &s) != nil {
		return Status{}, false
	}
	age := now.Sub(s.Time)
	return s, age < fresh && age > -fresh
}

// WaitLimit is the limit of the wait as the configuration has it.
func WaitLimit(root string) time.Duration {
	b, err := readFile(filepath.Join(root, SettingFile))
	if err != nil {
		return DefaultWait
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	d := time.Duration(n) * time.Second
	if err != nil || d < MinWait || d > MaxWait {
		return DefaultWait
	}
	return d
}

// readFile reads a small plain file, never a link.
func readFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a fixed name under the root
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("shutdown: not a plain file")
	}
	return io.ReadAll(io.LimitReader(f, statusSize))
}

func writeTime(root, name string, at time.Time) error {
	return writeFile(root, name, []byte(at.UTC().Format(time.RFC3339Nano)+"\n"))
}

func writeStatus(root string, s Status) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeFile(root, statusFile, b)
}

// writeFile replaces a file whole, readable by the management service.
func writeFile(root, name string, b []byte) error {
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // nothing secret
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err = f.Chmod(0o644); err == nil { //nolint:gosec // nothing secret
		_, err = f.Write(b)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
