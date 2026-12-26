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
)

// The files, under the root of the host. Dir is in memory: a boot removes all of it.
const (
	Dir        = "run/osbc-shutdown"
	forceFile  = Dir + "/force"  // when a person said not to wait
	passedFile = Dir + "/passed" // when a wait came to its end
	statusFile = Dir + "/status.json"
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
	// fresh is how old the status of a wait may be for another wait to take its limit over.
	fresh      = 10 * time.Second
	sayEvery   = 30 * time.Second
	statusSize = 4096
)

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
	Root  string
	Now   func() time.Time
	Sleep func(time.Duration)
	// Node says whether this host is a node of a pair, and what its HA service says (the zero value when it says nothing).
	Node func() (bool, ha.NodeStatus)
	// Calls is how many calls are up (-1: not known), and whether the media relay still carries media.
	Calls func() (int, bool)
	// Refuse refuses new calls (again and again: a signalling service that restarted has forgotten it), Allow takes them as before.
	Refuse, Allow func() error
	Say           func(format string, a ...any)
}

// Wait waits, limit at most, until the host can go down. It always ends with the calls refused, or handed to the standby, except when ctx ends: the calls are
// then taken again.
func (e Env) Wait(ctx context.Context, limit time.Duration) Result {
	start := e.Now()
	if e.recent(passedFile) {
		return Result{Passed, -1}
	}
	since, until := start, start.Add(limit)
	if s, ok := ReadStatus(e.Root, start); ok && s.Until.Before(until) && !s.Since.After(start) {
		since, until = s.Since, s.Until
	}
	var (
		refusing        bool
		refusedAt, said time.Time
		zeros, last     = 0, -2
		lastErr         string
	)
	end := func(o Outcome, calls int) Result {
		_ = os.Remove(filepath.Join(e.Root, statusFile))
		if o == Aborted {
			if refusing {
				if err := e.Allow(); err != nil {
					e.Say("new calls may still be refused: %v (maintenance resume takes them again)", err)
				}
			}
		} else if err := writeTime(e.Root, passedFile, e.Now()); err != nil {
			e.Say("%v", err)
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
		calls, media := e.Calls()
		now := e.Now()
		var what string
		if pair && ha.StandbyTakesOver(node) {
			if refusing { // the standby is back: it takes the new calls with the role, or this node does until then
				if err := e.Allow(); err == nil {
					refusing = false
				}
			}
			loss := ha.HandoverAudioLoss(true, node, calls)
			if loss.None() {
				e.Say("the standby takes the role with every call: the shutdown goes on")
				return end(HandOver, calls)
			}
			zeros = 0
			what = "waiting for the standby to have the media: " + loss.String()
		} else {
			if err := e.Refuse(); err != nil {
				if err.Error() != lastErr {
					lastErr = err.Error()
					e.Say("new calls are not refused yet: %v", err)
				}
			} else if !refusing {
				refusing, refusedAt = true, now
				e.Say("new calls are refused, emergency (911) calls included: the other side takes another route")
			}
			if calls == 0 && !media && refusing {
				zeros++
				if zeros >= 2 && now.Sub(refusedAt) >= settle {
					e.Say("no call is left: the shutdown goes on")
					return end(Drained, 0)
				}
			} else {
				zeros = 0
			}
			switch {
			case calls < 0:
				what = "waiting for the calls to end: how many are up is not known"
			case calls == 0 && media:
				what = "waiting: no call is counted, and the media relay still carries media"
			case calls == 0:
				what = "waiting: no call is counted"
			default:
				what = "waiting for " + strconv.Itoa(calls) + " calls to end"
			}
		}
		if e.recent(forceFile) {
			e.Say("forced: the shutdown goes on with the calls that are up")
			return end(Forced, calls)
		}
		if !now.Before(until) {
			e.Say("the limit of the wait is reached: the shutdown goes on")
			return end(Limit, calls)
		}
		if calls != last || now.Sub(said) >= sayEvery {
			last, said = calls, now
			e.Say("%s; %s left. To go on now: restart anyway, or poweroff anyway", what, until.Sub(now).Round(time.Second))
		}
		if err := writeStatus(e.Root, Status{Time: now.UTC(), Since: since.UTC(), Until: until.UTC(), Calls: calls}); err != nil && err.Error() != lastErr {
			lastErr = err.Error()
			e.Say("%v", err)
		}
		e.Sleep(poll)
	}
}

func (e Env) recent(name string) bool {
	b, err := readFile(filepath.Join(e.Root, name))
	if err != nil {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	if err != nil {
		return false
	}
	age := e.Now().Sub(at)
	return age < believed && age > -believed
}

// Force says that nobody waits: the wait that runs, or the next within some minutes, ends at once.
func Force(root string, now time.Time) error { return writeTime(root, forceFile, now) }

// ForcedLately says whether a command said a moment ago not to wait.
func ForcedLately(root string, now time.Time) bool {
	return Env{Root: root, Now: func() time.Time { return now }}.recent(forceFile)
}

// Forget takes back a force and a wait that ended: the shutdown they were for does not come.
func Forget(root string) error {
	var errs []error
	for _, name := range []string{forceFile, passedFile} {
		if err := os.Remove(filepath.Join(root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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
