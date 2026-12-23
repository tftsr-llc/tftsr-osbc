// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

// The journal of a change that is not finished: of files, of the configuration and of the settings of the web interface. It is on the disk before anything is changed, and goes
// when nothing can go back any more: when the change is confirmed, or needs no confirmation. Whatever ends a change half way (a loss of power, a login that nobody made), the
// journal says how it was before. waitTimer looks after it, and osbc-console-boot.service puts the files back before the services read them.

const (
	waitFile  = "/var/lib/osbc-console/waits.json"
	waitTimer = "osbc-console-wait.timer"
	bootID    = "/proc/sys/kernel/random/boot_id"
	tlsDir    = "/etc/osbc/tls"
	// early is how long before its deadline the console takes a change back. The management service would do it at the deadline, with the files of the change still in place.
	early = time.Minute
	// maxTries is how often the timer tries to take a change back before it raises the alarm config.takeback.failed. Then it goes on, once an hour, only for files: a try stops
	// the web interface.
	maxTries = 5
)

type journal struct {
	Conf     string    `json:"conf"`              // the settings of the web interface before
	Version  int       `json:"version,omitempty"` // of the configuration before; 0: the change is none of the configuration
	Made     int       `json:"made,omitempty"`    // the version that waits for its confirmation; 0: the change did not come to its end
	Highest  uint32    `json:"highest,omitempty"` // the last login there was when the change was made
	Deadline time.Time `json:"deadline,omitzero"`
	Boot     string    `json:"boot"`
	Files    []wasFile `json:"files,omitempty"`
	Loaded   bool      `json:"loaded,omitempty"` // the signalling service was told to read the certificates of the change
	Tries    int       `json:"tries,omitempty"`
	Again    time.Time `json:"again,omitzero"`
	GaveUp   bool      `json:"gave_up,omitempty"` // the alarm is up
	Back     bool      `json:"back,omitempty"`    // files went back before that, and are not in Files any more: what is there now is of somebody else
	Prior    *journal  `json:"prior,omitempty"`   // an earlier change that was given up, and that this one is there to repair: when this one is taken back, it is told again
}

// wasFile is a file of the change. The earlier one waits beside it under the name of was, unless there was none.
type wasFile struct {
	Path string `json:"path"`
	New  bool   `json:"new,omitempty"`
}

type placed struct {
	path  string
	b     []byte
	mode  os.FileMode
	owner string
}

func (e *Env) bootID() string {
	b, _ := e.readFile(bootID, 128)
	return strings.TrimSpace(string(b))
}

func (e *Env) journal() (w journal, ok bool) {
	b, err := e.readFile(waitFile, 1<<20)
	return w, err == nil && json.Unmarshal(b, &w) == nil
}

func (e *Env) keepJournal(w journal) error {
	b, err := json.Marshal(w)
	if err == nil {
		err = e.writeFile(waitFile, b, 0o600, "")
	}
	if err != nil {
		return errors.New("what is needed to take this change back cannot be written")
	}
	return nil
}

// begin writes the journal of a change of these files. Nothing is changed before it is on the disk.
func (e *Env) begin(ctx context.Context, w *journal, paths []string, out io.Writer) error {
	w.Boot = e.bootID()
	for _, p := range paths {
		_ = os.Remove(e.was(p)) // no journal names it: what is there is of a change that has ended
		w.Files = append(w.Files, wasFile{p, !e.exists(p)})
	}
	e.syncDirs(w.Files)
	if err := e.keepJournal(*w); err != nil {
		return err
	}
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"start", waitTimer}, Out: out, Limit: time.Minute}); err != nil {
		return errors.Join(errors.New("the timer that looks after the change does not start"), os.Remove(e.path(waitFile)))
	}
	return nil
}

// forget ends the journal: the change stays.
func (e *Env) forget(w journal) error {
	if err := os.Remove(e.path(spool.StuckFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(e.path(waitFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, f := range w.Files {
		_ = os.Remove(e.was(f.Path))
	}
	return nil
}

// ---- its files -----------------------------------------------------------------------------------

// was is where the earlier file waits, with its owner and its label.
func (e *Env) was(p string) string {
	return filepath.Join(filepath.Dir(e.path(p)), ".was-"+filepath.Base(p))
}

func (e *Env) syncDirs(files []wasFile) {
	done := map[string]bool{}
	for _, f := range files {
		dir := filepath.Dir(e.path(f.Path))
		if done[dir] {
			continue
		}
		done[dir] = true
		if d, err := os.Open(dir); err == nil { //nolint:gosec // folders of this package
			_ = d.Sync()
			_ = d.Close()
		}
	}
}

// aside keeps the earlier files.
func (e *Env) aside(w journal) error {
	for _, f := range w.Files {
		if f.New {
			continue
		}
		if err := os.Link(e.path(f.Path), e.was(f.Path)); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(f.Path), err)
		}
	}
	e.syncDirs(w.Files)
	return nil
}

func (e *Env) place(files []placed) error {
	for _, f := range files {
		if err := e.writeFile(f.path, f.b, f.mode, f.owner); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(f.path), err)
		}
	}
	return nil
}

// filesBack puts the earlier files back, and removes the ones there were none of. It can be done again: a file whose earlier one does not wait is the earlier one.
func (e *Env) filesBack(w journal) error {
	var errs []error
	for _, f := range w.Files {
		if f.New {
			if err := os.Remove(e.path(f.Path)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		} else if err := os.Rename(e.was(f.Path), e.path(f.Path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	e.syncDirs(w.Files)
	if len(errs) != 0 {
		return fmt.Errorf("%w: %w", errFiles, errors.Join(errs...))
	}
	return nil
}

var errFiles = errors.New("earlier files could not be put back")

// changed are the files of the folder that are not as they were.
func (e *Env) changed(w journal, dir string) (l []wasFile) {
	for _, f := range w.Files {
		if filepath.Dir(f.Path) != dir {
			continue
		}
		if !f.New {
			a, aerr := e.readFile(f.Path, 16<<20)
			b, berr := readPlain(e.was(f.Path), 16<<20)
			if aerr == nil && berr == nil && string(a) == string(b) {
				continue
			}
		}
		l = append(l, f)
	}
	return l
}

// ---- its end -------------------------------------------------------------------------------------

// fate is what became of the change of the configuration.
type fate int

const (
	never   fate = iota // it was not made
	waiting             // it waits for its confirmation
	stays               // it is in force
	gone                // the management service took it back
	another             // another change came after it, so somebody kept it
)

func (w journal) fate(st confState) fate {
	made := w.Made
	if made == 0 {
		if w.Version == 0 || st.Version <= w.Version {
			return never
		}
		made = w.Version + 1
	}
	switch {
	case slices.Contains(st.Reverted, made):
		return gone
	case w.Made == 0 && (st.Version != made || !strings.HasPrefix(st.By, "host:")): // of somebody in the web interface
		return never
	case st.Version != made:
		return another
	case st.Pending:
		return waiting
	}
	return stays
}

// takeBack undoes the change while the web interface is stopped: the files first, so that the earlier configuration never starts with the certificates of the change, then the
// configuration, then the settings of the web interface. It gives the settings that hold then. What fails leaves the journal, and the timer tries again.
func (j *job) takeBack(ctx context.Context, w journal) (conf string, was fate, err error) {
	files := j.filesBack(w)
	b, err := j.readFile(apiConf, 64<<10)
	if err != nil || w.Made == 0 {
		b = []byte(w.Conf)
	}
	conf = string(b)
	st, err := confState{}, error(nil)
	if w.Version != 0 {
		st, err = j.confState(ctx)
	}
	was = w.fate(st)
	switch {
	case err != nil:
	case was == waiting:
		err = j.asService(ctx, "", commitLimit, "osbc-api", "config", "back")
	case was == stays && w.Version != st.Version:
		err = j.asService(ctx, "", commitLimit, "osbc-api", "config", "rollback", "-version", strconv.Itoa(w.Version))
	case w.Loaded || was == gone && slices.ContainsFunc(w.Files, func(f wasFile) bool { return filepath.Dir(f.Path) == tlsDir }):
		if j.loadTLS(ctx) != nil { // the helper takes one in ten seconds, and one may have been made just now
			j.pause(ctx, 11*time.Second)
			if j.loadTLS(ctx) != nil {
				j.say("The signalling service did not read the earlier certificates again. When it uses the ones of the change, service restart signalling ends that, and every call.")
			}
		}
	}
	if err != nil { // the command may have done its work and failed after it
		if now, serr := j.confState(ctx); serr == nil && (was == waiting || was == stays) && now.Version != st.Version && !now.Pending {
			err = nil
		} else {
			err = fmt.Errorf("the configuration could not be taken back: use config rollback %d", w.Version)
		}
	}
	if w.Version != 0 {
		if now, serr := j.confState(ctx); serr == nil && now.Version != w.Version {
			if c, ferr := follow(conf, now, listenHost(w.Conf)); ferr == nil {
				conf = c
			}
		}
	}
	err = errors.Join(files, err, j.putAPIConf(conf))
	if err == nil {
		err = j.forget(w)
	}
	if err == nil && w.Prior != nil {
		j.leftAgain(ctx, *w.Prior)
	}
	return conf, was, err
}

func (j *job) loadTLS(ctx context.Context) error {
	return j.asService(ctx, "", commitLimit, "osbc-api", "config", "load-tls")
}

func (e *Env) pause(ctx context.Context, d time.Duration) {
	if e.Pause != nil {
		d = *e.Pause
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func listenHost(conf string) string {
	if m := listenRe.FindStringSubmatch(conf); m != nil {
		h, _, _ := net.SplitHostPort(m[2])
		return h
	}
	return ""
}

// end brings a journal to its end: a change that did not come to its end, that was taken back or that waits is taken back whole. Of one that stays, only the web interface
// follows the configuration.
func (j *job) end(ctx context.Context, w journal) error {
	st, err := confState{}, error(nil)
	if w.Version != 0 {
		if st, err = j.confState(ctx); err != nil {
			return err
		}
	}
	if f := w.fate(st); w.Made != 0 && (f == stays && !w.GaveUp || f == another) {
		b, err := j.readFile(apiConf, 64<<10)
		if err != nil {
			return err
		}
		conf, err := follow(string(b), st, "")
		if err != nil {
			return err
		}
		if conf != string(b) {
			if err := j.putAPIConf(conf); err != nil {
				return err
			}
			if err := j.startAPI(ctx, "restart", conf, j.out); err != nil {
				return err
			}
		}
		return j.forget(w)
	}
	if err := j.stopAPI(ctx, j.out); err != nil {
		return err
	}
	conf, _, err := j.takeBack(ctx, w)
	if serr := j.startAPI(ctx, "start", conf, j.out); serr != nil {
		err = errors.Join(err, errors.New("the web interface did not start again: see show logs api"))
	}
	return err
}

// unfinished ends what an earlier change left, before a new one begins. A change that still waits for its confirmation is not touched, and nothing else is changed meanwhile.
// left is one whose files are back and whose configuration does not go back: the new change may be there to repair that.
func (j *job) unfinished(ctx context.Context) (left *journal, err error) {
	w, ok := j.journal()
	if !ok {
		return nil, nil
	}
	if w.Made != 0 && !w.GaveUp && w.Boot == j.bootID() {
		st, err := j.confState(ctx)
		if err != nil {
			return nil, err
		}
		if w.fate(st) == waiting {
			return nil, errors.New("a change still waits: use config confirm from a new login, or network revert, first")
		}
	}
	j.say("An earlier change has not come to its end: that is done first.")
	err = j.end(ctx, w)
	if _, there := j.journal(); err == nil || !there {
		return nil, nil
	}
	if len(j.filesLeft(w)) != 0 {
		return nil, errors.Join(errors.New("an earlier change could not be taken back: nothing was changed"), err)
	}
	j.say("%v", err)
	return &w, nil
}

// finished is unfinished for a command that repairs no configuration.
func (j *job) finished(ctx context.Context) error {
	left, err := j.unfinished(ctx)
	if left != nil {
		return errors.New("an earlier change could not be taken back: nothing was changed. See show status")
	}
	return err
}

// leftAgain puts the journal of an earlier change back when the new one repaired nothing.
func (j *job) leftAgain(ctx context.Context, w journal) {
	if _, ok := j.journal(); ok {
		return
	}
	if st, err := j.confState(ctx); err == nil && w.fate(st) != waiting && w.fate(st) != stays {
		w.Made = st.Version // the new change was made and taken back, so what is in force is still the earlier one
	}
	if err := errors.Join(j.keepJournal(w), j.giveUp(ctx, &w)); err != nil {
		j.say("%v", err)
	}
}

// filesLeft are the files that are still the ones of the change.
func (e *Env) filesLeft(w journal) (l []string) {
	for _, f := range w.Files {
		p := e.path(f.Path)
		if !f.New {
			p = e.was(f.Path)
		}
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			l = append(l, f.Path)
		}
	}
	return l
}

// giveUp raises the alarm: nobody reads the journal of the system, so the text has all an operator needs.
func (e *Env) giveUp(ctx context.Context, w *journal) error {
	l := []string{"A change made in the console could not be taken back as a whole."}
	files := e.filesLeft(*w)
	w.GaveUp = true
	w.Back = w.Back || len(files) < len(w.Files)
	w.Loaded = w.Loaded || slices.ContainsFunc(w.Files, func(f wasFile) bool { return filepath.Dir(f.Path) == tlsDir })
	w.Files = slices.DeleteFunc(slices.Clone(w.Files), func(f wasFile) bool { return !slices.Contains(files, f.Path) })
	switch {
	case len(files) != 0:
		names := files[:min(3, len(files))]
		more := ""
		if n := len(files) - len(names); n > 0 {
			more = fmt.Sprintf(" and %d more", n)
		}
		l = append(l, "NOT BACK: the files "+strings.Join(names, ", ")+more+"; the console tries again each hour.")
	case w.Back:
		l = append(l, "Its files are the earlier ones again.")
	}
	advice, conf := "Use network revert.", false
	if w.Version != 0 {
		st, err := e.confState(ctx)
		f := w.fate(st)
		switch {
		case err != nil:
			l, conf = append(l, "Which configuration is in force cannot be read."), true
		case f == waiting || f == stays:
			l, conf = append(l, fmt.Sprintf("NOT BACK: the configuration of the change, version %d, is still in force.", st.Version)), true
			advice = fmt.Sprintf("Use network revert, or config rollback %d.", w.Version)
		case f == another:
			l = append(l, "Another configuration came after it, and stays.")
		default:
			l = append(l, "The configuration is the earlier one.")
		}
	}
	if len(files) == 0 && !conf {
		l = append(l, "NOT BACK: the settings of the web interface; the console tries again each hour.")
	}
	l = append(l, advice+" It says why, when it does not succeed.")
	return errors.Join(e.writeFile(spool.StuckFile, []byte(strings.Join(l, "\n")+"\n"), 0o644, ""), e.keepJournal(*w))
}

// Waits is what the timer runs while there is a journal: when the change was confirmed, or was taken back in time, the web interface goes where the configuration says; and a
// change whose time is over, that a restart of the machine cut off, or that did not come to its end, is taken back here.
func (e *Env) Waits(ctx context.Context, out io.Writer) error {
	stop := func() error {
		return e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"stop", waitTimer}, Out: out, Limit: time.Minute})
	}
	free, err := e.lock(lockChange)
	if err != nil {
		return nil //nolint:nilerr // a command is at work: the timer comes again
	}
	defer free()
	w, ok := e.journal()
	if !ok {
		return stop()
	}
	if w.GaveUp && len(e.filesLeft(w)) == 0 { // only the operator can end it, here or in the web interface
		st, err := e.confState(ctx)
		if err != nil {
			return err
		}
		switch w.fate(st) {
		case waiting, stays:
			return nil
		case another: // nothing is stopped for this one
			w.Again = time.Time{}
		}
	}
	if e.Now().Before(w.Again) && w.Again.Sub(e.Now()) < 2*time.Hour { // a clock that was put back does not hold it up
		return nil
	}
	j := &job{Env: e, out: out, who: who{plain: AdminUser}}
	if w.Made != 0 && w.Boot == e.bootID() && e.Now().Before(w.Deadline) {
		st, err := e.confState(ctx)
		if err != nil {
			return err
		}
		if w.fate(st) == waiting {
			return nil
		}
	}
	if err := j.end(ctx, w); err != nil {
		if _, left := e.journal(); !left {
			return errors.Join(err, stop())
		}
		w.Tries++
		w.Again = e.Now().Add(min(time.Hour, time.Minute<<min(w.Tries, 6)))
		if w.Tries >= maxTries {
			return errors.Join(err, e.giveUp(ctx, &w))
		}
		return errors.Join(err, e.keepJournal(w))
	}
	return stop()
}

// WaitsBoot puts the files of a change back that a restart of the machine cut off, before the services read them. The timer does the rest once they run.
func (e *Env) WaitsBoot(ctx context.Context) error {
	w, ok := e.journal()
	if !ok || w.Boot == e.bootID() {
		return nil
	}
	free, err := e.lock(lockChange)
	if err != nil {
		return err
	}
	defer free()
	if w.Made != 0 {
		st, err := e.confState(ctx)
		if err != nil {
			return err
		}
		if f := w.fate(st); f == stays || f == another {
			return nil
		}
	}
	return e.filesBack(w)
}

// ---- its confirmation ----------------------------------------------------------------------------

// noSession is what the kernel gives a process that belongs to no login.
const noSession = "4294967295"

func sessionNumber(s string) (uint32, bool) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil && s != noSession //nolint:gosec // 32 bits
}

// highestSession is the last login there is now: the kernel counts them.
func (e *Env) highestSession() (top uint32) {
	top, _ = sessionNumber(e.Session)
	l, _ := filepath.Glob(filepath.Join(e.path("/proc"), "[0-9]*", "sessionid"))
	for _, p := range l {
		if b, err := os.ReadFile(p); err == nil { //nolint:gosec // of the kernel
			if n, ok := sessionNumber(string(b)); ok {
				top = max(top, n)
			}
		}
	}
	return top
}

// waitForNewLogin has the change wait. Without its journal it could not be taken back, so an error takes it back now.
func (j *job) waitForNewLogin(w *journal, st confState) error {
	n := *w
	n.Made, n.Highest, n.Deadline = st.Version, j.highestSession(), st.Deadline.Add(-early)
	if err := j.keepJournal(n); err != nil {
		return err
	}
	*w = n
	if err := os.Remove(j.path(spool.StuckFile)); err != nil && !errors.Is(err, os.ErrNotExist) { // of the change that this one repairs
		j.say("The alarm of the earlier change cannot be ended: %v", err)
	}
	j.say("THIS CHANGE WAITS. Log in again now, from where you will work, and use config confirm there. Without it the change is taken back at %s, and at once when the SBC restarts.", w.Deadline.UTC().Format("15:04 UTC"))
	return nil
}

func configConfirm(ctx context.Context, j *job) error {
	none := errors.New("no change of the console waits. One of the web interface is confirmed there")
	w, ok := j.journal()
	if !ok || w.Made == 0 {
		return none
	}
	st, err := j.confState(ctx)
	if err != nil {
		return err
	}
	if w.GaveUp {
		return errors.New("this change could not be taken back, so it cannot be confirmed any more: show status says what to do")
	}
	if w.fate(st) != waiting {
		return errors.Join(none, j.end(ctx, w))
	}
	if w.Boot != j.bootID() {
		return errors.Join(errors.New("the SBC restarted while the change waited, so it is taken back"), j.end(ctx, w))
	}
	if n, ok := sessionNumber(j.Session); j.remote() && (!ok || n <= w.Highest) {
		return errors.New("this login was there before the change, so it does not show that you can still get in: log in again, and confirm there")
	}
	conf, err := j.whileStopped(ctx, "confirm")
	if now, serr := j.confState(ctx); serr == nil && w.fate(now) == stays { // also when the command failed after its work
		err = errors.Join(err, j.forget(w))
	}
	return j.startAgain(ctx, conf, err)
}

// networkRevert takes back the change that waits. With none in the store it is the one the host itself keeps, for a system whose management service does not run.
func networkRevert(ctx context.Context, j *job) error {
	st, err := j.confState(ctx)
	if err != nil {
		return j.run(ctx, "osbc-apply", "hostnet-revert")
	}
	if w, ok := j.journal(); ok {
		f := w.fate(st)
		mine := w.Made == 0 || f == waiting || w.GaveUp && f == stays
		if err := j.end(ctx, w); err != nil || mine {
			return err
		}
	}
	if !st.Pending {
		return j.run(ctx, "osbc-apply", "hostnet-revert")
	}
	conf, err := j.whileStopped(ctx, "back")
	return j.startAgain(ctx, conf, err)
}

// whileStopped confirms the change that waits in the store, or takes it back, and gives the settings of the web interface that go with it.
func (j *job) whileStopped(ctx context.Context, how string) (conf string, err error) {
	b, err := j.readFile(apiConf, 64<<10)
	if err != nil {
		return "", err
	}
	conf = string(b)
	if err := j.stopAPI(ctx, j.out); err != nil {
		return conf, err
	}
	err = j.asService(ctx, "", commitLimit, "osbc-api", "config", how)
	if st, serr := j.confState(ctx); serr == nil {
		if c, ferr := follow(conf, st, ""); ferr == nil && c != conf && j.putAPIConf(c) == nil {
			conf = c
		}
	}
	return conf, err
}

func (j *job) startAgain(ctx context.Context, conf string, err error) error {
	if serr := j.startAPI(ctx, "start", conf, j.out); serr != nil {
		err = errors.Join(err, errors.New("the web interface did not start again: see show logs api"))
	}
	return err
}
