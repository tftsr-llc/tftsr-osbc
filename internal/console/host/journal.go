// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
	"github.com/tftsr-llc/tftsr-osbc/internal/freeze"
	"github.com/tftsr-llc/tftsr-osbc/internal/maint"
	"github.com/tftsr-llc/tftsr-osbc/internal/render"
	"github.com/tftsr-llc/tftsr-osbc/internal/tlspair"
)

// The journal of a change that is not finished: of files, of the configuration and of the settings of the web interface. It is on the disk before anything is changed, and goes
// when nothing can go back any more: when the change is confirmed, or needs no confirmation. Whatever ends a change half way (a loss of power, a login that nobody made), the
// journal says how it was before. waitTimer looks after it, and osbc-console-boot.service puts the files back before the services read them.

const (
	waitFile  = spool.WaitFile
	waitTimer = "osbc-console-wait.timer"
	bootID    = "/proc/sys/kernel/random/boot_id"
	tlsDir    = "/etc/osbc/tls"
	// early is how long before its deadline the console takes a change back. The management service would do it at the deadline, with the files of the change still in place.
	early = time.Minute
	// maxTries is how often the timer tries to take a change back before it raises the alarm config.takeback.failed. Then it goes on once an hour: a try stops the web interface.
	maxTries = 5
)

type journal struct {
	Format   int       `json:"format"`
	Conf     string    `json:"conf"`              // the settings of the web interface before
	Version  int       `json:"version,omitempty"` // of the configuration before; 0: the change is none of the configuration
	Made     int       `json:"made,omitempty"`    // the version that waits for its confirmation; 0: the change did not come to its end
	Highest  uint32    `json:"highest,omitempty"` // the last login there was when the change was made
	Deadline time.Time `json:"deadline,omitzero"`
	Boot     string    `json:"boot"`
	Files    []wasFile `json:"files,omitempty"`
	Loaded   bool      `json:"loaded,omitempty"` // the signalling service was told to read the certificates of the change
	Tries    int       `json:"tries,omitempty"`
	Undo     bool      `json:"undo,omitempty"` // it is being taken back: from here on nobody confirms it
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

// errDamaged is a journal that is there and says nothing. The files of the change may be in place, with the earlier ones beside them: nothing is touched, and the operator decides.
var errDamaged = errors.New("the journal of an earlier change is damaged: nothing was changed. network revert puts the earlier files back and takes back a configuration that waits")

// journal reads the journal: there says that there is one, and the error is errDamaged.
func (e *Env) journal() (w journal, there bool, err error) {
	b, err := e.readFile(waitFile, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return w, false, nil
	}
	if err != nil || json.Unmarshal(b, &w) != nil || w.Format != spool.WaitFormat || w.Conf == "" {
		return journal{}, true, errDamaged
	}
	return w, true, nil
}

func (e *Env) keepJournal(w journal) error {
	w.Format = spool.WaitFormat
	b, err := json.Marshal(w)
	if err == nil {
		err = e.writeFile(waitFile, b, 0o644, "") // no secret is in it, and the web interface reads what waits
	}
	if err != nil {
		return errors.New("what is needed to take this change back cannot be written")
	}
	return nil
}

// begin writes the journal of a change of these files. Nothing is changed before it is on the disk.
func (e *Env) begin(ctx context.Context, w *journal, paths []string, out io.Writer) error {
	w.Boot = e.bootID()
	e.sweep(w.Prior) // no journal names the others: what is there is of a change that has ended
	for _, p := range paths {
		w.Files = append(w.Files, wasFile{p, !e.exists(p)})
	}
	e.syncDirs(w.Files)
	if err := e.keepJournal(*w); err != nil {
		return err
	}
	if err := e.Run(ctx, Proc{Prog: "systemctl", Args: []string{"start", waitTimer}, Out: out, Limit: time.Minute}); err != nil {
		return errors.Join(errors.New("the timer that looks after the change does not start"), e.remove(e.path(waitFile)))
	}
	return nil
}

// forget ends the journal: nothing can go back any more. Its end is on the disk before the earlier files go, or a start would find a journal without them.
func (e *Env) forget() error {
	for _, p := range []string{spool.StuckFile, waitFile} {
		if err := e.remove(e.path(p)); err != nil {
			return err
		}
	}
	e.syncDir(filepath.Dir(e.path(waitFile)))
	e.sweep(nil)
	return nil
}

// confirmed ends the journal of a change that stays. Certificates of an earlier change, which this one repaired, go when the configuration does not name them.
func (e *Env) confirmed(ctx context.Context, w journal) error {
	if w.Prior != nil {
		if err := e.newTLSBack(ctx, *w.Prior); err != nil {
			return err
		}
	}
	return e.forget()
}

var rests = regexp.MustCompile(`^(\.(was|chg)-[A-Za-z0-9_][A-Za-z0-9._-]{0,200}|\.osbc-console-[0-9]{1,20}|\.new\.(lic|crt|key))$`)

// restsIn are the files with a name of rests in the folders of a backup. No link is followed, and no folder is entered.
func (e *Env) restsIn() (l []string) {
	for _, s := range saved {
		dir := e.path(s.dir)
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
			continue
		}
		es, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, f := range es {
			if f.Type().IsRegular() && rests.MatchString(f.Name()) {
				l = append(l, filepath.Join(dir, f.Name()))
			}
		}
	}
	return l
}

// sweep removes what a cut left of a change whose journal has ended: earlier files, private keys among them, and files that were half written. What an earlier change needs for its
// way back stays.
func (e *Env) sweep(earlier *journal) {
	var keep []string
	if earlier != nil {
		for _, f := range earlier.Files {
			keep = append(keep, e.was(f.Path))
		}
	}
	for _, p := range e.restsIn() {
		if !slices.Contains(keep, p) {
			_ = e.remove(p)
		}
	}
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
		e.syncDir(dir)
	}
}

func (e *Env) syncDir(dir string) {
	if e.powerAt != nil { // of a test: there is no disk behind it
		_ = e.powerAt("sync", dir)
		return
	}
	if d, err := os.Open(dir); err == nil { //nolint:gosec // folders of this package
		_ = d.Sync()
		_ = d.Close()
	}
}

// sync gives a file to the disk. In a test there is none behind it, and a slow one makes the tests slow.
func (e *Env) sync(f *os.File) error {
	if e.powerAt != nil {
		return e.powerAt("sync", f.Name())
	}
	return f.Sync()
}

func (e *Env) cut(op, path string) error {
	if e.powerAt == nil {
		return nil
	}
	return e.powerAt(op, path)
}

// remove takes a file away; one that is not there is no error.
func (e *Env) remove(p string) error {
	if err := e.cut("remove", p); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (e *Env) rename(from, to string) error {
	if err := e.cut("rename", to); err != nil {
		return err
	}
	return os.Rename(from, to)
}

// aside keeps the earlier files.
func (e *Env) aside(w journal) error {
	for _, f := range w.Files {
		if f.New {
			continue
		}
		if err := e.link(e.path(f.Path), e.was(f.Path)); err != nil {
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

// chg is where a certificate of the change waits while the earlier one is in place.
func (e *Env) chg(p string) string {
	return filepath.Join(filepath.Dir(e.path(p)), ".chg-"+filepath.Base(p))
}

// tls says that the signalling service reads the file when it starts. Whenever no way back is being made, these files are the ones of the configuration in force, or a start of the
// service would fail and there would be no calls: tlsBack goes right before the configuration, and tlsForth undoes it when the configuration does not go back.
func (f wasFile) tls() bool { return filepath.Dir(f.Path) == tlsDir }

func sameFile(a, b string) bool {
	x, err := readPlain(a, 16<<20)
	y, berr := readPlain(b, 16<<20)
	return err == nil && berr == nil && bytes.Equal(x, y)
}

func there(p string) bool {
	_, err := os.Lstat(p)
	return !errors.Is(err, os.ErrNotExist)
}

func (e *Env) link(from, to string) error {
	if err := e.cut("link", to); err != nil {
		return err
	}
	return os.Link(from, to)
}

// tlsBack puts the earlier certificates in place and keeps both: the earlier ones as was, the ones of the change as chg. It can be done again.
func (e *Env) tlsBack(w journal) error {
	var errs []error
	for _, f := range w.Files {
		p, was, chg := e.path(f.Path), e.was(f.Path), e.chg(f.Path)
		if !f.tls() || f.New || !there(was) || sameFile(p, was) {
			continue
		}
		err := error(nil)
		if there(p) {
			if err = e.remove(chg); err == nil {
				err = e.link(p, chg)
			}
		}
		if tmp := filepath.Join(filepath.Dir(p), ".osbc-console-0"); err == nil {
			if err = e.remove(tmp); err == nil {
				if err = e.link(was, tmp); err == nil {
					err = e.rename(tmp, p)
				}
			}
		}
		errs = append(errs, err)
	}
	e.syncDirs(w.Files)
	return filesError(errs)
}

// tlsForth puts the certificates of the change in place again.
func (e *Env) tlsForth(w journal) error {
	var errs []error
	for _, f := range w.Files {
		p, chg := e.path(f.Path), e.chg(f.Path)
		switch {
		case !f.tls() || !there(chg):
		case sameFile(p, chg): // two names of one file: a rename would leave both
			errs = append(errs, e.remove(chg))
		default:
			errs = append(errs, e.rename(chg, p))
		}
	}
	e.syncDirs(w.Files)
	return filesError(errs)
}

// tlsDone ends the way back of the certificates: the configuration has gone back too.
func (e *Env) tlsDone(w journal) error {
	var errs []error
	for _, f := range w.Files {
		if f.tls() {
			errs = append(errs, e.remove(e.chg(f.Path)))
		}
	}
	return filesError(errs)
}

// newTLS says that this file is a certificate or a key of the signalling service that was not there before. Without it the service does not start as long as the configuration names
// it, and there are no calls: it goes after the configuration, and not at once.
func (f wasFile) newTLS() bool { return f.New && f.tls() }

// filesBack puts the earlier files back, and removes the ones there were none of, except the ones of the signalling service. It can be done again: a file whose earlier one does not wait is the earlier one.
func (e *Env) filesBack(w journal) error {
	var errs []error
	for _, f := range w.Files {
		switch {
		case f.tls():
		case f.New:
			errs = append(errs, e.remove(e.path(f.Path)))
		default:
			if err := e.rename(e.was(f.Path), e.path(f.Path)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	e.syncDirs(w.Files)
	return filesError(errs)
}

// newTLSBack removes the new files of the signalling service, except those that the configuration in force names.
func (e *Env) newTLSBack(ctx context.Context, w journal) error {
	files := slices.DeleteFunc(slices.Clone(w.Files), func(f wasFile) bool { return !f.newTLS() || !e.exists(f.Path) })
	if len(files) == 0 {
		return nil
	}
	st, err := e.confState(ctx)
	if err != nil {
		return err
	}
	if st.Unfinished {
		return errUnfinished
	}
	var errs []error
	for _, f := range files {
		if !slices.Contains(st.Files, f.Path) {
			errs = append(errs, e.remove(e.path(f.Path)))
		}
	}
	e.syncDirs(files)
	return filesError(errs)
}

func filesError(errs []error) error {
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("%w: %w", errFiles, err)
	}
	return nil
}

var errFiles = errors.New("earlier files could not be put back")

// errUnfinished is a commit that osbc-apply may have made, and that is not recorded. The signalling service may have its profile, and starts with the files that this one names: they
// stay, and so does the journal, until the management service has put the recorded configuration in force again. It does that by itself while it runs.
var errUnfinished = errors.New("an earlier commit did not come to its end: the management service puts the configuration in force again, which takes a minute or two. Then try again. show status says how far it is")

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
// configuration, then the certificates that only the change had, then the settings of the web interface. When the configuration does not go back, the certificates of the change
// return. It gives the settings that hold then. What fails leaves the journal, and the timer tries again.
func (j *job) takeBack(ctx context.Context, w journal) (conf string, was fate, err error) {
	if !w.Undo {
		w.Undo = true
		if err := j.keepJournal(w); err != nil { // a full disk must not keep the change in force
			j.say("%v", err)
		}
	}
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
	// with the phrase for a ringing 911 call, a commit that did not come to its end is put right now: the management service would wait for the call
	if err == nil && st.Unfinished && j.cut {
		if err = j.goBack(ctx, st, "back"); err == nil {
			st, err = j.confState(ctx)
		}
	}
	was = w.fate(st)
	if err == nil && was != another {
		if err = j.tlsBack(w); err != nil {
			files, err = errors.Join(files, err), errFiles
		}
	}
	switch {
	case err != nil:
	case st.Unfinished:
		if err = errUnfinished; !w.Loaded && slices.ContainsFunc(w.Files, wasFile.tls) {
			w.Loaded = true // the certificates of the change may be in use
			if kerr := j.keepJournal(w); kerr != nil {
				j.say("%v", kerr)
			}
		}
	case was == waiting:
		err = j.goBack(ctx, st, "back")
	case was == stays && w.Version != st.Version:
		err = j.goBack(ctx, st, "rollback", "-version", strconv.Itoa(w.Version))
	case w.Loaded || was == gone && slices.ContainsFunc(w.Files, wasFile.tls):
		if j.useTLS(ctx) != nil {
			j.pause(ctx, helperWait)
			if j.useTLS(ctx) != nil {
				j.say("The signalling service did not read the earlier certificates again. When it uses the ones of the change, service restart signalling ends that; the calls that are up go on.")
			}
		}
	}
	if err != nil && !errors.Is(err, errFiles) && !errors.Is(err, errUnfinished) { // the command may have done its work and failed after it
		if now, serr := j.confState(ctx); serr == nil && (was == waiting || was == stays) && now.Version != st.Version && !now.Pending {
			err = nil
		} else {
			err = fmt.Errorf("the configuration could not be taken back to version %d", w.Version)
		}
	}
	if w.Version != 0 {
		if now, serr := j.confState(ctx); serr == nil && now.Version != w.Version {
			if c, ferr := follow(conf, now, listenHost(w.Conf)); ferr == nil {
				conf = c
			}
		}
	}
	if err == nil {
		if err = j.tlsDone(w); err == nil {
			err = j.newTLSBack(ctx, w)
		}
	} else {
		files = errors.Join(files, j.changeStays(ctx, w))
	}
	err = errors.Join(files, err, j.putAPIConf(conf))
	switch {
	case err != nil:
	case w.Prior != nil:
		err = j.leftAgain(ctx, *w.Prior)
	default:
		err = j.forget()
	}
	return conf, was, err
}

// changeStays gives a configuration that did not go back its certificates again. A try may have stopped the signalling service with the earlier ones: then it is started.
func (j *job) changeStays(ctx context.Context, w journal) error {
	if !slices.ContainsFunc(w.Files, func(f wasFile) bool { return f.tls() && there(j.chg(f.Path)) }) {
		return nil
	}
	st, err := j.confState(ctx)
	if err != nil {
		return err
	}
	if f := w.fate(st); f != waiting && f != stays {
		return nil
	}
	if err := j.tlsForth(w); err != nil {
		return err
	}
	if state, _ := j.signalling(ctx); state != "" {
		_ = j.useTLS(ctx) // it has said why
	}
	return nil
}

// helperWait is more than the helper of the configuration wants between two of them: one may have been made just now.
const helperWait = 11 * time.Second

// goBack takes the configuration back. When that is refused and nothing has changed, it is tried once more after the wait of the helper.
func (j *job) goBack(ctx context.Context, before confState, args ...string) error {
	args = append([]string{"config"}, args...)
	err := j.asService(ctx, "", commitLimit, "osbc-api", args...)
	if err == nil {
		return nil
	}
	if now, serr := j.confState(ctx); serr != nil || now.Version != before.Version || now.Pending != before.Pending {
		return err
	}
	j.pause(ctx, helperWait)
	return j.asService(ctx, "", commitLimit, "osbc-api", args...)
}

const sipUnit = "kamailio.service"

// useTLS has the signalling service use the certificates that are in place. One that runs reads them again. One that does not run cannot, and a certificate may be why: then they are
// checked, and it is started, because there is no call that a start could end. The error says that the files are no good, and that the service has not taken them.
func (j *job) useTLS(ctx context.Context) error {
	state, enabled := j.signalling(ctx)
	if state == "" {
		return j.asService(ctx, "", commitLimit, "osbc-api", "config", "load-tls")
	}
	if err := j.pairs(); err != nil {
		j.say("%s", console.CleanLine(err.Error(), 300))
		return err
	}
	if state != "failed" && state != "activating" && (!enabled || j.stoppedOnPurpose()) {
		j.say("The signalling service is stopped. It reads the certificates when it is started.")
		return nil
	}
	_ = j.Run(ctx, Proc{Prog: "systemctl", Args: []string{"reset-failed", sipUnit}, Out: io.Discard, Limit: time.Minute})
	if err := j.Run(ctx, Proc{Prog: "systemctl", Args: []string{"start", sipUnit}, Out: j.out, Limit: 5 * time.Minute}); err != nil {
		j.say("THE SIGNALLING SERVICE DOES NOT RUN. It did not run before either, and does not start with the certificates that are in place now: show logs signalling says why.")
		return nil //nolint:nilerr // the certificates are a pair: something else is wrong, and the files stay
	}
	j.say("The signalling service did not run. It was started with the certificates that are in place now.")
	return nil
}

// signalling gives the state of the signalling service when it does not run ("": it runs).
func (j *job) signalling(ctx context.Context) (state string, enabled bool) {
	out, _ := j.output(ctx, "systemctl", "show", "--property=ActiveState,UnitFileState", sipUnit)
	u := map[string]string{}
	for l := range strings.Lines(out) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		u[k] = v
	}
	if state = u["ActiveState"]; !slices.Contains([]string{"failed", "activating", "inactive", "deactivating"}, state) {
		return "", true
	}
	return state, u["UnitFileState"] == "enabled"
}

// pairs says whether the certificates in place fit the configuration of the signalling service.
func (j *job) pairs() error {
	profile, err := j.readFile(render.TLSConfigPath, 4<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return tlspair.CheckProfile(j.Root, string(profile), func(err error) { j.say("%s", console.CleanLine(err.Error(), 300)) })
}

// stoppedOnPurpose says that this node may have to stay without calls: it is quiesced, or it is in a pair and not known to be the active node.
func (j *job) stoppedOnPurpose() bool {
	if rec, err := maint.ReadRecord(j.path(filepath.Join(maint.DefaultStateDir, maint.RecordFile))); err == nil && rec.Code != 0 || err != nil && !errors.Is(err, os.ErrNotExist) {
		return true
	}
	st, pair, err := j.haNode()
	return pair && (err != nil || st.Role != "active")
}

func (e *Env) pause(ctx context.Context, d time.Duration) {
	if e.pauseFor != nil {
		d = *e.pauseFor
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
	if f := w.fate(st); w.Made != 0 && (f == stays && !w.Undo || f == another) {
		if w.Undo { // it was cut off, or somebody made another configuration
			if err := j.newTLSBack(ctx, w); err != nil {
				return err
			}
		}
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
		return j.confirmed(ctx, w)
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

// notEnded goes with a command that does not touch what is left of the change.
const notEnded = "An earlier change could not be taken back: show status says what is not as before. This command runs all the same."

// ready ends what an earlier change left, before anything new is changed. While one waits for its confirmation nothing else is changed: it would be lost with it. After one that
// could not be taken back the action says what it does: see its fields apart, upgrades and repairs. left is that change for one that repairs.
func (j *job) ready(ctx context.Context, act action) (left *journal, err error) {
	if act.lock != lockChange || act.during {
		return nil, nil
	}
	w, there, err := j.journal()
	if !there {
		return nil, nil
	}
	if act.apart && err != nil || (act.apart || act.upgrades) && err == nil && w.GaveUp {
		j.say(notEnded)
		return nil, nil //nolint:nilerr // the damage is told by the alarm and by show status
	}
	if err != nil && act.upgrades {
		return nil, j.upgradeDamaged(ctx)
	}
	if err != nil {
		return nil, err
	}
	if w.Made != 0 && !w.Undo && w.Boot == j.bootID() {
		st, err := j.confState(ctx)
		if err != nil {
			return nil, err
		}
		if w.fate(st) == waiting {
			return nil, fmt.Errorf("a change waits for config confirm until %s: nothing was changed. Confirm it from a new login, or take it back with network revert, first", w.Deadline.UTC().Format("15:04 UTC"))
		}
	}
	j.say("An earlier change has not come to its end: that is done first.")
	err = j.end(ctx, w)
	if _, there, _ := j.journal(); err == nil || !there {
		return nil, nil
	}
	switch {
	case act.apart:
		j.say(notEnded)
		return nil, nil
	case act.upgrades:
		return nil, errors.Join(errors.New("an earlier change is not taken back yet: nothing was changed. The SBC tries it for about half an hour, and then this command runs all the same. See show status"), err)
	case len(j.filesLeft(w, false)) != 0 || !act.repairs:
		return nil, errors.Join(errors.New("an earlier change could not be taken back: nothing was changed. See show status"), err)
	}
	j.say("%v", err)
	if w, there, err = j.journal(); !there || err != nil {
		return nil, err
	}
	return &w, nil
}

// upgradeDamaged says whether an upgrade may start with a damaged journal: when no configuration waits and none is unfinished. When that does not come, or nobody can say, it may
// all the same once the alarm has been up for half an hour: the release that is there does not repair it, and the other one may.
func (j *job) upgradeDamaged(ctx context.Context) error {
	st, err := j.confState(ctx)
	if err != nil || st.Pending || st.Unfinished {
		fi, serr := os.Lstat(j.path(spool.StuckFile))
		if serr != nil {
			return errNotAtRest
		}
		if age := j.Now().Sub(fi.ModTime()); age >= 0 && age < 30*time.Minute { // less than nothing: the clock was put back
			return errNotAtRest
		}
	}
	j.say("The journal of an earlier change is damaged. It is better to try network revert first, which puts the earlier files back. This command runs all the same.")
	return nil
}

var errNotAtRest = errors.New("the journal of an earlier change is damaged, and a configuration waits, is not finished or cannot be read: nothing was changed. Use network revert first. When that does not help, this command runs half an hour after the alarm config.takeback.failed was raised")

// leftAgain puts the journal of an earlier change back when the new one repaired nothing.
func (j *job) leftAgain(ctx context.Context, w journal) error {
	if st, err := j.confState(ctx); err == nil && w.fate(st) != waiting && w.fate(st) != stays {
		w.Made = st.Version // the new change was made and taken back, so what is in force is still the earlier one
	}
	return j.giveUp(ctx, &w)
}

// filesLeft are the files that are still the ones of the change. Those of the signalling service count when the configuration has gone back: before that they have to be there.
func (e *Env) filesLeft(w journal, confBack bool) (l []string) {
	for _, f := range w.Files {
		p, was := e.path(f.Path), e.was(f.Path)
		left := there(was)
		switch {
		case f.tls() && !confBack:
			left = false
		case f.New:
			left = there(p)
		case f.tls():
			left = left && !sameFile(p, was)
		}
		if left {
			l = append(l, f.Path)
		}
	}
	return l
}

// giveUp raises the alarm: nobody reads the journal of the system, so the text has all an operator needs.
func (e *Env) giveUp(ctx context.Context, w *journal) error {
	advice, conf, back := "", "", true
	if w.Version != 0 {
		st, err := e.confState(ctx)
		f := w.fate(st)
		switch {
		case err != nil:
			conf, back = "Which configuration is in force cannot be read.", false
		case st.Unfinished:
			conf, back = "NOT BACK: a commit did not come to its end, so the signalling service may still have the configuration of the change. The management service puts the recorded one in force again, when it can: show logs api.", false
		case f == waiting || f == stays:
			conf, back = fmt.Sprintf("NOT BACK: the configuration of the change, version %d, is still in force.", st.Version), false
			if slices.ContainsFunc(w.Files, wasFile.tls) {
				conf = fmt.Sprintf("NOT BACK: the configuration of the change, version %d, and its certificates are still in force.", st.Version)
			}
			advice = "Another configuration ends this too."
		default:
			conf = "The configuration is the earlier one."
		}
	}
	l := []string{"A change made in the console could not be taken back as a whole."}
	files := e.filesLeft(*w, back)
	w.GaveUp, w.Undo = true, true
	w.Back = w.Back || len(files) < len(w.Files)
	w.Loaded = w.Loaded || slices.ContainsFunc(w.Files, wasFile.tls)
	w.Files = slices.DeleteFunc(slices.Clone(w.Files), func(f wasFile) bool { return !slices.Contains(files, f.Path) && (back || !f.tls()) })
	switch {
	case len(files) != 0:
		names := files[:min(3, len(files))]
		more := ""
		if n := len(files) - len(names); n > 0 {
			more = fmt.Sprintf(" and %d more", n)
		}
		l = append(l, "NOT BACK: the files "+strings.Join(names, ", ")+more+".")
	case w.Back:
		if back || !slices.ContainsFunc(w.Files, wasFile.tls) {
			l = append(l, "Its files are the earlier ones again.")
		} else {
			l = append(l, "Its other files are the earlier ones again.")
		}
	}
	if conf != "" {
		l = append(l, conf)
	}
	if len(files) == 0 && back {
		l = append(l, "NOT BACK: the settings of the web interface.")
	}
	l = append(l, "The console tries again each hour.", "Use network revert to try it now: it says why, when it does not succeed.")
	if advice != "" {
		l = append(l, advice)
	}
	return errors.Join(e.tellStuck(l...), e.keepJournal(*w))
}

func (e *Env) tellStuck(l ...string) error {
	return e.writeFile(spool.StuckFile, []byte(strings.Join(l, "\n")+"\n"), 0o644, "")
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
	w, there, err := e.journal()
	if !there {
		return stop()
	}
	if err != nil {
		if e.exists(spool.StuckFile) {
			return nil
		}
		return e.tellStuck("The journal of a change made in the console is damaged, so nobody knows how far the change came.", "Nothing was touched, and the console makes no other change.",
			"Use network revert: it puts the earlier files back, and takes back a configuration that waits.", "Then look at config versions. When it does not succeed, an upgrade is possible.")
	}
	again := w.Again
	if w.GaveUp && freeze.FileThere(e.path(freeze.File)) { // the files stay with the configuration in force, which the upgrade checks and starts
		return nil
	}
	if w.Undo {
		if st, err := e.confState(ctx); err == nil && w.Version != 0 && w.fate(st) == another { // somebody made another configuration: nothing is stopped for this end
			again = time.Time{}
		}
	}
	if e.Now().Before(again) && again.Sub(e.Now()) < 2*time.Hour { // a clock that was put back does not hold it up
		return nil
	}
	j := &job{Env: e, out: out, who: who{plain: AdminUser}}
	if w.Made != 0 && !w.Undo && w.Boot == e.bootID() && e.Now().Before(w.Deadline) {
		st, err := e.confState(ctx)
		if err != nil {
			return err
		}
		if w.fate(st) == waiting {
			return nil
		}
	}
	if err := j.end(ctx, w); err != nil {
		var left bool
		tries := w.Tries + 1
		if w, left, _ = e.journal(); !left {
			return errors.Join(err, stop())
		}
		w.Tries = tries
		w.Again = e.Now().Add(time.Minute << min(tries, maxTries))
		if tries >= maxTries {
			w.Again = e.Now().Add(time.Hour)
			return errors.Join(err, e.giveUp(ctx, &w))
		}
		return errors.Join(err, e.keepJournal(w))
	}
	return stop()
}

// WaitsBoot puts the files of a change back that a restart of the machine cut off, before the services read them. The timer does the rest once they run. Without a journal it removes
// what a cut left behind one that had ended.
func (e *Env) WaitsBoot(ctx context.Context) error {
	free, err := e.lock(lockChange)
	if err != nil {
		return err
	}
	defer free()
	w, there, err := e.journal()
	if !there {
		e.sweep(nil)
		return nil
	}
	if err != nil || w.Boot == e.bootID() {
		return nil //nolint:nilerr // the timer tells it
	}
	var st confState
	var serr error
	if w.Version != 0 {
		st, serr = e.confState(ctx)
	}
	f := w.fate(st)
	if w.Made != 0 && !w.Undo {
		if serr != nil {
			return serr
		}
		if f == stays || f == another {
			return nil
		}
	}
	err = errors.Join(e.filesBack(w), serr)
	switch {
	case serr != nil: // which certificates the configuration needs is not known
	case f == waiting || f == stays:
		err = errors.Join(err, e.tlsForth(w))
	case f == another: // it went back, or somebody made it with the certificates that are in place
		err = errors.Join(err, e.tlsDone(w))
	default:
		if terr := e.tlsBack(w); terr != nil {
			return errors.Join(err, terr)
		}
		err = errors.Join(err, e.tlsDone(w))
	}
	return err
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
	w, there, err := j.journal()
	if err != nil {
		return err
	}
	if !there || w.Made == 0 {
		return none
	}
	st, err := j.confState(ctx)
	if err != nil {
		return err
	}
	if w.Undo && w.fate(st) != another {
		return errors.New("this change is being taken back, so it cannot be confirmed any more: show status says how far that is")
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
		err = errors.Join(err, j.confirmed(ctx, w))
	}
	return j.startAgain(ctx, conf, err)
}

// networkRevert takes back the change that waits. With none in the store it is the one the host itself keeps, for a system whose management service does not run.
func networkRevert(ctx context.Context, j *job) error {
	w, there, bad := j.journal()
	if bad != nil {
		return j.salvage(ctx)
	}
	st, err := j.confState(ctx)
	if err != nil {
		return j.run(ctx, "osbc-apply", "hostnet-revert")
	}
	if there {
		f := w.fate(st)
		mine := w.Made == 0 || f == waiting || w.Undo && f == stays
		if err := j.end(ctx, w); err != nil || mine {
			return err
		}
	}
	// a change that did not come to its end is put right here too: it may wait for a ringing 911 call, and only the phrase of this command ends that wait
	if !st.Pending && !st.Unfinished {
		return j.run(ctx, "osbc-apply", "hostnet-revert")
	}
	conf, err := j.whileStopped(ctx, "back")
	return j.startAgain(ctx, conf, err)
}

// salvage ends a change whose journal is damaged. The earlier files are beside the ones of the change; which files are new, and whether a configuration that nobody has to confirm
// belongs to the change, only the operator can say.
func (j *job) salvage(ctx context.Context) error {
	b, err := j.readFile(apiConf, 64<<10)
	if err != nil {
		return err
	}
	conf := string(b)
	if err := j.stopAPI(ctx, j.out); err != nil {
		return err
	}
	if st, err := j.confState(ctx); err == nil && st.Unfinished { // it ends while the management service runs
		return j.startAgain(ctx, conf, errUnfinished)
	}
	var w journal // of the files that have an earlier one
	for _, p := range j.restsIn() {
		if name, is := strings.CutPrefix(filepath.Base(p), ".was-"); is {
			rel, err := filepath.Rel(j.Root, filepath.Join(filepath.Dir(p), name))
			if err != nil {
				return err
			}
			w.Files = append(w.Files, wasFile{Path: "/" + rel})
		}
	}
	errs := []error{j.filesBack(w), j.tlsBack(w)}
	st, err := j.confState(ctx)
	switch {
	case err != nil:
		errs = append(errs, err)
	case errors.Join(errs...) != nil:
	case st.Pending:
		if err := j.goBack(ctx, st, "back"); err != nil {
			errs = append(errs, err)
			if now, serr := j.confState(ctx); serr == nil && now.Version == st.Version {
				errs = append(errs, j.tlsForth(w))
			}
		}
	case slices.ContainsFunc(w.Files, wasFile.tls):
		if j.pairs() != nil { // the configuration in force is the one of the change
			errs = append(errs, j.tlsForth(w))
			j.say("The certificates of the change stay, because the configuration in force does not work with the earlier ones.")
		} else if j.useTLS(ctx) != nil {
			j.pause(ctx, helperWait)
			if j.useTLS(ctx) != nil {
				j.say("The signalling service did not read the earlier certificates again. When it uses the ones of the change, service restart signalling ends that; the calls that are up go on.")
			}
		}
	}
	if st, err := j.confState(ctx); err == nil {
		if c, ferr := follow(conf, st, ""); ferr == nil && c != conf && j.putAPIConf(c) == nil {
			conf = c
		}
	}
	err = errors.Join(errs...)
	if err == nil {
		if err = os.RemoveAll(j.path(waitFile)); err == nil { // whatever it is: its journal says nothing
			err = j.forget()
		}
	}
	if err == nil {
		j.say("The earlier files are back. Files that were not there before the change are still there. Look at config versions: when the configuration of the change is in force, config rollback takes it back.")
	}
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
	before, err := j.confState(ctx)
	if err == nil && how == "back" {
		err = j.goBack(ctx, before, how)
	} else {
		err = j.asService(ctx, "", commitLimit, "osbc-api", "config", how)
	}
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
