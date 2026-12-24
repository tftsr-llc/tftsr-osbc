// SPDX-License-Identifier: AGPL-3.0-only

// Package collect makes a support bundle (docs/SUPPORT-BUNDLE.md): it reads the state, the logs and the records of this node, takes secrets out of everything, and
// seals it. It runs as root, in a service of its own with the lowest priority, and changes nothing on the node but its own folder.
package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/support"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

const (
	// timeLimit is for the whole bundle, commandLimit for one program: a program that hangs costs its own file only.
	timeLimit    = 10 * time.Minute
	commandLimit = 3 * time.Minute
	// startFree must be free on the disk to begin, stopFree is where the collecting ends: the disk is the one the call records and the journal are on.
	startFree = 1 << 30
	stopFree  = 512 << 20
	// endRoom is kept of the size of a bundle for its end: the list of contents.
	endRoom = 2 << 20

	tmpBundle = ".tmp-bundle"
	lockFile  = ".lock"
)

// Tracer is what is asked for the traced calls.
type Tracer interface {
	State(ctx context.Context) (trace.State, error)
	Call(ctx context.Context, id string) (trace.Call, error)
}

// Env is what the collector uses of the host, so that a test can stand in for it.
type Env struct {
	Root    string // "/" on an SBC
	Owner   int    // the user of the management service, whose requests are taken beside root's
	Version string // of the product
	Key     support.PublicKey
	Now     func() time.Time
	// Run runs one of the programs of this package and writes what it prints to w.
	Run   func(ctx context.Context, w io.Writer, program string, args ...string) error
	Trace Tracer
	// TimeService is the address where the time service (chronyd) answers what it is asked about its state.
	TimeService string
	Free        func(dir string) (uint64, error)
	Logf        func(format string, a ...any)
}

// Said is what a program said on its way: Err is nil when it ended well all the same (journalctl passes over a damaged file, says so, and ends well).
type Said struct {
	Err  error
	Text string
}

func (s *Said) Error() string {
	if s.Err == nil {
		return s.Text
	}
	return s.Err.Error() + ": " + s.Text
}

func (s *Said) Unwrap() error { return s.Err }

// ErrNoRequest says that there was nothing to do.
var ErrNoRequest = errors.New("support: no request is waiting")

// lock is held while the state folder is written. It goes with the process.
func lock(state string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(state, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // a folder of root's
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor
		_ = f.Close()
		return nil, support.ErrBusy
	}
	return f, nil
}

func ownedBy(fi os.FileInfo, uids ...int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	for _, u := range uids {
		if ok && int(st.Uid) == u {
			return true
		}
	}
	return false
}

// take takes a file out of the spool: it is read once, and is gone.
func take(root *os.Root, name string, max int64, owners ...int) ([]byte, error) {
	id, err := support.NewID()
	if err != nil {
		return nil, err
	}
	taken := ".taken-" + id
	if err := root.Rename(name, taken); err != nil {
		return nil, err
	}
	defer func() { _ = root.Remove(taken) }()
	fi, err := root.Lstat(taken)
	if err != nil || !fi.Mode().IsRegular() || !ownedBy(fi, owners...) || fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("support: %s is not a file of the management service", name)
	}
	return support.ReadFile(root, taken, max)
}

// Handle takes the request that waits in the spool and carries it out. What came of it is in the status in the folder state; the error is for a request that was not
// acted on.
func Handle(ctx context.Context, spool, state string, env Env) error {
	l, err := lock(state)
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	in, err := os.OpenRoot(spool)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	b, err := take(in, support.RequestFile, support.MaxRequest, 0, env.Owner)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNoRequest
	}
	if err != nil {
		return err
	}
	req, err := support.ParseRequest(b, env.Now().Add(time.Minute))
	if err != nil {
		return err
	}
	out, err := os.OpenRoot(state)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	sweep(out, time.Time{})
	sweep(in, env.Now().Add(-leftover))
	old := before(state, env.Now())
	if req.Action == support.ActionDelete {
		if err := out.Remove(support.BundleFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		env.Logf("%s deleted the support bundle", req.By)
		return writeStatus(out, support.Status{State: support.StateNone, Ends: old.Ends})
	}
	metrics, err := take(in, support.MetricsFile(req.ID), support.MaxMetrics, 0, env.Owner)
	if err != nil {
		metrics = nil
	}
	return build(ctx, out, state, old, req, metrics, env)
}

// before is what was said last. One that was being made when the SBC lost its power has failed.
func before(state string, now time.Time) support.Status {
	st, err := support.ReadStatus(state)
	if err != nil {
		return support.Status{State: support.StateNone}
	}
	if st.State == support.StateRunning {
		st.State, st.Detail, st.Part, st.Ended = support.StateFailed, support.Interrupted, "", now.UTC()
		st.End()
	}
	return st
}

func writeStatus(out *os.Root, st support.Status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return support.WriteFile(out, support.StatusFile, b)
}

func build(ctx context.Context, out *os.Root, state string, old support.Status, req support.Request, metrics []byte, env Env) error {
	started := env.Now().UTC()
	st := support.Status{State: support.StateRunning, ID: req.ID, By: req.By, From: req.From.UTC(), To: req.To.UTC(), CallID: req.CallID, Started: started, KeyID: env.Key.ID, TestKey: env.Key.Test(), Ends: old.Ends}
	begun := false
	fail := func(err error) error {
		_ = out.Remove(tmpBundle)
		st.State, st.Detail, st.Part, st.Ended = support.StateFailed, err.Error(), "", env.Now().UTC()
		st.End()
		env.Logf("the support bundle that %s asked for was not made: %v", req.By, err)
		if !begun && old.State == support.StateDone { // the one that is there stays, and its status says beside it what became of this one
			old.Ends = st.Ends
			return writeStatus(out, old)
		}
		return writeStatus(out, st)
	}
	var room uint64 // what the old one will leave
	if fi, err := out.Lstat(support.BundleFile); err == nil {
		room = uint64(max(fi.Size(), 0)) //nolint:gosec // it is not negative
	}
	if free, err := env.Free(state); err != nil || free+room < startFree {
		return fail(errors.New("there is less than 1 GB free on the disk"))
	}
	f, err := out.OpenFile(tmpBundle, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return fail(errors.New("the file cannot be made"))
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	size := &counter{w: io.MultiWriter(f, sum)}
	seal, err := support.Seal(size, env.Key, env.Version, started)
	if err != nil {
		return fail(err)
	}
	// Nothing stands in the way any more: the old one goes now, so that never two are on the disk.
	begun = true
	if err := writeStatus(out, st); err != nil {
		return err
	}
	if err := out.Remove(support.BundleFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(errors.New("the bundle before it cannot be deleted"))
	}
	ctx, cancel := context.WithTimeout(ctx, timeLimit)
	defer cancel()
	r := &run{Env: env, ctx: ctx, req: req, metrics: metrics, archive: support.NewArchive(seal), size: size, dir: state, progress: func(part string) {
		st.Part = part
		_ = writeStatus(out, st)
	}}
	err = r.all()
	if err == nil {
		err = r.archive.Close()
	}
	if err == nil {
		err = seal.Close()
	}
	if err == nil {
		err = f.Chmod(0o640)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = out.Rename(tmpBundle, support.BundleFile)
	}
	if err != nil {
		return fail(fmt.Errorf("the file could not be written: %w", err))
	}
	st.State, st.Part, st.Ended = support.StateDone, "", env.Now().UTC()
	st.Expires, st.Name, st.Size, st.SHA256, st.Parts = st.Ended.Add(support.Keep), support.FileName(started, req.ID), size.n, hex.EncodeToString(sum.Sum(nil)), r.reports
	st.End()
	env.Logf("%s made a support bundle: %d bytes, SHA-256 %s", req.By, st.Size, st.SHA256)
	return writeStatus(out, st)
}

// leftover is how old a file in the spool is that nobody writes any more.
const leftover = 10 * time.Minute

// sweep deletes what a crash left in a folder: the files that were being written or taken, and the numbers of the charts with no request. In the folder that the
// management service writes too, only what is older than before.
func sweep(root *os.Root, before time.Time) {
	d, err := root.Open(".")
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	ents, _ := d.ReadDir(-1)
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, ".tmp-") && !strings.HasPrefix(n, ".taken-") && !support.IsMetricsFile(n) {
			continue
		}
		if fi, err := root.Lstat(n); err == nil && fi.Mode().IsRegular() && (before.IsZero() || fi.ModTime().Before(before)) {
			_ = root.Remove(n)
		}
	}
}

// Clean deletes a bundle whose time is over and what a crash left, and says of one that was not finished (a restart, a loss of power) that it failed.
func Clean(spool, state string, env Env) error {
	l, err := lock(state)
	if errors.Is(err, support.ErrBusy) {
		return nil // one is being made
	}
	if err != nil {
		return err
	}
	defer func() { _ = l.Close() }()
	out, err := os.OpenRoot(state)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	sweep(out, time.Time{})
	if in, err := os.OpenRoot(spool); err == nil {
		sweep(in, env.Now().Add(-leftover))
		_ = in.Close()
	}
	st, err := support.ReadStatus(state)
	switch {
	case err == nil && st.State == support.StateRunning:
		st = before(state, env.Now())
	case err == nil && st.State == support.StateDone && env.Now().Before(st.Expires) && st.Expires.Before(env.Now().Add(support.Keep+time.Minute)): // (a clock that was wrong does not keep it for ever)
		return nil
	case err == nil && st.State != support.StateDone:
		return nil
	default:
		st = support.Status{State: support.StateNone, Ends: st.Ends}
	}
	if err := out.Remove(support.BundleFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeStatus(out, st)
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// run is the making of one bundle.
type run struct {
	Env
	ctx      context.Context //nolint:containedctx // it lives as long as the bundle is made
	req      support.Request
	metrics  []byte
	archive  *support.Archive
	size     *counter
	dir      string
	progress func(part string)

	known    support.Secrets
	unread   []string // the places of secrets that could not be read
	reports  []support.PartReport
	cur      *support.PartReport
	damaged  string    // what was said last of a journal that cannot be read in full
	left     int64     // bytes the part may still have
	held     int64     // bytes that are ready in memory and will be written whatever happens
	over     string    // why the bundle takes no more
	nextFree int64     // the free disk is looked at again when the file has this size,
	lastFree time.Time // and a second after the last time
}

// collectors has the function of each part of support.Contents.
var collectors = map[string]func(*run){
	"request": (*run).request, "node": (*run).node, "services": (*run).services, "system": (*run).system, "alarms": (*run).alarms, "status": (*run).status, "console": (*run).console, "license": (*run).license,
	"features": (*run).features, "config": (*run).config, "network": (*run).network, "certificates": (*run).certificates, "upgrades": (*run).upgrades, "trace": (*run).trace,
	"calls": (*run).calls, "audit": (*run).audit, "metrics": (*run).charts, "journal": (*run).journal,
}

// structured are the parts that this product writes field by field. The others hold what a program wrote in its own words, and are left out when not every secret of
// this node is known to look for.
var structured = map[string]bool{"request": true, "node": true, "system": true, "license": true, "config": true, "certificates": true, "metrics": true}

// contents is the last file of a bundle.
type contents struct {
	Product  string               `json:"product"`
	Host     string               `json:"host"`
	Made     time.Time            `json:"made"`
	Request  support.Request      `json:"request"`
	Parts    []support.PartReport `json:"parts"`
	NeverIn  []string             `json:"never_in"`
	Secrets  int                  `json:"values_looked_for"`
	TooShort int                  `json:"values_too_ordinary_to_look_for,omitempty"`
}

func (r *run) all() error {
	r.readSecrets()
	for _, p := range support.Contents() {
		r.reports = append(r.reports, support.PartReport{ID: p.ID})
		r.cur, r.left = &r.reports[len(r.reports)-1], p.MaxBytes
		r.progress(p.ID)
		if p.ID == "journal" { // the last part and the one that tells most: a secret can have been changed since the beginning
			r.readSecrets()
		}
		switch {
		case r.stopped():
			r.note("left out: %s", r.over)
		case len(r.unread) > 0 && !structured[p.ID]:
			r.note("left out: a file with secrets could not be read, so that they could not be looked for here (%s)", strings.Join(r.unread, ", "))
		default:
			collectors[p.ID](r)
		}
	}
	if len(r.unread) > 0 {
		r.withoutTexts()
	}
	if r.known.Weak > 0 { // said of a part that is always there; the last count, because the secrets are read twice
		r.cur = &r.reports[0]
		r.note("%d secrets of this SBC are too short or too ordinary to look for everywhere: in the bundle they are cut only where a name says that a secret follows", r.known.Weak)
	}
	host, _ := r.read("/proc/sys/kernel/hostname", 1<<10)
	c := contents{Product: r.Version, Host: strings.TrimSpace(string(host)), Made: r.Now().UTC(), Request: r.req, Parts: r.reports, NeverIn: support.NeverIn(), Secrets: r.known.Len(), TooShort: r.known.Weak}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if b, _, err = support.ScrubJSON(&r.known, b); err != nil {
		return err
	}
	w, err := r.archive.Create("contents.json")
	if err != nil {
		return err
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	return w.Close()
}

// stopped says that nothing more is taken, and why.
func (r *run) stopped() bool {
	if r.over != "" {
		return true
	}
	if r.ctx.Err() != nil {
		r.over = "the time for a bundle is over"
	} else if r.size.n+r.held > support.MaxBundle-endRoom {
		r.over = "the bundle is as large as it may be"
	} else if past := r.Now().Sub(r.lastFree); r.size.n+r.held >= r.nextFree || past >= time.Second || past < 0 { // others write on this disk too, also while a part takes its time and writes nothing
		r.nextFree, r.lastFree = r.size.n+r.held+4<<20, r.Now()
		if free, err := r.Free(r.dir); err != nil || free < stopFree+uint64(r.held) { //nolint:gosec // it is not negative
			r.over = "the disk of the SBC is nearly full"
		}
	}
	return r.over != ""
}

// note adds to what is said of the part. It holds no secret and is short.
func (r *run) note(format string, a ...any) {
	s := strings.Map(func(c rune) rune {
		if c < ' ' || c == 0x7f {
			return ' '
		}
		return c
	}, strings.ToValidUTF8(support.Scrub(&r.known, fmt.Sprintf(format, a...)), "?"))
	if len(s) > 400 {
		s = strings.ToValidUTF8(s[:400], "?")
	}
	if len(r.cur.Notes) < 20 {
		r.cur.Notes = append(r.cur.Notes, s)
	}
}

var errFull = errors.New("the limit of its size")

// lines takes whole lines (the scrubber writes them so) up to a limit.
type lines struct {
	r    *run
	w    io.Writer
	left int64 // of this file
	n    int   // lines
	err  error // why it took no more: the program that wrote says only that its pipe broke
}

func (l *lines) Write(p []byte) (int, error) {
	if l.err == nil && l.r.stopped() {
		l.err = errors.New(l.r.over)
	}
	if n := int64(len(p)); l.err == nil && (n > l.left || n > l.r.left) {
		l.err = errFull
	}
	if l.err != nil {
		return 0, l.err
	}
	n, err := l.w.Write(p)
	l.left, l.r.left, l.r.cur.Bytes = l.left-int64(n), l.r.left-int64(n), l.r.cur.Bytes+int64(n)
	l.n++
	return n, err
}

// file adds a file to the part. What fill writes goes through the last check for secrets. An error of fill is a note: what it wrote before stays.
func (r *run) file(name string, max int64, fill func(w io.Writer) error) (n int) {
	w, err := r.archive.Create(r.cur.ID + "/" + name)
	if err != nil {
		r.note("%s: %v", name, err)
		return 0
	}
	l := &lines{r: r, w: w, left: max}
	s := support.NewScrubber(l, &r.known)
	s.JSON = strings.HasSuffix(name, ".jsonl")
	err = fill(s)
	if cerr := s.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if l.err != nil {
			err = l.err
		}
		r.note("%s: not whole: %v", name, err)
	}
	if s.KeyLines > 0 {
		r.note("%s: the text of %d lines of private keys was cut", name, s.KeyLines)
	}
	if s.Long > 0 {
		r.note("%s: %d lines were too long and were cut", name, s.Long)
	}
	if cerr := w.Close(); cerr != nil {
		r.note("%s: %v", name, cerr)
	}
	r.cur.Files++
	r.cur.Removed += s.Cut
	return l.n
}

const noLimit = 1 << 62

// value adds a value of this program as a JSON file.
func (r *run) value(name string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		r.note("%s: %v", name, err)
		return
	}
	r.document(name, b)
}

// document adds a JSON document, a value to a line, without its secrets. It stays a document that can be read, and half of one is not given.
func (r *run) document(name string, b []byte) {
	out, s, err := support.ScrubJSON(&r.known, b)
	if err != nil {
		text := strings.TrimSuffix(name, ".json") + ".txt"
		r.note("%s: it is no JSON document, and is here as a text (%s)", name, text)
		r.file(text, noLimit, func(w io.Writer) error { _, err := w.Write(b); return err })
		return
	}
	size := int64(len(out))
	if !r.stopped() && size > r.left {
		r.note("%s: left out: %v", name, errFull)
		return
	}
	if r.over != "" {
		r.note("%s: left out: %s", name, r.over)
		return
	}
	w, err := r.archive.Create(r.cur.ID + "/" + name)
	if err == nil {
		_, err = w.Write(out)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		r.note("%s: %v", name, err)
		return
	}
	r.left, r.cur.Bytes, r.cur.Removed, r.cur.Files = r.left-size, r.cur.Bytes+size, r.cur.Removed+s.Cut, r.cur.Files+1
	if s.KeyLines > 0 {
		r.note("%s: the text of %d lines of private keys was cut", name, s.KeyLines)
	}
}

// copied adds a JSON file of the node when it is there. One that is not there is no fault: not every SBC uses everything.
func (r *run) copied(name, path string, max int64) {
	b, err := r.read(path, max)
	if errors.Is(err, fs.ErrNotExist) {
		r.note("%s: this SBC has none", name)
		return
	}
	if err != nil {
		r.note("%s: %v", name, err)
		return
	}
	r.document(name, b)
}

// command adds what a program prints.
func (r *run) command(name string, max int64, program string, args ...string) int {
	return r.file(name, max, func(w io.Writer) error { return r.runs(w, program, args...) })
}

func (r *run) runs(w io.Writer, program string, args ...string) error {
	ctx, cancel := context.WithTimeout(r.ctx, commandLimit)
	defer cancel()
	return r.Run(ctx, w, program, args...)
}

// path is a file of the host.
func (r *run) path(p string) string { return filepath.Join(r.Root, p) }

// open opens a plain file. The folder may be one that a service writes, so that no link in the place of the file is followed, and no pipe blocks.
func (r *run) open(p string) (*os.File, error) {
	d, err := os.OpenRoot(filepath.Dir(r.path(p)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	f, err := d.OpenFile(filepath.Base(p), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("not a plain file")
	}
	return f, nil
}

func (r *run) read(p string, max int64) ([]byte, error) {
	f, err := r.open(p)
	if err != nil {
		return nil, err
	}
	return readAll(f, max)
}

// readThrough is read for a file that may be a link: a program reads its secret through it.
func (r *run) readThrough(p string, max int64) ([]byte, error) {
	f, err := os.OpenFile(r.path(p), os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // its content is only looked for, and never given
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("not a plain file")
	}
	return readAll(f, max)
}

func readAll(f *os.File, max int64) ([]byte, error) {
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		return nil, errors.New("the file is too large")
	}
	return b, err
}
