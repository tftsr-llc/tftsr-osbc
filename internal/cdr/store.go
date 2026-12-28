// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"bufio"
	"bytes"
	"container/heap"
	"container/list"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The bounds and the defaults of the store (docs/CDR.md, "Retention").
const (
	DefaultFileBytes     = 16 << 20
	DefaultTotalBytes    = 512 << 20
	DefaultRetentionDays = 90
	currentName          = "current.jsonl"
	// oldName is the open file of the records of the other node's past (AdoptOld).
	oldName = "old.jsonl"
	// rememberIDs is how many of the latest identifiers a writer keeps to drop a record that comes twice (a replay after a crash, the other node's copy).
	rememberIDs = 50000
	// maxSlack is how long after its start a call is looked for when the copies of a record are collected. No call is ended by its age (only a BYE or a person ends
	// one), so this is how far apart in time the two ends of one call may be found: a month.
	maxSlack = 31 * 24 * time.Hour
	// maxCall is the longest duration that is told: more than this is taken for two clocks that do not agree.
	maxCall = 10 * 365 * 24 * time.Hour
	// MaxPage is the most records a page holds.
	MaxPage = 200
	// MaxReaders is how many reads of the stores (a page, a record, an export) go on at once in this process: a read can parse every file of the store, so a viewer
	// cannot be let to start as many as it likes.
	MaxReaders = 3
	// MaxHeavy is how many of them are a page or an export (which read the files to the end for a filter that matches little): the others are kept for the lookup of
	// one record, so that a viewer who asks for pages in a loop cannot keep everyone else out.
	MaxHeavy = 2
	// ReadDeadline is the longest a read of the stores takes before it is given up.
	ReadDeadline = 20 * time.Second
)

// ErrBusy says that MaxReaders reads are going on already.
var ErrBusy = errors.New("cdr: the records are being read by other requests, try again in a moment")

// readers holds a place for each read that is going on.
var readers = make(chan struct{}, MaxReaders)

// scans counts the files that were opened to be read (the tests look at it to see that a read does not go over the files again and again).
var scans atomic.Int64

type actorKey struct{}

// WithActor names who a read is for (a login or a source address): one actor has one heavy read at a time.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// ActorOf is the name WithActor gave, or "".
func ActorOf(ctx context.Context) string { a, _ := ctx.Value(actorKey{}).(string); return a }

var (
	heavyMu    sync.Mutex
	heavyN     int
	heavyActor = map[string]bool{}
)

// acquire takes a place for a read, or says it is busy at once; the context it gives ends with the request and at the deadline. release gives the place back.
// A heavy read (a page, an export) takes one of MaxHeavy places and only one for each actor; any read takes one of MaxReaders.
func acquire(ctx context.Context, heavy bool) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	actor := ActorOf(ctx)
	if heavy {
		heavyMu.Lock()
		if heavyN >= MaxHeavy || actor != "" && heavyActor[actor] {
			heavyMu.Unlock()
			return nil, nil, ErrBusy
		}
		heavyN++
		if actor != "" {
			heavyActor[actor] = true
		}
		heavyMu.Unlock()
	}
	freeHeavy := func() {
		if !heavy {
			return
		}
		heavyMu.Lock()
		heavyN--
		if actor != "" {
			delete(heavyActor, actor)
		}
		heavyMu.Unlock()
	}
	select {
	case readers <- struct{}{}:
	default:
		freeHeavy()
		return nil, nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, ReadDeadline)
	return ctx, func() { cancel(); <-readers; freeHeavy() }, nil
}

// Fsync policies.
const (
	FsyncBatch  = "batch"  // once for each call of Append (the service appends what it read from the queue once a second)
	FsyncAlways = "always" // after every record
	FsyncNone   = "none"   // never: the operating system writes when it likes
)

// Options are the settings of a store. A zero value takes the default.
type Options struct {
	Dir           string
	MaxFileBytes  int64
	MaxTotalBytes int64
	RetentionDays int
	Fsync         string
	// ReadOnly opens a store another process writes: nothing is made, repaired, written or removed.
	ReadOnly bool
	Now      func() time.Time
}

// Store is a directory of JSON lines files: the open file (current.jsonl) and closed ones named for the first and the last end time they hold
// (cdr-<first>-<last>.jsonl). Records are appended in the order they come; a file is closed when it is as large as MaxFileBytes or a day old.
type Store struct {
	o  Options
	mu sync.Mutex

	cur      *os.File
	curSize  int64
	curFirst int64 // end time of the first record of the open file
	curLast  int64
	curOpen  time.Time

	ids   map[string]*list.Element // of a held
	order *list.List

	// torn says that a write failed and the file could not be cut back to what it held: it ends in bytes that no record may follow.
	torn bool
	// peerSkipped counts the records of the other node that were not taken (AdoptPeer).
	peerSkipped atomic.Uint64
	// conflicts are the identifiers of the records of the other node that say another call than this node's (compare).
	conflictMu sync.Mutex
	conflicts  map[string]struct{}
	// name is the open file of this store: currentName, or oldName for the one below.
	name string
	// old writes the records of the other node's past beside the others, in the same directory (AdoptOld); nil until there is one.
	old *Store
	// indexes are the identifiers of the files that were looked at last (Lack), the one used last at the end.
	indexes []fileIndex
	// truncate cuts the open file back (a field so that a test can make it fail).
	truncate func(*os.File, int64) error
}

// Open opens (and, unless read only, makes) the store at o.Dir.
func Open(o Options) (*Store, error) { return openNamed(o, currentName) }

func openNamed(o Options, name string) (*Store, error) {
	if o.Dir == "" {
		return nil, errors.New("cdr: the store needs a directory")
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultFileBytes
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = DefaultTotalBytes
	}
	if o.RetentionDays <= 0 {
		o.RetentionDays = DefaultRetentionDays
	}
	switch o.Fsync {
	case "":
		o.Fsync = FsyncBatch
	case FsyncBatch, FsyncAlways, FsyncNone:
	default:
		return nil, errors.New("cdr: fsync is batch, always or none")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &Store{o: o, name: name, ids: map[string]*list.Element{}, order: list.New()}
	if o.ReadOnly {
		return s, nil
	}
	if err := os.MkdirAll(o.Dir, 0o750); err != nil {
		return nil, err
	}
	if err := s.repair(); err != nil {
		return nil, err
	}
	if name == currentName {
		s.remember()
	}
	return s, nil
}

// repair cuts a torn last line off the open file (a write that the power failure cut short).
func (s *Store) repair() error {
	p := filepath.Join(s.o.Dir, s.name)
	f, err := os.OpenFile(p, os.O_RDWR, 0) //nolint:gosec // the store's own file name in its own directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	if size == 0 {
		return nil
	}
	// look back for the last newline, at most MaxLine bytes
	back := int64(MaxLine + 1)
	if back > size {
		back = size
	}
	buf := make([]byte, back)
	if _, err := f.ReadAt(buf, size-back); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if buf[len(buf)-1] == '\n' {
		return nil
	}
	i := bytes.LastIndexByte(buf, '\n')
	keep := size - back + int64(i+1)
	if i < 0 {
		if back < size {
			return errors.New("cdr: the open file ends in a line that is too long to be one")
		}
		keep = 0
	}
	if err := f.Truncate(keep); err != nil {
		return err
	}
	return f.Sync()
}

// remember loads the identifiers of the newest records, so that a record that comes again is dropped.
func (s *Store) remember() {
	files := s.files()
	for i := len(files) - 1; i >= 0 && s.order.Len() < rememberIDs; i-- {
		var ids []held
		_, _ = s.scan(files[i], func(r Record) bool { ids = append(ids, heldOf(r)); return true })
		for _, h := range ids {
			s.note(h)
		}
	}
	if s.order.Len() > rememberIDs {
		s.trim()
	}
}

// held is what is remembered of a record that is in the store.
type held struct {
	id   string
	end  int64
	lost bool // it does not know its end: a record that does is still taken
}

func heldOf(r Record) held { return held{r.ID, r.EndTime.Unix(), endRank(r) == 0} }

func (s *Store) note(h held) {
	if e, ok := s.ids[h.id]; ok {
		if e.Value.(held).lost {
			e.Value = h
		}
		s.order.MoveToFront(e)
		return
	}
	s.ids[h.id] = s.order.PushFront(h)
	s.trim()
}

// has says whether the store needs no more record with this identifier than it holds: r is there, or one that knows its end as well.
func (s *Store) has(r Record) bool {
	e, ok := s.ids[r.ID]
	return ok && (!e.Value.(held).lost || endRank(r) == 0)
}

func (s *Store) trim() {
	for s.order.Len() > rememberIDs {
		e := s.order.Back()
		delete(s.ids, e.Value.(held).id)
		s.order.Remove(e)
	}
}

// Close closes the open file.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		_ = s.cur.Close()
		s.cur = nil
	}
	if s.old != nil {
		s.old.Close()
		s.old = nil
	}
}

type fileInfo struct {
	path     string
	min, max int64 // the end times it holds; both 0 for the open file (not known)
	open     bool
	size     int64
	mod      time.Time
}

func closedName(first, last int64) string { return fmt.Sprintf("cdr-%010d-%010d.jsonl", first, last) }

func parseClosed(name string) (first, last int64, ok bool) {
	if !strings.HasPrefix(name, "cdr-") || !strings.HasSuffix(name, ".jsonl") {
		return 0, 0, false
	}
	a, b, found := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(name, "cdr-"), ".jsonl"), "-")
	if !found {
		return 0, 0, false
	}
	f, err1 := strconv.ParseInt(a, 10, 64)
	l, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || f < 0 || l < f {
		return 0, 0, false
	}
	return f, l, true
}

// files lists the files of the store, oldest first, the open files last.
func (s *Store) files() []fileInfo {
	ents, err := os.ReadDir(s.o.Dir)
	if err != nil {
		return nil
	}
	var out []fileInfo
	var open []fileInfo
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if e.Name() == currentName || e.Name() == oldName {
			open = append(open, fileInfo{path: filepath.Join(s.o.Dir, e.Name()), open: true, size: info.Size(), mod: info.ModTime()})
			continue
		}
		if f, l, ok := parseClosed(e.Name()); ok {
			out = append(out, fileInfo{path: filepath.Join(s.o.Dir, e.Name()), min: f, max: l, size: info.Size(), mod: info.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].max < out[j].max || out[i].max == out[j].max && out[i].path < out[j].path
	})
	// the file of the newest records last
	sort.Slice(open, func(i, j int) bool { return open[i].path > open[j].path })
	return append(out, open...)
}

func (s *Store) diskBytes() int64 {
	var n int64
	for _, f := range s.files() {
		n += f.size
	}
	return n
}

// scan reads the records of one file, in order; fn returns false to stop. It returns how many lines were skipped (not a record). A last line with no newline
// is a write in progress and is not read.
func (s *Store) scan(f fileInfo, fn func(Record) bool) (skipped int, err error) {
	return s.scanWith(func() error { return nil }, f, fn)
}

// scanCtx is scan that stops, with the error of the context, when the context ends. The file is opened without following a link and without waiting for a
// pipe, and is read only when it is a regular file: what was put in its place after the directory was listed is skipped (counted as a line skipped).
func (s *Store) scanCtx(ctx context.Context, f fileInfo, fn func(Record) bool) (skipped int, err error) {
	return s.scanWith(ctx.Err, f, fn)
}

// scanWith is the scan; alive says (nil) whether to go on, and is looked at every 512 lines.
func (s *Store) scanWith(alive func() error, f fileInfo, fn func(Record) bool) (skipped int, err error) {
	scans.Add(1)
	fh, err := os.OpenFile(f.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the store's own file name in its own directory
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil // removed by the retention while we looked
		}
		if errors.Is(err, syscall.ELOOP) {
			return 1, nil // a link where a file was
		}
		return 0, err
	}
	defer func() { _ = fh.Close() }()
	st, err := fh.Stat()
	if err != nil {
		return 0, err
	}
	if !st.Mode().IsRegular() {
		return 1, nil // a pipe or a device where a file was
	}
	br := bufio.NewReaderSize(fh, 64<<10)
	for lines := 0; ; lines++ {
		if lines&0x1ff == 0 {
			if err := alive(); err != nil {
				return skipped, err
			}
		}
		line, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			skipped++
			for errors.Is(err, bufio.ErrBufferFull) { // a line longer than any record: skipped to its end
				_, err = br.ReadSlice('\n')
			}
			if err != nil {
				return skipped, nil
			}
			continue
		case err != nil:
			return skipped, nil // end of file; a last line with no newline is not whole yet
		}
		r, perr := ParseLine(bytes.TrimRight(line, "\n"))
		if perr != nil {
			skipped++
			continue
		}
		if !fn(r) {
			return skipped, nil
		}
	}
}

// Append writes the records that are not in the store already (one that knows the end of a call is written after one that does not), and returns how many it wrote. A failure leaves no half written line: the file is cut back to
// what it held, and none of the records is taken (the caller keeps them and tries again).
func (s *Store) Append(recs []Record) (int, error) {
	if s.o.ReadOnly {
		return 0, errors.New("cdr: the store is read only")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var buf bytes.Buffer
	var wrote []held
	var first, last int64
	seen := map[string]bool{} // true: it is among these, and knows its end
	for _, r := range recs {
		h := heldOf(r)
		if ended, dup := seen[r.ID]; s.has(r) || dup && (ended || h.lost) {
			continue
		}
		line, err := r.Line()
		if err != nil {
			continue // a record that does not fit a line is never written; the parser keeps these out
		}
		seen[r.ID] = !h.lost
		buf.Write(line)
		wrote = append(wrote, h)
		if e := r.EndTime.Unix(); first == 0 || e < first {
			first = e
		}
		if e := r.EndTime.Unix(); e > last {
			last = e
		}
	}
	if len(wrote) == 0 {
		return 0, nil
	}
	if err := s.open(buf.Len()); err != nil {
		return 0, err
	}
	n, err := s.cur.Write(buf.Bytes())
	if err == nil && s.o.Fsync != FsyncNone {
		err = s.cur.Sync()
	}
	if err != nil {
		// cut the file back to what it held, whatever was written, and start again from the file next time; if that cannot be done the file is rotated first
		cut := s.truncate
		if cut == nil {
			cut = func(f *os.File, size int64) error { return f.Truncate(size) }
		}
		if terr := cut(s.cur, s.curSize); terr != nil {
			s.torn = true
		}
		_ = n
		_ = s.cur.Close()
		s.cur = nil
		return 0, err
	}
	s.curSize += int64(buf.Len())
	if s.curFirst == 0 || first < s.curFirst {
		s.curFirst = first
	}
	if last > s.curLast {
		s.curLast = last
	}
	for _, h := range wrote {
		s.note(h)
	}
	return len(wrote), nil
}

// open makes the open file ready for n more bytes: it closes a file that is full or a day old, and prunes.
func (s *Store) open(n int) error {
	if s.torn && s.cur == nil {
		if err := s.rotateFile(); err != nil {
			return err
		}
		s.torn = false
	}
	now := s.o.Now()
	if s.cur != nil && (s.curSize+int64(n) > s.o.MaxFileBytes && s.curSize > 0 || now.Sub(s.curOpen) >= 24*time.Hour && s.curSize > 0) {
		if err := s.closeCurrent(); err != nil {
			return err
		}
	}
	if s.cur == nil {
		p := filepath.Join(s.o.Dir, s.name)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640) //nolint:gosec // group read: the management service reads the store through the service's group (docs/CDR.md)
		if err != nil {
			return err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return err
		}
		s.cur, s.curSize = f, st.Size()
		if s.curSize == 0 {
			s.curFirst, s.curLast, s.curOpen = 0, 0, now
		} else {
			// a file of an earlier run: its range is read once
			s.curFirst, s.curLast, s.curOpen = 0, 0, st.ModTime()
			_, _ = s.scan(fileInfo{path: p}, func(r Record) bool {
				e := r.EndTime.Unix()
				if s.curFirst == 0 || e < s.curFirst {
					s.curFirst = e
				}
				if e > s.curLast {
					s.curLast = e
				}
				return true
			})
			if now.Sub(s.curOpen) >= 24*time.Hour || s.curSize+int64(n) > s.o.MaxFileBytes {
				if err := s.closeCurrent(); err != nil {
					return err
				}
				return s.open(n)
			}
		}
	}
	return nil
}

// closeCurrent syncs and renames the open file to its closed name, and prunes (an old file goes when a new one is made).
func (s *Store) closeCurrent() error {
	if s.cur == nil {
		return nil
	}
	if err := s.cur.Sync(); err != nil && s.o.Fsync != FsyncNone {
		return err
	}
	if err := s.cur.Close(); err != nil {
		s.cur = nil
		return err
	}
	s.cur = nil
	return s.renameCurrent()
}

// rotateFile closes the open file when no handle is open on it (a file of an earlier run, or one whose write failed): its range is read, and it is renamed.
func (s *Store) rotateFile() error {
	st, err := os.Lstat(filepath.Join(s.o.Dir, s.name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("cdr: the open file is not a file")
	}
	s.curSize, s.curFirst, s.curLast = st.Size(), 0, 0
	_, _ = s.scan(fileInfo{path: filepath.Join(s.o.Dir, s.name)}, func(r Record) bool {
		e := r.EndTime.Unix()
		if s.curFirst == 0 || e < s.curFirst {
			s.curFirst = e
		}
		if e > s.curLast {
			s.curLast = e
		}
		return true
	})
	return s.renameCurrent()
}

// renameCurrent gives the open file (no handle on it) its closed name, and prunes.
func (s *Store) renameCurrent() error {
	first, last := s.curFirst, s.curLast
	if first == 0 {
		first, last = s.o.Now().Unix(), s.o.Now().Unix()
	}
	cur := filepath.Join(s.o.Dir, s.name)
	if s.curSize == 0 {
		return nil
	}
	name := filepath.Join(s.o.Dir, closedName(first, last))
	for i := 1; ; i++ { // two files can close in the same second range
		if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
			break
		}
		name = filepath.Join(s.o.Dir, closedName(first, last+int64(i)))
	}
	if err := os.Rename(cur, name); err != nil {
		return err
	}
	s.curSize = 0
	return s.pruneLocked()
}

// Prune removes the closed files that are older than the retention, then the oldest ones until the store is within its cap. The open file is never removed.
func (s *Store) Prune() error {
	if s.o.ReadOnly {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.rotateStale()
	if err == nil && s.old == nil && s.name == currentName {
		if _, serr := os.Lstat(filepath.Join(s.o.Dir, oldName)); serr == nil { // of an earlier run
			s.old, err = openNamed(s.o, oldName)
		}
	}
	if err == nil && s.old != nil {
		s.old.o = s.o
		err = s.old.stale()
	}
	if perr := s.pruneLocked(); err == nil {
		err = perr
	}
	return err
}

// SetLimits changes the retention, the size of the store, the size of a file and the fsync policy (a zero value keeps what there is): the limits are read again
// from the configuration while the process runs.
func (s *Store) SetLimits(o Options) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.RetentionDays > 0 {
		s.o.RetentionDays = o.RetentionDays
	}
	if o.MaxTotalBytes > 0 {
		s.o.MaxTotalBytes = o.MaxTotalBytes
	}
	if o.MaxFileBytes > 0 {
		s.o.MaxFileBytes = o.MaxFileBytes
	}
	switch o.Fsync {
	case FsyncBatch, FsyncAlways, FsyncNone:
		s.o.Fsync = o.Fsync
	}
}

// rotateStale closes the open file when it holds records and is a day old, whether or not a record is coming: what it holds is then in a file that the retention
// can remove (the open file is never removed).
func (s *Store) rotateStale() error {
	now := s.o.Now()
	if s.cur != nil {
		if s.curSize > 0 && now.Sub(s.curOpen) >= 24*time.Hour {
			return s.closeCurrent()
		}
		return nil
	}
	st, err := os.Lstat(filepath.Join(s.o.Dir, s.name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 || now.Sub(st.ModTime()) < 24*time.Hour {
		return nil
	}
	return s.rotateFile()
}

// stale is rotateStale for the store that writes the old records beside this one.
func (s *Store) stale() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateStale()
}

func (s *Store) pruneLocked() error {
	cut := s.o.Now().Add(-time.Duration(s.o.RetentionDays) * 24 * time.Hour).Unix()
	files := s.files()
	var first error
	var total int64
	for _, f := range files {
		total += f.size
	}
	for _, f := range files {
		if f.open {
			continue
		}
		if f.max < cut || total > s.o.MaxTotalBytes {
			if err := os.Remove(f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				if first == nil {
					first = err
				}
				continue
			}
			total -= f.size
		}
	}
	return first
}

// Page is a page of records, newest first.
type Page struct {
	Records []Record
	// Next is the cursor of the next page; empty at the end.
	Next string
	// Skipped is how many lines of the files read were not records.
	Skipped int
}

// cursor: the start time and the identifier of the last record of a page.
func encodeCursor(r Record) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(r.StartTime.Unix(), 10) + "." + r.ID))
}

func decodeCursor(c string) (start int64, id string, err error) {
	if c == "" {
		return 0, "", nil
	}
	if len(c) > 128 {
		return 0, "", errors.New("cdr: the cursor is not one this service gave")
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, "", errors.New("cdr: the cursor is not one this service gave")
	}
	a, i, ok := strings.Cut(string(b), ".")
	n, perr := strconv.ParseInt(a, 10, 64)
	if !ok || perr != nil || n < 0 || !validID(i) {
		return 0, "", errors.New("cdr: the cursor is not one this service gave")
	}
	return n, i, nil
}

// before says whether a record comes after the cursor in the newest first order.
func before(r Record, start int64, id string) bool {
	s := r.StartTime.Unix()
	return s < start || s == start && r.ID < id
}

// newer says whether a comes before b in the newest first order.
func newer(a, b Record) bool {
	if !a.StartTime.Equal(b.StartTime) {
		return a.StartTime.After(b.StartTime)
	}
	return a.ID > b.ID
}

// recHeap is a heap whose root is the record that comes last in the newest first order.
type recHeap []Record

func (h recHeap) Len() int           { return len(h) }
func (h recHeap) Less(i, j int) bool { return newer(h[j], h[i]) }
func (h recHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *recHeap) Push(x any)        { *h = append(*h, x.(Record)) }
func (h *recHeap) Pop() any {
	old := *h
	r := old[len(old)-1]
	*h = old[:len(old)-1]
	return r
}

// topK keeps the want newest records it is given, each identifier once: a heap, so that a long history costs a comparison for each record and not a shift of
// what is kept.
type topK struct {
	want int
	h    recHeap
	ids  map[string]bool
}

func newTopK(want int) *topK { return &topK{want: want, ids: map[string]bool{}} }

func (k *topK) add(r Record) {
	if k.ids[r.ID] {
		for i := range k.h {
			if k.h[i].ID == r.ID && better(r, k.h[i]) {
				k.h[i] = r
				heap.Fix(&k.h, i)
			}
		}
		return
	}
	if len(k.h) >= k.want {
		if !newer(r, k.h[0]) {
			return
		}
		delete(k.ids, k.h[0].ID)
		k.h[0] = r
		heap.Fix(&k.h, 0)
		k.ids[r.ID] = true
		return
	}
	heap.Push(&k.h, r)
	k.ids[r.ID] = true
}

func (k *topK) full() bool { return len(k.h) >= k.want }

// oldest is the record that comes last in the newest first order (the root).
func (k *topK) oldest() Record { return k.h[0] }

func (k *topK) sorted() []Record {
	out := append([]Record(nil), k.h...)
	sort.Slice(out, func(i, j int) bool { return newer(out[i], out[j]) })
	return out
}

// Query gives up to limit records (at most MaxPage) that match f, newest start first, after the cursor.
func (s *Store) Query(f Filter, cursor string, limit int) (Page, error) {
	return QueryAll(context.Background(), []*Store{s}, f, cursor, limit)
}

func finish(top []Record, limit, skipped int) Page {
	p := Page{Skipped: skipped}
	if len(top) > limit {
		p.Next = encodeCursor(top[limit-1])
		top = top[:limit]
	}
	p.Records = top
	return p
}

// collect gives the want newest records after the cursor that match, reading as few files as it can: files go newest first by the last end time they hold, and
// the reading stops once the want-th record starts after anything an older file could hold (a call starts before it ends).
func (s *Store) collect(ctx context.Context, f Filter, cs int64, cid string, haveCursor bool, want int) ([]Record, int, error) {
	files := s.files()
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].open != files[j].open {
			return files[i].open
		}
		return files[i].max > files[j].max
	})
	top := newTopK(want)
	skipped := 0
	for _, fi := range files {
		if err := ctx.Err(); err != nil {
			return nil, skipped, err
		}
		if !fi.open {
			if top.full() && top.oldest().StartTime.Unix() > fi.max {
				break
			}
			if !f.From.IsZero() && fi.max < f.From.Unix() {
				continue
			}
			if !f.To.IsZero() && fi.min > f.To.Add(maxSlack).Unix() {
				continue
			}
		}
		n, err := s.scanCtx(ctx, fi, func(r Record) bool {
			if haveCursor && !before(r, cs, cid) || !f.Match(r) {
				return true
			}
			top.add(r)
			return true
		})
		skipped += n
		if err != nil {
			return nil, skipped, err
		}
	}
	return top.sorted(), skipped, nil
}

// Get gives the record with the identifier id.
func (s *Store) Get(id string) (Record, bool, error) {
	return GetAll(context.Background(), []*Store{s}, id)
}

// get looks for id in the files, the newest first, and stops at the first that has a record of it that knows its end.
func (s *Store) get(ctx context.Context, id string) (Record, bool, error) {
	files := s.files()
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].open != files[j].open {
			return files[i].open
		}
		return files[i].max > files[j].max
	})
	var found Record
	ok := false
	for _, fi := range files {
		if err := ctx.Err(); err != nil {
			return Record{}, false, err
		}
		if _, err := s.scanCtx(ctx, fi, func(r Record) bool {
			if r.ID == id && (!ok || better(r, found)) {
				found, ok = r, true
			}
			return !ok || endRank(found) == 0
		}); err != nil {
			return Record{}, false, err
		}
		if ok && endRank(found) > 0 {
			break
		}
	}
	return found, ok, nil
}

// merge gives the want newest records of what each store collected, a record that is in more than one once (the better copy, fold.go).
func merge(stores []*Store, all []Record, want int) []Record {
	sort.SliceStable(all, func(i, j int) bool { return newer(all[i], all[j]) })
	at := map[string]int{}
	moved := false // a record took the place of one with another start
	var out []Record
	for _, r := range all {
		if i, ok := at[r.ID]; ok {
			if stores[0].compare(r, out[i]) {
				moved = moved || !r.StartTime.Equal(out[i].StartTime)
				out[i] = r
			}
			continue
		}
		at[r.ID] = len(out)
		out = append(out, r)
	}
	if moved {
		sort.SliceStable(out, func(i, j int) bool { return newer(out[i], out[j]) })
	}
	if len(out) > want {
		out = out[:want]
	}
	return out
}

// QueryAll is Query over several stores (this node's and the copy of the other node's): a record that is in more than one is given once (fold.go), so a page
// can hold fewer records than limit though there is a next one. It is one
// of at most MaxHeavy page or export reads at a time, one for each actor (ErrBusy for the others), ends with ctx and at ReadDeadline.
func QueryAll(ctx context.Context, stores []*Store, f Filter, cursor string, limit int) (Page, error) {
	cs, cid, err := decodeCursor(cursor)
	if err != nil {
		return Page{}, err
	}
	if limit <= 0 || limit > MaxPage {
		limit = MaxPage
	}
	ctx, release, err := acquire(ctx, true)
	if err != nil {
		return Page{}, err
	}
	defer release()
	var all []Record
	skipped := 0
	for _, s := range stores {
		top, sk, err := s.collect(ctx, f, cs, cid, cursor != "", limit+1)
		if err != nil {
			return Page{}, err
		}
		skipped += sk
		all = append(all, top...)
	}
	p := finish(merge(stores, all, limit+1), limit, skipped)
	p.Records, err = folded(ctx, stores, f, p.Records)
	if err != nil {
		return Page{}, err
	}
	return p, nil
}

// GetAll is Get over several stores (a read like QueryAll).
func GetAll(ctx context.Context, stores []*Store, id string) (Record, bool, error) {
	if !validID(id) {
		return Record{}, false, nil
	}
	ctx, release, err := acquire(ctx, false)
	if err != nil {
		return Record{}, false, err
	}
	defer release()
	for i, s := range stores {
		r, ok, err := s.get(ctx, id)
		if err != nil {
			return Record{}, false, err
		}
		if !ok {
			continue
		}
		// the stores before this one do not have it; one after it may have the better copy
		for _, o := range stores[i+1:] {
			if err := o.copies(ctx, map[string]bool{id: true}, r.StartTime.Unix(), r.StartTime.Unix(), func(c Record) {
				if stores[0].compare(c, r) {
					r = c
				}
			}); err != nil {
				return Record{}, false, err
			}
		}
		return r, true, nil
	}
	return Record{}, false, nil
}

// Export gives the records that match f, newest first, to fn, at most max of them. Each store is read once, and what is held is the max newest records of each
// (a bounded heap); a read like QueryAll.
func Export(ctx context.Context, stores []*Store, f Filter, max int, fn func(Record) error) error {
	if max <= 0 {
		return nil
	}
	ctx, release, err := acquire(ctx, true)
	if err != nil {
		return err
	}
	defer release()
	var all []Record
	for _, s := range stores {
		top, _, err := s.collect(ctx, f, 0, "", false, max)
		if err != nil {
			return err
		}
		all = append(all, top...)
	}
	all, err = folded(ctx, stores, f, merge(stores, all, max))
	if err != nil {
		return err
	}
	for _, r := range all {
		if err := fn(r); err != nil {
			return err
		}
	}
	return nil
}

// DiskBytes is the size of the files of the store.
func (s *Store) DiskBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.diskBytes()
}

// ValidCursor says whether c is empty or a cursor this package gave.
func ValidCursor(c string) bool {
	_, _, err := decodeCursor(c)
	return err == nil
}
