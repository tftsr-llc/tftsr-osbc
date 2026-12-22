// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"bufio"
	"bytes"
	"container/list"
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
	"time"
)

// The bounds and the defaults of the store (docs/CDR.md, "Retention").
const (
	DefaultFileBytes     = 16 << 20
	DefaultTotalBytes    = 512 << 20
	DefaultRetentionDays = 90
	currentName          = "current.jsonl"
	// rememberIDs is how many of the latest identifiers a writer keeps to drop a record that comes twice (a replay after a crash, the other node's copy).
	rememberIDs = 50000
	// maxSlack is how long after its start a call can end: no call is longer than the longest max_call_seconds the configuration takes (48 h), plus a day.
	maxSlack = 72 * time.Hour
	// MaxPage is the most records a page holds.
	MaxPage = 200
)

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

	ids   map[string]*list.Element
	order *list.List
}

// Open opens (and, unless read only, makes) the store at o.Dir.
func Open(o Options) (*Store, error) {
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
	s := &Store{o: o, ids: map[string]*list.Element{}, order: list.New()}
	if o.ReadOnly {
		return s, nil
	}
	if err := os.MkdirAll(o.Dir, 0o750); err != nil {
		return nil, err
	}
	if err := s.repair(); err != nil {
		return nil, err
	}
	s.remember()
	return s, nil
}

// repair cuts a torn last line off the open file (a write that the power failure cut short).
func (s *Store) repair() error {
	p := filepath.Join(s.o.Dir, currentName)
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
		var ids []string
		_, _ = s.scan(files[i], func(r Record) bool { ids = append(ids, r.ID); return true })
		for _, id := range ids {
			s.note(id)
		}
	}
	if s.order.Len() > rememberIDs {
		s.trim()
	}
}

func (s *Store) note(id string) {
	if e, ok := s.ids[id]; ok {
		s.order.MoveToFront(e)
		return
	}
	s.ids[id] = s.order.PushFront(id)
	s.trim()
}

func (s *Store) trim() {
	for s.order.Len() > rememberIDs {
		e := s.order.Back()
		delete(s.ids, e.Value.(string))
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
}

type fileInfo struct {
	path     string
	min, max int64 // the end times it holds; both 0 for the open file (not known)
	open     bool
	size     int64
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

// files lists the files of the store, oldest first, the open file last.
func (s *Store) files() []fileInfo {
	ents, err := os.ReadDir(s.o.Dir)
	if err != nil {
		return nil
	}
	var out []fileInfo
	var cur *fileInfo
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if e.Name() == currentName {
			cur = &fileInfo{path: filepath.Join(s.o.Dir, e.Name()), open: true, size: info.Size()}
			continue
		}
		if f, l, ok := parseClosed(e.Name()); ok {
			out = append(out, fileInfo{path: filepath.Join(s.o.Dir, e.Name()), min: f, max: l, size: info.Size()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].max < out[j].max || out[i].max == out[j].max && out[i].path < out[j].path
	})
	if cur != nil {
		out = append(out, *cur)
	}
	return out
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
	fh, err := os.Open(f.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil // removed by the retention while we looked
		}
		return 0, err
	}
	defer func() { _ = fh.Close() }()
	br := bufio.NewReaderSize(fh, 64<<10)
	for {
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

// Append writes the records that are not in the store already, and returns how many it wrote. A failure leaves no half written line: the file is cut back to
// what it held, and none of the records is taken (the caller keeps them and tries again).
func (s *Store) Append(recs []Record) (int, error) {
	if s.o.ReadOnly {
		return 0, errors.New("cdr: the store is read only")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var buf bytes.Buffer
	var wrote []string
	var first, last int64
	seen := map[string]bool{}
	for _, r := range recs {
		if _, dup := s.ids[r.ID]; dup || seen[r.ID] {
			continue
		}
		line, err := r.Line()
		if err != nil {
			continue // a record that does not fit a line is never written; the parser keeps these out
		}
		seen[r.ID] = true
		buf.Write(line)
		wrote = append(wrote, r.ID)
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
		// cut the file back to what it held, whatever was written, and start again from the file next time
		if terr := s.cur.Truncate(s.curSize); terr != nil {
			_ = n
		}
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
	for _, id := range wrote {
		s.note(id)
	}
	return len(wrote), nil
}

// open makes the open file ready for n more bytes: it closes a file that is full or a day old, and prunes.
func (s *Store) open(n int) error {
	now := s.o.Now()
	if s.cur != nil && (s.curSize+int64(n) > s.o.MaxFileBytes && s.curSize > 0 || now.Sub(s.curOpen) >= 24*time.Hour && s.curSize > 0) {
		if err := s.closeCurrent(); err != nil {
			return err
		}
	}
	if s.cur == nil {
		p := filepath.Join(s.o.Dir, currentName)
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
	first, last := s.curFirst, s.curLast
	if first == 0 {
		first, last = s.o.Now().Unix(), s.o.Now().Unix()
	}
	cur := filepath.Join(s.o.Dir, currentName)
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
	return s.pruneLocked()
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

// Query gives up to limit records (at most MaxPage) that match f, newest start first, after the cursor.
func (s *Store) Query(f Filter, cursor string, limit int) (Page, error) {
	cs, cid, err := decodeCursor(cursor)
	if err != nil {
		return Page{}, err
	}
	if limit <= 0 || limit > MaxPage {
		limit = MaxPage
	}
	top, skipped, err := s.collect(f, cs, cid, cursor != "", limit+1)
	if err != nil {
		return Page{}, err
	}
	return finish(top, limit, skipped), nil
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
func (s *Store) collect(f Filter, cs int64, cid string, haveCursor bool, want int) ([]Record, int, error) {
	files := s.files()
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].open != files[j].open {
			return files[i].open
		}
		return files[i].max > files[j].max
	})
	var top []Record
	skipped := 0
	for _, fi := range files {
		if !fi.open {
			if len(top) >= want && top[len(top)-1].StartTime.Unix() > fi.max {
				break
			}
			if !f.From.IsZero() && fi.max < f.From.Unix() {
				continue
			}
			if !f.To.IsZero() && fi.min > f.To.Add(maxSlack).Unix() {
				continue
			}
		}
		n, err := s.scan(fi, func(r Record) bool {
			if haveCursor && !before(r, cs, cid) || !f.Match(r) {
				return true
			}
			i := sort.Search(len(top), func(i int) bool { return !newer(top[i], r) })
			if i < len(top) && top[i].ID == r.ID {
				return true
			}
			if i >= want {
				return true
			}
			top = append(top, Record{})
			copy(top[i+1:], top[i:])
			top[i] = r
			if len(top) > want {
				top = top[:want]
			}
			return true
		})
		skipped += n
		if err != nil {
			return nil, skipped, err
		}
	}
	return top, skipped, nil
}

// Get gives the record with the identifier id.
func (s *Store) Get(id string) (Record, bool, error) {
	if !validID(id) {
		return Record{}, false, nil
	}
	var found Record
	ok := false
	for _, fi := range s.files() {
		if _, err := s.scan(fi, func(r Record) bool {
			if r.ID == id {
				found, ok = r, true
				return false
			}
			return true
		}); err != nil {
			return Record{}, false, err
		}
		if ok {
			break
		}
	}
	return found, ok, nil
}

// QueryAll is Query over several stores (this node's and the copy of the other node's): a record that is in more than one is given once, from the first.
func QueryAll(stores []*Store, f Filter, cursor string, limit int) (Page, error) {
	cs, cid, err := decodeCursor(cursor)
	if err != nil {
		return Page{}, err
	}
	if limit <= 0 || limit > MaxPage {
		limit = MaxPage
	}
	var all []Record
	skipped := 0
	for _, s := range stores {
		top, sk, err := s.collect(f, cs, cid, cursor != "", limit+1)
		if err != nil {
			return Page{}, err
		}
		skipped += sk
		all = append(all, top...)
	}
	sort.SliceStable(all, func(i, j int) bool { return newer(all[i], all[j]) })
	seen := map[string]bool{}
	var out []Record
	for _, r := range all {
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		out = append(out, r)
		if len(out) == limit+1 {
			break
		}
	}
	return finish(out, limit, skipped), nil
}

// GetAll is Get over several stores.
func GetAll(stores []*Store, id string) (Record, bool, error) {
	for _, s := range stores {
		r, ok, err := s.Get(id)
		if err != nil {
			return Record{}, false, err
		}
		if ok {
			return r, true, nil
		}
	}
	return Record{}, false, nil
}

// Export streams the records that match f, newest first, to fn, at most max of them. It reads the stores one after the other and holds no more than a page.
func Export(stores []*Store, f Filter, max int, fn func(Record) error) error {
	cursor := ""
	n := 0
	for n < max {
		page := MaxPage
		if max-n < page {
			page = max - n
		}
		p, err := QueryAll(stores, f, cursor, page)
		if err != nil {
			return err
		}
		for _, r := range p.Records {
			if err := fn(r); err != nil {
				return err
			}
			n++
		}
		if p.Next == "" {
			return nil
		}
		cursor = p.Next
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
