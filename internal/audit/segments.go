// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"syscall"
)

// A log is a chain of records over several files: the segments audit-<first sequence number, 20 digits>.log, oldest first, and
// the active file audit.log that the service appends to. The chain runs through all of them (the first record of a file carries the
// MAC of the last record of the file before it), so a segment that is changed, removed, moved or put in the wrong place breaks the
// verification like a changed record does. When the active file reaches the segment limit it becomes a segment, atomically: the
// segment is a second name for the same file (link), and a new file takes the place of audit.log (rename); a crash between the two
// steps is repaired at the next open.
//
// Old segments can be removed with Prune (the service stopped): the chain is then anchored at a signed base (audit.base) that names the
// last record removed, so that a log truncated by someone who cannot make that signature is still found.
const (
	// BaseFile is the signed record of where the chain starts after a prune.
	BaseFile = "audit.base"
	// DefaultSegmentBytes is the size at which the active file becomes a segment, MinSegmentBytes the smallest limit that can be set.
	DefaultSegmentBytes = 32 << 20
	MinSegmentBytes     = 1024
	maxBase             = 4096
	segmentLen          = 20
)

var segmentRE = regexp.MustCompile(`^audit-([0-9]{20})\.log$`)

func segmentName(first uint64) string {
	return fmt.Sprintf("audit-%0*d.log", segmentLen, first)
}

// Segment describes a rotated file of the log.
type Segment struct {
	Name     string
	FirstSeq uint64
	Size     int64
}

// Segments lists the rotated files of the log in dir, oldest first. A name that is not exactly a segment's is not listed; a segment
// that is not a regular file (a link) is an error.
func Segments(dir string) ([]Segment, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	var out []Segment
	for _, e := range ents {
		m := segmentRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		first, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil || first == 0 || segmentName(first) != e.Name() {
			continue
		}
		fi, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("audit: %s is not a regular file", e.Name())
		}
		out = append(out, Segment{Name: e.Name(), FirstSeq: first, Size: fi.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeq < out[j].FirstSeq })
	return out, nil
}

// SetSegmentLimit sets the size at which the active file becomes a segment. It cannot be switched off.
func (l *Log) SetSegmentLimit(n int64) error {
	if n < MinSegmentBytes {
		return fmt.Errorf("audit: the segment limit is at least %d bytes", MinSegmentBytes)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.limit = n
	return nil
}

// RotateError is why the last attempt to rotate failed, nil when it did not or a later one worked. A rotation that fails never fails
// an event: the active file only grows beyond its limit until the cause is cured.
func (l *Log) RotateError() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotateErr
}

// rotateLocked makes the active file a segment and starts a new one. The caller holds l.mu. Nothing changes if it fails.
func (l *Log) rotateLocked() error {
	if l.seq < l.activeFirst || l.activeFirst == 0 {
		return nil // nothing in the active file
	}
	active := filepath.Join(l.dir, LogFile)
	seg := filepath.Join(l.dir, segmentName(l.activeFirst))
	next, err := os.CreateTemp(l.dir, ".next-*")
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	nextName := next.Name()
	ok := false
	defer func() {
		if !ok {
			_ = next.Close()
			_ = os.Remove(nextName)
		}
	}()
	if err := next.Chmod(0o600); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	if err := syscall.Flock(int(next.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits an int
		return fmt.Errorf("audit: locking the new file: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		l.broken = err // the state of the records is unknown, as after a failed write
		return fmt.Errorf("audit: %w", err)
	}
	if err := os.Link(active, seg); err != nil { // fails if the name is taken: nothing is overwritten
		// the name may be this file's own link, left by an attempt that failed after it: then the link is done
		a, aerr := os.Lstat(active)
		b, berr := os.Lstat(seg)
		if !errors.Is(err, fs.ErrExist) || aerr != nil || berr != nil || !os.SameFile(a, b) {
			return fmt.Errorf("audit: %w", err)
		}
	}
	if err := os.Rename(nextName, active); err != nil {
		_ = os.Remove(seg)
		return fmt.Errorf("audit: %w", err)
	}
	ok = true
	syncDir(l.dir)
	old := l.f
	l.f, l.write, l.sync = next, next.Write, next.Sync
	l.activeFirst = l.seq + 1
	_ = old.Close() // the lock of the old file goes with it; the new one is already held
	return nil
}

// ---- the base -----------------------------------------------------------------------------------

// base says where the chain starts when old segments were pruned: the sequence number and MAC of the last record removed.
type base struct {
	Seq  uint64 `json:"seq"`
	Last string `json:"last"`
	Chk  string `json:"chk"`
}

func baseMAC(key []byte, seq uint64, last string) string {
	return mac(key, []byte("base|"+strconv.FormatUint(seq, 10)+"|"+last))
}

func writeBase(dir string, key []byte, seq uint64, last string) error {
	b, err := json.Marshal(base{Seq: seq, Last: last, Chk: baseMAC(key, seq, last)})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".chk-*")
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("audit: %w", err)
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("audit: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("audit: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	if err := os.Rename(name, filepath.Join(dir, BaseFile)); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	ok = true
	syncDir(dir)
	return nil
}

// readBase returns nil when there is no base file.
func readBase(dir string, key []byte) (*base, error) {
	f, err := os.OpenFile(filepath.Join(dir, BaseFile), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the audit directory is the service's own; a FIFO must not block the open
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: the base: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("audit: the base is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBase+1))
	if err != nil || len(b) > maxBase {
		return nil, errors.New("audit: the base cannot be read or is too large")
	}
	var c base
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("audit: the base is not valid: %w", err)
	}
	if c.Seq == 0 || !hmac.Equal([]byte(baseMAC(key, c.Seq, c.Last)), []byte(c.Chk)) {
		return nil, errors.New("audit: the base was changed (its MAC does not match)")
	}
	return &c, nil
}

// ---- verification -------------------------------------------------------------------------------

// scanState is the chain as the walk has seen it so far.
type scanState struct {
	records    int
	expect     uint64 // the sequence number of the next record
	prev       string // the MAC of the last record, "" before the first
	beforeLast string
	firstPrev  string // the log id, when the chain starts at record 1
	lastSeq    uint64
	lastMAC    string
	atCP1      string
}

// scanFile reads the complete lines of f (of size size) into the chain. wantFirst, when not 0, is the sequence number the file must
// start with. It returns the number of bytes of complete, verified lines, whether the file ends in an unfinished line, and the
// sequence number of its first record (0 if none).
func scanFile(f *os.File, size int64, key []byte, st *scanState, cp1 *checkpoint, wantFirst uint64, keep func(Record)) (valid int64, unfinished bool, first uint64, err error) {
	br := bufio.NewReaderSize(io.NewSectionReader(f, 0, size), 64*1024)
	for {
		line, rerr := readLine(br)
		if errors.Is(rerr, errLineTooLong) {
			return valid, false, first, fmt.Errorf("audit: record %d is longer than any record we write", st.expect)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return valid, len(line) > 0, first, nil
			}
			return valid, false, first, fmt.Errorf("audit: reading the log: %w", rerr)
		}
		n := st.expect
		body := line[:len(line)-1]
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		var r Record
		if err := dec.Decode(&r); err != nil {
			return valid, false, first, fmt.Errorf("audit: record %d is not a record: %w", n, err)
		}
		if canon, err := json.Marshal(r); err != nil || !bytes.Equal(canon, body) {
			return valid, false, first, fmt.Errorf("audit: record %d is not written the way this log writes records", n)
		}
		if r.Seq != n {
			return valid, false, first, fmt.Errorf("audit: record %d has sequence number %d (a record is missing or moved)", n, r.Seq)
		}
		if first == 0 {
			first = r.Seq
			if wantFirst != 0 && first != wantFirst {
				return valid, false, first, fmt.Errorf("audit: the segment %s starts with record %d (it was renamed or moved)", segmentName(wantFirst), first)
			}
		}
		if st.prev == "" {
			if n != 1 || !isLogID(r.Prev) {
				return valid, false, first, errors.New("audit: record 1 does not carry a log id")
			}
			st.firstPrev = r.Prev
		} else if r.Prev != st.prev {
			return valid, false, first, fmt.Errorf("audit: record %d does not follow the record before it", n)
		}
		want, err := recordMAC(key, r)
		if err != nil || !hmac.Equal([]byte(want), []byte(r.MAC)) {
			return valid, false, first, fmt.Errorf("audit: record %d was changed (its MAC does not match)", n)
		}
		st.beforeLast, st.prev = st.prev, r.MAC
		st.expect++
		st.records++
		st.lastSeq, st.lastMAC = r.Seq, r.MAC
		valid += int64(len(line))
		if cp1 != nil && r.Seq == cp1.Seq {
			st.atCP1 = r.MAC
		}
		if keep != nil {
			keep(r)
		}
	}
}

// walk is what verifyAll learned besides the result.
type walk struct {
	activeValid int64    // bytes of complete, verified lines of the active file
	activeFirst uint64   // the sequence number of the active file's first record, 0 if it has none
	stale       []string // segments a prune left behind (all their records are before the base)
	segments    []Segment
	base        *base
	boundaries  map[uint64]string // the MAC of the last record of each file, by sequence number
}

// verifyAll checks the whole chain, the base and the checkpoint (read before and after) once. active is the open active file, opened
// BEFORE the directory is listed, so that a rotation during the walk is seen as the file we hold. An unfinished last line of the
// active file is not a record yet (Open cuts it off). The checkpoint read before the pass must name a record the log has (records are
// never removed, except by a prune, which moves the base), the one read after it must be at most one record behind the log's end: the
// service writes the checkpoint right after each record, so anything older is an old checkpoint put back.
// testHookAfterBase and testHookAfterCheckpoint let a test act at those points of a pass (nil outside tests).
var testHookAfterBase, testHookAfterCheckpoint func()

func verifyAll(dir string, key []byte, keep func(Record), openActive func() (*os.File, error)) (Result, walk, error) {
	var res Result
	w := walk{boundaries: map[uint64]string{}}
	cp1, err := readCheckpoint(dir, key)
	if err != nil {
		return res, w, err
	}
	if w.base, err = readBase(dir, key); err != nil {
		return res, w, err
	}
	if testHookAfterCheckpoint != nil {
		testHookAfterCheckpoint()
	}
	if testHookAfterBase != nil {
		testHookAfterBase()
	}
	active, err := openActive() // after the checkpoint: whatever was rotated since is a segment the listing below finds
	if err != nil {
		return res, w, err
	}
	asi, err := active.Stat()
	if err != nil {
		return res, w, fmt.Errorf("audit: %w", err)
	}
	segs, err := Segments(dir)
	if err != nil {
		return res, w, err
	}
	st := &scanState{expect: 1}
	if w.base != nil {
		st.expect, st.prev = w.base.Seq+1, w.base.Last
		st.lastSeq, st.lastMAC = w.base.Seq, w.base.Last
		if cp1 != nil && cp1.Seq == w.base.Seq {
			st.atCP1 = w.base.Last
		}
		var live []Segment
		for _, s := range segs {
			if s.FirstSeq <= w.base.Seq {
				w.stale = append(w.stale, s.Name)
				continue
			}
			live = append(live, s)
		}
		segs = live
	}
	w.segments = segs
	for _, s := range segs {
		sf, err := openRead(dir, s.Name)
		if err != nil {
			return res, w, err
		}
		fi, err := sf.Stat()
		if err != nil {
			_ = sf.Close()
			return res, w, fmt.Errorf("audit: %w", err)
		}
		if os.SameFile(fi, asi) { // the active file, rotated since we opened it: it is the last one we walk
			_ = sf.Close()
			break
		}
		valid, unfinished, first, err := scanFile(sf, fi.Size(), key, st, cp1, s.FirstSeq, keep)
		_ = sf.Close()
		switch {
		case err != nil:
			return res, w, err
		case first == 0:
			return res, w, fmt.Errorf("audit: the segment %s has no record", s.Name)
		case unfinished || valid != fi.Size():
			return res, w, fmt.Errorf("audit: the segment %s ends in an unfinished record", s.Name)
		}
		w.boundaries[st.lastSeq] = st.lastMAC
	}
	valid, _, first, err := scanFile(active, asi.Size(), key, st, cp1, 0, keep)
	w.activeValid, w.activeFirst = valid, first
	if err != nil {
		return res, w, err
	}
	if st.lastSeq > 0 {
		w.boundaries[st.lastSeq] = st.lastMAC
	}
	res = Result{Records: st.records, LastSeq: st.lastSeq, LastMAC: st.lastMAC}
	// the checkpoint named before the pass
	if cp1 != nil {
		switch {
		case cp1.Seq > res.LastSeq:
			return res, w, fmt.Errorf("audit: the log ends at record %d but its checkpoint says %d (the log was cut short)", res.LastSeq, cp1.Seq)
		case cp1.Seq == 0 && res.LastSeq > 0 && (w.base != nil || cp1.Last != st.firstPrev), cp1.Seq == 0 && !isLogID(cp1.Last):
			return res, w, errors.New("audit: the checkpoint belongs to another log")
		case cp1.Seq > 0 && st.atCP1 != cp1.Last:
			return res, w, fmt.Errorf("audit: record %d is not the one the checkpoint names", cp1.Seq)
		}
	}
	// the checkpoint now
	cp2, err := readCheckpoint(dir, key)
	if err != nil {
		return res, w, err
	}
	if cp2 == nil {
		if cp1 == nil && res.LastSeq == 0 {
			return res, w, nil // a log with nothing in it yet (Open writes its checkpoint)
		}
		return res, w, errors.New("audit: the checkpoint file is missing")
	}
	if res.LastSeq > 0 && cp2.Seq+1 < res.LastSeq {
		return res, w, fmt.Errorf("audit: the checkpoint (record %d) is %d records behind the log: an old checkpoint was put back", cp2.Seq, res.LastSeq-cp2.Seq)
	}
	switch {
	case cp2.Seq == res.LastSeq && res.LastSeq > 0:
		if cp2.Last != res.LastMAC {
			return res, w, fmt.Errorf("audit: record %d is not the one the checkpoint names", cp2.Seq)
		}
	case res.LastSeq > 0 && cp2.Seq+1 == res.LastSeq:
		want := st.beforeLast
		if cp2.Seq == 0 {
			want = st.firstPrev
		}
		if want == "" && w.base != nil {
			want = w.base.Last
		}
		if cp2.Last != want {
			return res, w, fmt.Errorf("audit: record %d is not the one the checkpoint names", cp2.Seq)
		}
	case cp2.Seq == 0 && res.LastSeq == 0 && !isLogID(cp2.Last):
		return res, w, errors.New("audit: the checkpoint of an empty log does not name a log")
	}
	return res, w, nil
}

// Prune removes the oldest segments of the log in dir, keeping the newest keep of them (and the active file), after the log has been
// verified. The base is signed and written first, so a crash leaves a log that verifies (the segments that are left are ignored and
// removed at the next open or prune). It needs the service stopped, like the other host commands: it takes the log's lock. The records
// are gone for good: copy the segments elsewhere first. It returns how many segments it removed.
func Prune(dir string, key []byte, keep int) (int, error) {
	if keep < 0 {
		return 0, errors.New("audit: the number of segments to keep cannot be negative")
	}
	if err := checkKey(key); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(filepath.Join(dir, LogFile), os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the audit directory is the service's own
	if err != nil {
		return 0, fmt.Errorf("audit: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ownedByUs(fi) {
		return 0, errors.New("audit: the log must be a regular file, owned by the service and closed to others (mode 0600)")
	}
	if err := lockActive(f, dir); err != nil {
		return 0, fmt.Errorf("%w (stop the service first)", err)
	}
	res, w, err := verifyAll(dir, key, nil, func() (*os.File, error) { return f, nil })
	if err != nil {
		return 0, fmt.Errorf("audit: the log does not verify, refusing to prune it: %w", err)
	}
	removeStale(dir, w.stale)
	n := len(w.segments) - keep
	if n <= 0 {
		return 0, nil
	}
	var newFirst uint64
	switch {
	case n < len(w.segments):
		newFirst = w.segments[n].FirstSeq
	case w.activeFirst != 0:
		newFirst = w.activeFirst
	default:
		newFirst = res.LastSeq + 1
	}
	last, ok := w.boundaries[newFirst-1]
	if !ok {
		return 0, fmt.Errorf("audit: the record %d, where the log would start again, was not found", newFirst-1)
	}
	if err := writeBase(dir, key, newFirst-1, last); err != nil {
		return 0, err
	}
	removed := 0
	for _, s := range w.segments[:n] {
		if err := os.Remove(filepath.Join(dir, s.Name)); err != nil {
			return removed, fmt.Errorf("audit: removing %s (the base is already written, run the prune again): %w", s.Name, err)
		}
		removed++
	}
	syncDir(dir)
	return removed, nil
}

// removeStale deletes the segments a prune left behind.
func removeStale(dir string, names []string) {
	for _, n := range names {
		_ = os.Remove(filepath.Join(dir, n))
	}
}
