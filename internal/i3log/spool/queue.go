// SPDX-License-Identifier: AGPL-3.0-only

package spool

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/i3log"
)

const (
	cursorName         = "cursor"
	persistEvery       = 64
	persistInterval    = time.Second
	maxRewritesPerCall = 16 // segments rewritten (at most 1 MiB each) under the queue's lock by one append
	cursorMagic        = "i3q1"
	segmentNameDigits  = 16
)

var segRE = regexp.MustCompile(`^[0-9]{16}\.seg$`)

type seg struct {
	seq  uint64
	size int64
	n    int
	cls  [classesCount]int
	last time.Time // enqueue time of its newest record
}

type pos struct {
	seq uint64
	off int64
}

// item is a record read from the head of a queue, with where the head goes when it is acknowledged.
type item struct {
	rec  Record
	from pos
	next pos
}

// queue is the on-disk queue of one Logging Service: segment files and a cursor.
type queue struct {
	dir    string
	name   string
	sp     *Spool
	segMax int64

	mu        sync.Mutex
	segs      []*seg // ascending; the last is the active one
	act       *os.File
	budget    int64
	bytes     int64
	depth     int
	head      pos
	headDone  int // records of the head segment before head.off
	dirty     bool
	acks      int
	persisted time.Time
	rf        *os.File // cached reader of the head segment
	rseq      uint64
	notify    chan struct{}
	broken    error // the active segment cannot be written (the disk, not the event); appends are refused until it can
}

func segName(seq uint64) string { return fmt.Sprintf("%0*d.seg", segmentNameDigits, seq) }

func (q *queue) path(seq uint64) string { return filepath.Join(q.dir, segName(seq)) }

func (q *queue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// scan reads the valid records of a segment. mark is a cursor offset: markOK says it falls on a record boundary and before is how many records come
// before it. A bad record ends the scan: validEnd is where the valid prefix stops.
type scanned struct {
	validEnd int64
	n        int
	cls      [classesCount]int
	last     time.Time
	markOK   bool
	before   int
	bad      bool
}

func scanSegment(b []byte, mark int64) scanned {
	var s scanned
	var off int64
	if mark == 0 {
		s.markOK = true
	}
	for off < int64(len(b)) {
		r, n, err := DecodeRecord(b[off:])
		if err != nil {
			s.bad = true
			break
		}
		off += int64(n)
		s.n++
		s.cls[classOf(r.Type)]++
		if r.Enqueued.After(s.last) {
			s.last = r.Enqueued
		}
		if off == mark {
			s.markOK, s.before = true, s.n
		}
	}
	s.validEnd = off
	return s
}

func (q *queue) readSegment(f *os.File, size int64) ([]byte, error) {
	limit := int64(maxSegmentBytes + maxRecord) // not segMax: a smaller spool_max_mb must not make an existing segment look damaged
	if size > limit {
		size = limit
	}
	b := make([]byte, size)
	n, err := f.ReadAt(b, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b[:n], nil
}

func openQueue(sp *Spool, dir, name string, segMax int64) (*queue, error) {
	q := &queue{dir: dir, name: name, sp: sp, segMax: segMax, notify: make(chan struct{}, 1)}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var seqs []uint64
	for _, e := range ents {
		switch {
		case segRE.MatchString(e.Name()):
			seq, _ := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".seg"), 10, 64)
			seqs = append(seqs, seq)
		case strings.HasSuffix(e.Name(), ".tmp"): // a rewrite or a cursor that a crash left half made
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	cur, haveCur := q.readCursor()
	for i, seq := range seqs {
		f, fi, err := openFile(q.path(seq), os.O_RDWR)
		if err != nil {
			return nil, fmt.Errorf("i3 spool: %s: %w", segName(seq), err)
		}
		b, err := q.readSegment(f, fi.Size())
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		mark := int64(-1)
		if haveCur && cur.seq == seq {
			mark = cur.off
		}
		sc := scanSegment(b, mark)
		if sc.validEnd != fi.Size() { // torn tail (the last segment) or damage (an earlier one): keep the valid prefix, drop the rest
			if err := f.Truncate(sc.validEnd); err == nil {
				err = f.Sync()
				_ = err
			}
			sp.cnt.add(ReasonCorrupt, typeUnknown, 1)
		}
		if mark >= 0 {
			if !sc.markOK || mark > sc.validEnd {
				haveCur = false
			} else {
				q.head, q.headDone = pos{seq, mark}, sc.before
			}
		}
		q.segs = append(q.segs, &seg{seq: seq, size: sc.validEnd, n: sc.n, cls: sc.cls, last: sc.last})
		q.bytes += sc.validEnd
		if i == len(seqs)-1 {
			q.act = f
		} else {
			_ = f.Close()
		}
	}
	if len(q.segs) == 0 {
		if err := q.newSegment(1); err != nil {
			return nil, err
		}
	}
	if !haveCur || q.head.seq == 0 {
		q.head, q.headDone = pos{q.segs[0].seq, 0}, 0
	}
	// segments before the head are acknowledged already
	for len(q.segs) > 1 && q.segs[0].seq < q.head.seq {
		q.dropFirst()
	}
	for i, s := range q.segs {
		q.depth += s.n
		if i == 0 {
			q.depth -= q.headDone
		}
	}
	q.persisted = time.Now()
	return q, syncDir(dir)
}

func (q *queue) readCursor() (pos, bool) {
	f, fi, err := openFile(filepath.Join(q.dir, cursorName), os.O_RDONLY)
	if err != nil {
		return pos{}, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil || fi.Size() > 255 {
		return pos{}, false
	}
	var magic string
	var p pos
	var off int64
	if n, err := fmt.Sscanf(string(b), "%s %d %d\n", &magic, &p.seq, &off); err != nil || n != 3 || magic != cursorMagic || off < 0 || p.seq == 0 {
		return pos{}, false
	}
	p.off = off
	return p, true
}

// writeCursor makes the cursor durable: a temporary file, fsync, rename, fsync of the directory.
func (q *queue) writeCursor() error {
	tmp := filepath.Join(q.dir, cursorName+".tmp")
	_ = os.Remove(tmp)
	f, err := createFile(tmp, os.O_WRONLY)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s %d %d\n", cursorMagic, q.head.seq, q.head.off)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(q.dir, cursorName))
	}
	if err == nil {
		err = syncDir(q.dir)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	q.dirty, q.acks, q.persisted = false, 0, time.Now()
	return nil
}

func (q *queue) newSegment(seq uint64) error {
	f, err := createFile(q.path(seq), os.O_RDWR|os.O_APPEND)
	if err != nil {
		return err
	}
	if q.act != nil {
		_ = q.act.Close()
	}
	q.act = f
	q.segs = append(q.segs, &seg{seq: seq})
	return nil
}

// dropFirst removes the oldest segment from the queue and from disk. The caller has dealt with its records.
func (q *queue) dropFirst() {
	s := q.segs[0]
	if q.rf != nil && q.rseq == s.seq {
		_ = q.rf.Close()
		q.rf = nil
	}
	_ = os.Remove(q.path(s.seq))
	q.bytes -= s.size
	q.segs = q.segs[1:]
}

func (q *queue) lastSeg() *seg { return q.segs[len(q.segs)-1] }

// appendRaw adds a record without syncing it. It sheds, when the queue is over its budget, in the order of the design.
func (q *queue) appendRaw(r Record) error {
	b, err := EncodeRecord(r)
	if err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	cls := classOf(r.Type)
	if q.broken != nil { // a write or an fsync failed: what the kernel holds of that segment is not known, so go on in a new one
		if err := q.newSegment(q.lastSeg().seq + 1); err != nil {
			q.sp.cnt.add(ReasonWrite, r.Type, 1)
			return q.broken
		}
		q.broken = nil
	}
	if !q.makeRoom(int64(len(b)), cls) {
		q.sp.cnt.add(ReasonOverflow, r.Type, 1)
		return nil
	}
	last := q.lastSeg()
	if last.size > 0 && last.size+int64(len(b)) > q.segMax {
		if err := q.act.Sync(); err != nil {
			return q.fail(r.Type, err)
		}
		if err := q.newSegment(last.seq + 1); err != nil {
			return q.fail(r.Type, err)
		}
		last = q.lastSeg()
	}
	if n, err := q.act.Write(b); err != nil || n != len(b) {
		if n > 0 {
			_ = q.act.Truncate(last.size) // no half record is left behind
		}
		q.broken = io.ErrShortWrite
		return q.fail(r.Type, err)
	}
	last.size += int64(len(b))
	last.n++
	last.cls[cls]++
	last.last = r.Enqueued
	q.bytes += int64(len(b))
	q.depth++
	q.dirty = true
	return nil
}

func (q *queue) fail(t i3log.Type, err error) error {
	q.sp.cnt.add(ReasonWrite, t, 1)
	if err == nil {
		err = io.ErrShortWrite
	}
	return err
}

// sync makes what was appended durable and wakes the sender. The fsync is done without the lock, so a slow disk does not hold the reader or Stats.
func (q *queue) sync() error {
	q.mu.Lock()
	f := q.act
	q.mu.Unlock()
	if f == nil {
		return nil
	}
	q.sp.opt.hook()
	err := f.Sync()
	q.mu.Lock()
	if err != nil {
		q.broken = err // not cleared by a later fsync that succeeds: the kernel reports a failed one once
	}
	q.mu.Unlock()
	q.signal()
	return err
}

// makeRoom frees space for need bytes of class cls, or says it cannot. A SIP message never evicts anything: it is the first to go. Media events
// evict SIP messages; every other event evicts SIP messages, then media, and only when nothing else remains the oldest whole segment that is not the
// head. The caller holds mu.
func (q *queue) makeRoom(need int64, cls int) bool {
	if q.bytes+need <= q.budget {
		return true
	}
	q.expire(q.sp.now())
	if q.bytes+need <= q.budget {
		return true
	}
	// slack so the next append does not shed again, small enough that one call rewrites a few segments, not hundreds: the lock is held meanwhile
	target := q.budget - min(q.budget/10, 4*q.segMax)
	rewrites := 0
	for c := 0; c < cls; c++ {
		for _, s := range q.segs {
			if q.bytes+need <= target {
				return true
			}
			if s.seq <= q.head.seq || s.cls[c] == 0 {
				continue
			}
			if rewrites++; rewrites > maxRewritesPerCall { // the rest at the next append; this one waits no longer
				return q.bytes+need <= q.budget
			}
			q.rewrite(s, c)
		}
	}
	if q.bytes+need <= q.budget {
		return true
	}
	if cls != classOther {
		return false
	}
	// nothing but important events remains: the oldest segment behind the head goes, whole
	for len(q.segs) > 1 && q.bytes+need > q.budget {
		s := q.segs[1]
		q.dropRecords(s, func(Record) bool { return true }, ReasonOverflow)
		q.depth -= s.n
		q.bytes -= s.size
		last := s == q.lastSeg()
		_ = os.Remove(q.path(s.seq))
		if last {
			if err := q.newSegment(s.seq + 1); err != nil {
				q.broken = err
				return false
			}
		}
		q.segs = append(q.segs[:1], q.segs[2:]...)
	}
	return q.bytes+need <= q.budget
}

// dropRecords counts the records of s that match, from its file.
func (q *queue) dropRecords(s *seg, match func(Record) bool, why Reason) {
	f, _, err := openFile(q.path(s.seq), os.O_RDONLY)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	b, err := q.readSegment(f, s.size)
	if err != nil {
		return
	}
	for off := 0; off < len(b); {
		r, n, err := DecodeRecord(b[off:])
		if err != nil {
			break
		}
		off += n
		if match(r) {
			q.sp.cnt.add(why, r.Type, 1)
		}
	}
}

// rewrite removes the records of class c from a segment behind the head, atomically: a temporary file, fsync, rename. The caller holds mu.
func (q *queue) rewrite(s *seg, c int) {
	path := q.path(s.seq)
	f, _, err := openFile(path, os.O_RDONLY)
	if err != nil {
		return
	}
	b, err := q.readSegment(f, s.size)
	_ = f.Close()
	if err != nil {
		return
	}
	var keep []byte
	var removed, kept int
	var gone []i3log.Type
	var ncls [classesCount]int
	for off := 0; off < len(b); {
		r, n, err := DecodeRecord(b[off:])
		if err != nil {
			break
		}
		if classOf(r.Type) == c {
			gone = append(gone, r.Type)
			removed++
		} else {
			keep = append(keep, b[off:off+n]...)
			kept++
			ncls[classOf(r.Type)]++
		}
		off += n
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	nf, err := createFile(tmp, os.O_RDWR|os.O_APPEND)
	if err != nil {
		return
	}
	_, err = nf.Write(keep)
	if err == nil {
		err = nf.Sync()
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = nf.Close()
		_ = os.Remove(tmp)
		return
	}
	_ = syncDir(q.dir)
	for _, t := range gone {
		q.sp.cnt.add(ReasonOverflow, t, 1)
	}
	if s == q.lastSeg() {
		_ = q.act.Close()
		q.act = nf
	} else {
		_ = nf.Close()
	}
	// counts, after the counted records were really removed
	q.bytes += int64(len(keep)) - s.size
	q.depth -= removed
	s.size, s.n, s.cls = int64(len(keep)), kept, ncls
}

// expire drops what is past its age: the head segment when all of it is, and the segments behind it. The newest segment is aged record by record,
// in peek.
func (q *queue) expire(now time.Time) {
	age := q.sp.opt.MaxAge
	for len(q.segs) > 1 {
		s := q.segs[0]
		if s.seq != q.head.seq || s.n == 0 || now.Sub(s.last) <= age {
			break
		}
		q.dropUnsentHead(s)
	}
	for i := 1; i < len(q.segs); {
		s := q.segs[i]
		if s == q.lastSeg() || s.n == 0 || now.Sub(s.last) <= age {
			i++
			continue
		}
		q.dropRecords(s, func(Record) bool { return true }, ReasonExpired)
		q.depth -= s.n
		q.bytes -= s.size
		_ = os.Remove(q.path(s.seq))
		q.segs = append(q.segs[:i], q.segs[i+1:]...)
	}
}

// dropUnsentHead drops what is left of the head segment (a segment that is not the last) and moves the head to the next one.
func (q *queue) dropUnsentHead(s *seg) {
	f, _, err := openFile(q.path(s.seq), os.O_RDONLY)
	if err == nil {
		b, rerr := q.readSegment(f, s.size)
		_ = f.Close()
		if rerr == nil {
			for off := int64(0); off < int64(len(b)); {
				r, n, derr := DecodeRecord(b[off:])
				if derr != nil {
					break
				}
				if off >= q.head.off {
					q.sp.cnt.add(ReasonExpired, r.Type, 1)
				}
				off += int64(n)
			}
		}
	}
	q.depth -= s.n - q.headDone
	next := q.segs[1].seq
	q.dropFirst()
	q.head, q.headDone = pos{next, 0}, 0
	_ = q.writeCursor()
}

// peek returns the record at the head without removing it. Records past their age are dropped (and counted) on the way; a damaged record ends its
// segment.
func (q *queue) peek() (item, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.sp.now()
	for {
		q.normalize()
		if q.depth <= 0 {
			return item{}, false
		}
		it, err := q.readHead()
		if errors.Is(err, ErrCorrupt) || errors.Is(err, ErrTorn) { // damaged: the rest of this segment is lost
			q.skipSegment()
			continue
		}
		if err != nil { // the file cannot be read now (descriptors, I/O): try again later, drop nothing
			return item{}, false
		}
		if now.Sub(it.rec.Enqueued) > q.sp.opt.MaxAge {
			q.sp.cnt.add(ReasonExpired, it.rec.Type, 1)
			q.advance(it)
			continue
		}
		return it, true
	}
}

// normalize moves the head to the next segment when the head segment is used up.
func (q *queue) normalize() {
	for len(q.segs) > 1 && q.segs[0].seq == q.head.seq && q.head.off >= q.segs[0].size {
		next := q.segs[1].seq
		q.dropFirst()
		q.head, q.headDone = pos{next, 0}, 0
		_ = q.writeCursor()
	}
}

func (q *queue) headSeg() *seg {
	if len(q.segs) > 0 && q.segs[0].seq == q.head.seq {
		return q.segs[0]
	}
	return nil
}

func (q *queue) readHead() (item, error) {
	s := q.headSeg()
	if s == nil || q.head.off >= s.size {
		return item{}, ErrCorrupt
	}
	if q.rf == nil || q.rseq != s.seq {
		if q.rf != nil {
			_ = q.rf.Close()
			q.rf = nil
		}
		f, _, err := openFile(q.path(s.seq), os.O_RDONLY)
		if err != nil {
			return item{}, err
		}
		q.rf, q.rseq = f, s.seq
	}
	hdr := make([]byte, recPrefix)
	if _, err := q.rf.ReadAt(hdr, q.head.off); err != nil {
		return item{}, readErr(err)
	}
	n := int64(recPrefix) + int64(uint32(hdr[0])<<24|uint32(hdr[1])<<16|uint32(hdr[2])<<8|uint32(hdr[3]))
	if n > maxRecord || n < recPrefix+recFixed || q.head.off+n > s.size {
		return item{}, ErrCorrupt
	}
	buf := make([]byte, n)
	if _, err := q.rf.ReadAt(buf, q.head.off); err != nil {
		return item{}, readErr(err)
	}
	r, _, err := DecodeRecord(buf)
	if err != nil {
		return item{}, err
	}
	it := item{rec: r, from: q.head, next: pos{q.head.seq, q.head.off + n}}
	return it, nil
}

// skipSegment gives up the unread rest of the head segment: it is damaged.
func (q *queue) skipSegment() {
	s := q.headSeg()
	if s == nil {
		q.head, q.headDone = pos{q.segs[0].seq, 0}, 0
		return
	}
	q.sp.cnt.add(ReasonCorrupt, typeUnknown, 1)
	q.depth -= s.n - q.headDone
	if len(q.segs) == 1 {
		q.head.off, q.headDone = s.size, s.n
		q.depth = 0
		return
	}
	next := q.segs[1].seq
	q.dropFirst()
	q.head, q.headDone = pos{next, 0}, 0
	_ = q.writeCursor()
}

// advance moves the head past it. The caller holds mu.
func (q *queue) advance(it item) {
	if it.from != q.head {
		return
	}
	q.head, q.headDone = it.next, q.headDone+1
	q.depth--
	q.dirty = true
	q.acks++
	if s := q.headSeg(); s != nil && q.head.off >= s.size && len(q.segs) > 1 {
		q.normalize() // writes the cursor
		return
	}
	if q.acks >= persistEvery || time.Since(q.persisted) >= persistInterval {
		_ = q.writeCursor()
	}
}

// ack says the record has been delivered (or quarantined, or dropped for good): the head moves past it.
func (q *queue) ack(it item) {
	q.mu.Lock()
	q.advance(it)
	q.mu.Unlock()
}

// flush makes the cursor durable.
func (q *queue) flush() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.dirty {
		return nil
	}
	return q.writeCursor()
}

type queueState struct {
	depth  int
	bytes  int64
	oldest time.Time
}

func (q *queue) state() queueState {
	q.mu.Lock()
	defer q.mu.Unlock()
	st := queueState{depth: q.depth, bytes: q.bytes}
	if q.depth > 0 {
		if it, err := q.readHead(); err == nil {
			st.oldest = it.rec.Enqueued
		}
	}
	return st
}

func (q *queue) setBudget(b int64) {
	q.mu.Lock()
	q.budget = b
	q.mu.Unlock()
}

func (q *queue) used() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes
}

func (q *queue) close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	var err error
	if q.act != nil {
		err = q.act.Sync()
		if cerr := q.act.Close(); err == nil {
			err = cerr
		}
		q.act = nil
	}
	if q.rf != nil {
		_ = q.rf.Close()
		q.rf = nil
	}
	if q.dirty {
		if werr := q.writeCursor(); err == nil {
			err = werr
		}
	}
	return err
}

// readErr: the end of the file inside a record is a torn record; anything else is an I/O error that may pass.
func readErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTorn
	}
	return err
}
