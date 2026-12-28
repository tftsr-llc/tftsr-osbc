// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"time"
)

// The history of a node on the other node of the pair (docs/HA-REPLICATION.md). The active node goes over its own records from the newest to the oldest (Walk), names them to the
// standby by their marks, is told which ones the standby lacks (Lack) and sends those (AdoptOld): after a restart, or for a standby that was rebuilt, nothing is sent that is there.

// MaxMarks is the most marks one request holds.
const MaxMarks = 4000

const (
	idBytes  = 12
	markSize = idBytes + 8
	// maxIndexed is how many identifiers the indexes of the closed files hold together before the one used least lately goes.
	maxIndexed = 400000
)

// Mark names a record: its identifier and when the call ended (Unix seconds), which says in which files it can be.
type Mark struct {
	ID  string
	End int64
}

type rawID [idBytes]byte

func rawOf(id string) (rawID, bool) {
	var r rawID
	if !validID(id) {
		return r, false
	}
	_, err := hex.Decode(r[:], []byte(id))
	return r, err == nil
}

// MarkBytes is the marks as they cross the link.
func MarkBytes(marks []Mark) []byte {
	out := make([]byte, 0, len(marks)*markSize)
	for _, m := range marks {
		id, _ := rawOf(m.ID)
		out = append(out, id[:]...)
		out = binary.BigEndian.AppendUint64(out, uint64(max(m.End, 0))) //nolint:gosec // not negative
	}
	return out
}

// ParseMarks reads what MarkBytes made.
func ParseMarks(b []byte) ([]Mark, error) {
	if len(b)%markSize != 0 || len(b)/markSize > MaxMarks {
		return nil, errors.New("cdr: the marks are not a list of marks, or too many")
	}
	out := make([]Mark, 0, len(b)/markSize)
	for ; len(b) > 0; b = b[markSize:] {
		end := binary.BigEndian.Uint64(b[idBytes:markSize])
		if end > maxEpoch {
			return nil, errors.New("cdr: a mark has a time out of range")
		}
		out = append(out, Mark{ID: hex.EncodeToString(b[:idBytes]), End: int64(end)})
	}
	return out, nil
}

// LackBytes is the answer to a list of marks: a bit for each, 1 for a record that is not there.
func LackBytes(lack []bool) []byte {
	out := make([]byte, (len(lack)+7)/8)
	for i, l := range lack {
		if l {
			out[i/8] |= 1 << (i % 8)
		}
	}
	return out
}

// ParseLack reads the answer to n marks.
func ParseLack(b []byte, n int) ([]bool, error) {
	if len(b) != (n+7)/8 {
		return nil, errors.New("cdr: the answer is not of the marks that were sent")
	}
	out := make([]bool, n)
	for i := range out {
		out[i] = b[i/8]&(1<<(i%8)) != 0
	}
	return out, nil
}

// Walk goes over the records of a store from the newest to the oldest, a file at a time: what it holds is the marks of one file.
type Walk struct {
	s     *Store
	files []fileInfo // still to read, the next one last
	marks []Mark     // of the file being given, newest first
}

// Walk starts at the newest record there is now.
func (s *Store) Walk() *Walk { return &Walk{s: s, files: s.files()} }

// Next gives the next marks, at most n; none at the end.
func (w *Walk) Next(n int) ([]Mark, error) {
	for len(w.marks) == 0 {
		if len(w.files) == 0 {
			return nil, nil
		}
		f := w.files[len(w.files)-1]
		w.files = w.files[:len(w.files)-1]
		if _, err := w.s.scan(f, func(r Record) bool {
			if r.SourceNode == "" { // what came from the other node goes back to nobody
				w.marks = append(w.marks, Mark{ID: r.ID, End: r.EndTime.Unix()})
			}
			return true
		}); err != nil {
			return nil, err
		}
		sort.SliceStable(w.marks, func(i, j int) bool {
			a, b := w.marks[i], w.marks[j]
			return a.End > b.End || a.End == b.End && a.ID < b.ID
		})
	}
	n = min(n, len(w.marks))
	out := w.marks[:n:n]
	w.marks = w.marks[n:]
	return out, nil
}

// Fetch gives the records of the marks for which lack is true, in the order of the marks. The files are listed again: the open one may have got its closed name since.
func (w *Walk) Fetch(marks []Mark, lack []bool) ([]Record, error) {
	at := map[Mark]int{} // by the end too: a record without its end can stand beside the one that has it
	var from, to int64
	for i, m := range marks {
		if i < len(lack) && lack[i] {
			if len(at) == 0 {
				from, to = m.End, m.End
			}
			at[m] = i
			from, to = min(from, m.End), max(to, m.End)
		}
	}
	if len(at) == 0 {
		return nil, nil
	}
	type found struct {
		i int
		r Record
	}
	var got []found
	files := w.s.files()
	for i := len(files) - 1; i >= 0 && len(at) > 0; i-- {
		f := files[i]
		if !f.open && (f.max < from || f.min > to) {
			continue
		}
		if _, err := w.s.scan(f, func(r Record) bool {
			m := Mark{r.ID, r.EndTime.Unix()}
			if i, ok := at[m]; ok {
				got = append(got, found{i, r})
				delete(at, m)
			}
			return len(at) > 0
		}); err != nil {
			return nil, err
		}
	}
	sort.Slice(got, func(i, j int) bool { return got[i].i < got[j].i })
	out := make([]Record, len(got))
	for i, g := range got {
		out[i] = g.r
	}
	return out, nil
}

// fileIndex is the identifiers one file holds.
type fileIndex struct {
	path string
	size int64 // of the file when it was read, and when it was written last: an open file that was closed has another one of its name after it
	mod  time.Time
	ids  map[rawID]struct{}
}

// indexOf gives the identifiers of the file, from what is remembered when the file has not changed since. The caller holds s.mu.
func (s *Store) indexOf(f fileInfo) (map[rawID]struct{}, error) {
	for i, x := range s.indexes {
		if x.path == f.path && x.size == f.size && x.mod.Equal(f.mod) {
			s.indexes = append(slices.Delete(s.indexes, i, i+1), x) // used last
			return x.ids, nil
		}
	}
	s.indexes = slices.DeleteFunc(s.indexes, func(x fileIndex) bool { return x.path == f.path })
	ids := map[rawID]struct{}{}
	if _, err := s.scan(f, func(r Record) bool {
		if id, ok := rawOf(r.ID); ok {
			ids[id] = struct{}{}
		}
		return true
	}); err != nil {
		return nil, err
	}
	total := len(ids)
	for _, x := range s.indexes {
		total += len(x.ids)
	}
	for len(s.indexes) > 0 && total > maxIndexed {
		total -= len(s.indexes[0].ids)
		s.indexes = slices.Delete(s.indexes, 0, 1)
	}
	s.indexes = append(s.indexes, fileIndex{f.path, f.size, f.mod, ids})
	return ids, nil
}

// Lack says for each mark whether this store lacks the record. One that the store would remove at once (past the retention, or older than all it holds while it is as large
// as it may be) is not lacking: it would be sent again for ever.
func (s *Store) Lack(marks []Mark) ([]bool, error) {
	if len(marks) > MaxMarks {
		return nil, errors.New("cdr: more marks than a request may hold")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lack := make([]bool, len(marks))
	raw := make([]rawID, len(marks))
	again := make([]bool, len(marks))
	files := s.files()
	oldest := s.o.Now().Add(-time.Duration(s.o.RetentionDays) * 24 * time.Hour).Unix()
	var total, first int64
	for _, f := range files {
		total += f.size
		if !f.open && (first == 0 || f.min < first) {
			first = f.min
		}
	}
	if total+s.o.MaxFileBytes > s.o.MaxTotalBytes {
		oldest = max(oldest, first)
	}
	left := 0
	for i, m := range marks {
		id, ok := rawOf(m.ID)
		if !ok {
			return nil, errors.New("cdr: a mark has no identifier")
		}
		raw[i] = id
		e, have := s.ids[m.ID]
		ended := have && e.Value.(held).lost && e.Value.(held).end != m.End // what is here does not know its end, and the other node has another one
		again[i] = ended
		if lack[i] = (!have || ended) && m.End >= oldest; lack[i] {
			left++
		}
	}
	for i := len(files) - 1; i >= 0 && left > 0; i-- {
		f := files[i]
		if !f.open && !slices.ContainsFunc(marks, func(m Mark) bool { return m.End >= f.min && m.End <= f.max }) {
			continue
		}
		ids, err := s.indexOf(f)
		if err != nil {
			return nil, err
		}
		for j := range marks {
			if _, have := ids[raw[j]]; lack[j] && have && !again[j] {
				lack[j] = false
				left--
			}
		}
	}
	return lack, nil
}

// AdoptOld takes records of the other node's past, newest first, which this store said it lacks. They go to files of their own, one for each day of their ends: in the file of the
// records of today they would live as long as those, past the retention.
func (s *Store) AdoptOld(recs []Record, peerNode string) (int, error) {
	if s.o.ReadOnly {
		return 0, errors.New("cdr: the store is read only")
	}
	good, err := s.peerRecords(recs, peerNode)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.old == nil {
		o := s.o
		old, err := openNamed(o, oldName)
		if err != nil {
			return 0, err
		}
		s.old = old
	}
	s.old.o = s.o // the limits as they are now
	oldest := s.o.Now().Add(-time.Duration(s.o.RetentionDays) * 24 * time.Hour)
	good = slices.DeleteFunc(good, func(r Record) bool { return r.EndTime.Before(oldest) }) // sent though it was not asked for: it would be removed at once
	day := func(r Record) int64 { return r.EndTime.Unix() / 86400 }
	n := 0
	for len(good) > 0 {
		k := 1
		for k < len(good) && day(good[k]) == day(good[0]) {
			k++
		}
		var fresh []Record
		for _, r := range good[:k] {
			if !s.has(r) {
				fresh = append(fresh, r)
			}
		}
		if len(fresh) > 0 {
			if err := s.old.ofDay(day(fresh[0])); err != nil {
				return n, err
			}
		}
		w, err := s.old.Append(fresh)
		n += w
		if err != nil {
			return n, err
		}
		good = good[k:]
	}
	return n, nil
}

// ofDay closes the open file when it holds records of another day.
func (s *Store) ofDay(day int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.open(0); err != nil {
		return err
	}
	if s.curSize > 0 && (s.curFirst/86400 != day || s.curLast/86400 != day) {
		return s.closeCurrent()
	}
	return nil
}
