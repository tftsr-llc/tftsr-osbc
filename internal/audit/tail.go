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
	"os"
	"path/filepath"
)

// MaxBatch bounds how many records RecordsAfter returns.
const MaxBatch = 1000

// PrunedError says that the records a caller asked for were removed by a prune: First is the oldest record the log still has and
// PrevMAC the MAC of the record before it (the signed base), with which the caller can start again from First.
type PrunedError struct {
	First   uint64
	PrevMAC string
}

func (e *PrunedError) Error() string {
	return fmt.Sprintf("audit: the records before %d were removed by a prune", e.First)
}

// Sign seals data with the log's key: an HMAC over the label and the parts, each with its length, so that a caller (the forwarder's
// position file) can show that what it reads back is what it wrote.
func (l *Log) Sign(label string, parts ...string) string { return SignWith(l.key, label, parts...) }

// SignWith is Sign for a caller that holds the key and not the log (a host command that reads a sealed file).
func SignWith(key []byte, label string, parts ...string) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%d:%s", len(label), label)
	for _, p := range parts {
		fmt.Fprintf(&b, "|%d:%s", len(p), p)
	}
	return mac(key, b.Bytes())
}

// Changed returns a channel that holds a signal after records were written since it was last received from: one signal covers any
// number of records. There is one consumer.
func (l *Log) Changed() <-chan struct{} { return l.changed }

func (l *Log) signal() {
	select {
	case l.changed <- struct{}{}:
	default:
	}
}

// tailCursor remembers where the last batch ended, so that the next one starts there and does not count the lines before it again.
type tailCursor struct {
	seq  uint64 // the sequence number of the next record
	name string
	info os.FileInfo
	off  int64 // where that record begins in the file
}

// RecordsAfter returns up to max records that follow record after, oldest first, for a caller that ships them elsewhere. Each record is
// checked against its MAC and against the record before it, and prevMAC must be the MAC of record after (the caller's last record that
// was sent; empty exactly when after is 0), so a log that was changed behind the caller, or a position that does not belong to this log,
// is found and nothing is returned from it. A position the log no longer has is a *PrunedError; one past its end is an error. It holds
// the log's lock while it reads, so a batch is small, and it continues where the last batch ended when it can.
func (l *Log) RecordsAfter(after uint64, prevMAC string, max int) ([]Record, error) {
	if max < 1 || max > MaxBatch {
		return nil, fmt.Errorf("audit: a batch is 1 to %d records", MaxBatch)
	}
	if (after == 0) != (prevMAC == "") {
		return nil, errors.New("audit: a position past the start of the log names the MAC of its record, and the start of the log names none")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil, errors.New("audit: the log is closed")
	}
	if after > l.seq {
		return nil, fmt.Errorf("audit: record %d is past the end of the log (%d)", after, l.seq)
	}
	if after == l.seq {
		if after > 0 && prevMAC != l.last {
			return nil, fmt.Errorf("audit: the MAC given for record %d is not the log's", after)
		}
		return nil, nil
	}
	b, err := readBase(l.dir, l.key)
	if err != nil {
		return nil, err
	}
	oldest, oldestPrev := uint64(1), ""
	if b != nil {
		oldest, oldestPrev = b.Seq+1, b.Last
	}
	if after+1 < oldest {
		return nil, &PrunedError{First: oldest, PrevMAC: oldestPrev}
	}
	if after+1 == oldest && prevMAC != oldestPrev {
		return nil, fmt.Errorf("audit: the MAC given for record %d is not the one the log starts after", after)
	}
	if c := l.tail; c != nil && c.seq == after+1 {
		if out, ok := l.readCursor(c, after, prevMAC, max); ok {
			l.tailReuse++
			return out, nil
		}
	}
	return l.scanFrom(after, prevMAC, max, b, oldest)
}

// readCursor continues at the cursor; ok is false when the cursor does not fit any more (the file was rotated away, the record there is not
// the one expected), and the caller scans.
func (l *Log) readCursor(c *tailCursor, after uint64, prevMAC string, max int) ([]Record, bool) {
	fh, err := openRead(l.dir, c.name)
	if err != nil {
		return nil, false
	}
	defer func() { _ = fh.Close() }()
	fi, err := fh.Stat()
	if err != nil || !os.SameFile(fi, c.info) {
		return nil, false
	}
	recs, end, err := readFrom(fh, after+1, after+1, max, prevMAC, l.key, false, c.name != LogFile, c.off)
	if err != nil || len(recs) == 0 {
		return nil, false
	}
	last := recs[len(recs)-1]
	l.tail = &tailCursor{seq: last.Seq + 1, name: c.name, info: fi, off: end}
	return recs, true
}

// scanFrom finds the file that holds record after+1 and reads from there on, across files.
func (l *Log) scanFrom(after uint64, prevMAC string, max int, b *base, oldest uint64) ([]Record, error) {
	segs, err := Segments(l.dir)
	if err != nil {
		return nil, err
	}
	type file struct {
		name  string
		first uint64
	}
	var files []file
	for _, s := range segs {
		if b == nil || s.FirstSeq > b.Seq {
			files = append(files, file{s.Name, s.FirstSeq})
		}
	}
	files = append(files, file{LogFile, l.activeFirst})
	start := 0
	for i, f := range files {
		if f.first <= after+1 {
			start = i
		}
	}
	prev, want := prevMAC, after+1
	var out []Record
	var cursor *tailCursor
	for _, f := range files[start:] {
		fh, err := openRead(l.dir, f.name)
		if err != nil {
			return nil, err
		}
		fi, serr := fh.Stat()
		recs, end, err := readFrom(fh, f.first, want, max-len(out), prev, l.key, oldest == 1 && after == 0, f.name != LogFile, 0)
		_ = fh.Close()
		if err != nil {
			return nil, err
		}
		if serr == nil {
			next := want
			if len(recs) > 0 {
				next = recs[len(recs)-1].Seq + 1
			}
			cursor = &tailCursor{seq: next, name: f.name, info: fi, off: end}
		}
		for _, r := range recs {
			out = append(out, r)
			prev, want = r.MAC, r.Seq+1
		}
		if len(out) >= max {
			break
		}
	}
	if len(out) > 0 && cursor != nil {
		l.tail = cursor
	}
	return out, nil
}

// readFrom reads the complete lines of f, whose first record is number first, and returns up to max records starting at number want, and
// the offset where the next record begins. A cursor gives the offset of record want to start at. A sealed file must end in a complete
// line: one that does not was cut short, and the records after it would be skipped silently.
func readFrom(f *os.File, first, want uint64, max int, prev string, key []byte, startOfLog, sealed bool, startOff int64) ([]Record, int64, error) {
	seq, off := first, int64(0)
	if startOff > 0 {
		if _, err := f.Seek(startOff, io.SeekStart); err != nil {
			return nil, 0, fmt.Errorf("audit: %w", err)
		}
		seq, off = want, startOff
	}
	br := bufio.NewReaderSize(f, 64*1024)
	var out []Record
	for len(out) < max {
		line, err := readLine(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if sealed && len(line) > 0 {
					return nil, 0, fmt.Errorf("audit: %s ends in an unfinished record", filepath.Base(f.Name()))
				}
				return out, off, nil // an unfinished last line of the active file is not a record yet
			}
			return nil, 0, fmt.Errorf("audit: reading %s: %w", filepath.Base(f.Name()), err)
		}
		if seq < want {
			seq++ // lines are numbered by position, so the ones before the wanted record are only counted
			off += int64(len(line))
			continue
		}
		body := line[:len(line)-1]
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		var r Record
		if err := dec.Decode(&r); err != nil {
			return nil, 0, fmt.Errorf("audit: record %d is not a record: %w", seq, err)
		}
		if canon, err := json.Marshal(r); err != nil || !bytes.Equal(canon, body) {
			return nil, 0, fmt.Errorf("audit: record %d is not written the way this log writes records", seq)
		}
		if r.Seq != seq || r.Seq != want+uint64(len(out)) {
			return nil, 0, fmt.Errorf("audit: record %d has sequence number %d", seq, r.Seq)
		}
		switch {
		case prev != "" && r.Prev != prev:
			return nil, 0, fmt.Errorf("audit: record %d does not follow the record before it", seq)
		case prev == "" && !startOfLog:
			return nil, 0, fmt.Errorf("audit: record %d follows no known record", seq)
		case prev == "" && !isLogID(r.Prev):
			return nil, 0, errors.New("audit: record 1 does not carry a log id")
		}
		want2, err := recordMAC(key, r)
		if err != nil || !hmac.Equal([]byte(want2), []byte(r.MAC)) {
			return nil, 0, fmt.Errorf("audit: record %d was changed (its MAC does not match)", seq)
		}
		out = append(out, r)
		prev = r.MAC
		seq++
		off += int64(len(line))
	}
	return out, off, nil
}
