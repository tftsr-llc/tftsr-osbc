// SPDX-License-Identifier: AGPL-3.0-only

// Package audit is the SBC's tamper-evident audit log (docs/API.md). Every record is one JSON line that carries the previous record's
// MAC and its own HMAC-SHA256 under a key only the service reads, so a record that is changed, removed or moved is found, and a
// checkpoint file (the last sequence number and MAC, itself HMAC'd) shows a log that was cut short. The first record names the log with
// a random id. A line is accepted only if it is byte for byte what the service writes, so no second reading of a line is possible.
//
// What this cannot do: someone who holds the key can forge a log, and someone who can write the directory can put back an older log
// together with its older checkpoint. An anchor (the sequence number and MAC of a record, kept somewhere else: Log.Head, then
// VerifyAnchored) and forwarding the records to a remote collector are what cover those.
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// Where the service keeps the log and the key (the installer creates both, 0700 and 0600).
const (
	DefaultDir     = "/var/lib/osbc/audit"
	DefaultKeyFile = "/etc/osbc/audit.key"
)

// File names under the audit directory.
const (
	LogFile        = "audit.log"
	CheckpointFile = "audit.chk"
)

// Results of an audited action.
const (
	ResultOK     = "ok"
	ResultDenied = "denied"
	ResultError  = "error"
)

// Bounds. A record is far below maxLine, so a line longer than that is not one of ours.
const (
	MinKeyLen  = 32
	MaxField   = 256
	MaxDetails = 16
	maxLine    = 1 << 20
	maxChk     = 4096
	// MaxRead bounds how many records Read returns.
	MaxRead = 1000
)

// Event is what a caller reports. Actor, Action and Result are required.
type Event struct {
	Actor  string            `json:"actor"`
	Role   string            `json:"role,omitempty"`
	Source string            `json:"source,omitempty"`
	Action string            `json:"action"`
	Target string            `json:"target,omitempty"`
	Result string            `json:"result"`
	Detail map[string]string `json:"detail,omitempty"`
}

// Record is a line of the log. The field order is the order of the MAC's input.
type Record struct {
	Seq    uint64            `json:"seq"`
	Time   time.Time         `json:"time"`
	Actor  string            `json:"actor"`
	Role   string            `json:"role,omitempty"`
	Source string            `json:"source,omitempty"`
	Action string            `json:"action"`
	Target string            `json:"target,omitempty"`
	Result string            `json:"result"`
	Detail map[string]string `json:"detail,omitempty"`
	Prev   string            `json:"prev"` // the previous record's MAC; for the first record the log's random id
	MAC    string            `json:"mac"`
}

type checkpoint struct {
	Seq  uint64 `json:"seq"`
	Last string `json:"last"`
	Chk  string `json:"chk"`
}

// Result is what Verify found.
type Result struct {
	Records int
	LastSeq uint64
	LastMAC string
}

// Anchor names a record by its sequence number and MAC. Kept outside the directory (a remote collector, a printout) it is what shows
// that a log was rolled back, which nothing inside the directory can.
type Anchor struct {
	Seq uint64
	MAC string
}

var now = func() time.Time { return time.Now().UTC() }

// Log appends records. One Log owns the directory (an advisory lock keeps a second writer out).
type Log struct {
	mu     sync.Mutex
	dir    string
	key    []byte
	f      *os.File
	seq    uint64
	last   string
	broken error
	write  func([]byte) (int, error)
	sync   func() error

	// Repaired is how many bytes of an unfinished last line (a write cut short by a crash, never checkpointed) Open removed. A caller
	// that audits itself records the repair.
	Repaired int
}

func checkKey(key []byte) error {
	if len(key) < MinKeyLen {
		return fmt.Errorf("audit: the key must be at least %d bytes", MinKeyLen)
	}
	return nil
}

func mac(key []byte, b []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func recordMAC(key []byte, r Record) (string, error) {
	r.MAC = ""
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return mac(key, b), nil
}

func checkpointMAC(key []byte, seq uint64, last string) string {
	return mac(key, []byte("checkpoint|"+strconv.FormatUint(seq, 10)+"|"+last))
}

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil { //nolint:gosec // the audit directory
		_ = d.Sync()
		_ = d.Close()
	}
}

// Open opens (creating it, with mode 0700 and 0600) the audit directory for appending. The log is verified first: one that does not
// verify, or that others can read or write, or that is a link, is refused, so a damaged log is never extended. An unfinished last line
// that was never checkpointed (a crash in the middle of a write) is cut off and reported in Repaired.
func Open(dir string, key []byte) (*Log, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 || !ownedByUs(fi) {
		return nil, fmt.Errorf("audit: %s must be a real directory, owned by the service and closed to others (mode 0700)", dir)
	}
	p := filepath.Join(dir, LogFile)
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // the audit directory is the service's own
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	fail := func(err error) (*Log, error) {
		_ = f.Close()
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ownedByUs(fi) {
		return fail(fmt.Errorf("audit: %s must be a regular file, owned by the service and closed to others (mode 0600)", p))
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits an int
		return fail(fmt.Errorf("audit: another process holds the log: %w", err))
	}
	removeStrays(dir)
	res, valid, err := verifyFile(f, dir, key, nil)
	if err != nil {
		return fail(fmt.Errorf("audit: the existing log does not verify, refusing to append to it: %w", err))
	}
	l := &Log{dir: dir, key: append([]byte(nil), key...), f: f, seq: res.LastSeq, last: res.LastMAC, write: f.Write, sync: f.Sync}
	if fi.Size() > valid {
		if err := f.Truncate(valid); err != nil {
			return fail(fmt.Errorf("audit: cutting off an unfinished record: %w", err))
		}
		if err := f.Sync(); err != nil {
			return fail(fmt.Errorf("audit: %w", err))
		}
		l.Repaired = int(fi.Size() - valid)
	}
	cp, err := readCheckpoint(dir, key)
	if err != nil {
		return fail(err)
	}
	switch {
	case res.Records == 0 && cp != nil:
		l.last = cp.Last // the log's id, written when the log was made
	case res.Records == 0:
		id := make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			return fail(fmt.Errorf("audit: %w", err))
		}
		l.last = hex.EncodeToString(id)
		// a checkpoint for the empty log (record 0, naming the log), so that a missing checkpoint is never a normal state
		if err := writeCheckpoint(dir, key, 0, l.last); err != nil {
			return fail(err)
		}
	case cp == nil || cp.Seq < res.LastSeq:
		// the service stopped between a record and its checkpoint: bring it up to date so the slack is not used up
		if err := writeCheckpoint(dir, key, res.LastSeq, res.LastMAC); err != nil {
			return fail(err)
		}
	}
	syncDir(dir)
	if l.Repaired > 0 {
		if _, err := l.Append(Event{Actor: "system", Action: "audit.repair", Result: ResultOK,
			Detail: map[string]string{"bytes": strconv.Itoa(l.Repaired)}}); err != nil {
			return fail(err)
		}
	}
	return l, nil
}

// removeStrays deletes the temporary checkpoint files a crash can leave behind.
func removeStrays(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".chk-") && e.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// Close releases the log.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Ready reports whether the log can take a record now: a log that stopped after a failure, or was closed, cannot. A caller that must not
// act without recording it asks first.
func (l *Log) Ready() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return errors.New("audit: the log is closed")
	}
	if l.broken != nil {
		return fmt.Errorf("audit: the log stopped after an earlier failure: %w", l.broken)
	}
	return nil
}

// Head returns the sequence number and MAC of the newest record: the anchor to keep somewhere else. On a log with no record yet it
// returns sequence number 0 and the log's id, which is not a record (VerifyAnchored refuses it).
func (l *Log) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.last
}

// clean refuses what could forge a line or a display: invalid UTF-8, the replacement character, and every rune that is not printable
// (controls, the C1 controls and NEL, line and paragraph separators, bidirectional overrides and other format characters, no-break
// spaces).
func clean(s string) error {
	if len(s) > MaxField {
		return fmt.Errorf("audit: a field is longer than %d bytes", MaxField)
	}
	if !utf8.ValidString(s) {
		return errors.New("audit: a field is not valid text")
	}
	for _, c := range s {
		if c == utf8.RuneError || !unicode.IsPrint(c) {
			return errors.New("audit: a field has a character that is not printable")
		}
	}
	return nil
}

// secretTokens are the words of a detail name that make its value a secret. A name is split into words at anything that is not a letter or
// digit and at a lower-to-upper case change (apiKey, new_password, secret-key), so "ping_interval", "bypass" or "keyword" are not hit
// by "pin", "pass" or "key". A masked value is gone for good: the mask is applied before the record's MAC.
var secretTokens = map[string]bool{"password": true, "passwd": true, "passphrase": true, "pass": true, "pwd": true, "pw": true, "pin": true,
	"token": true, "secret": true, "key": true, "credential": true, "credentials": true, "private": true, "auth": true, "authorization": true,
	"bearer": true, "cookie": true, "session": true, "otp": true, "ha1": true, "digest": true, "salt": true, "hash": true, "psk": true,
	"community": true, "sdes": true, "crypto": true, "inline": true, "apikey": true, "secretkey": true, "privatekey": true}

var secretSuffixes = []string{"password", "passwd", "passphrase", "token", "secret", "apikey"}

var secretValues = []string{"password=", "password:", "passwd=", "passphrase=", "secret=", "token=", "token:", "bearer ", "authorization:",
	"key=", "pwd=", "inline:", "a=crypto:"}

func words(name string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	var prev rune
	for _, c := range name {
		switch {
		case !unicode.IsLetter(c) && !unicode.IsDigit(c):
			flush()
		case unicode.IsUpper(c) && unicode.IsLower(prev):
			flush()
			cur = append(cur, c)
		default:
			cur = append(cur, c)
		}
		prev = c
	}
	flush()
	return out
}

func masked(name, value string) bool {
	for _, w := range words(name) {
		if secretTokens[w] {
			return true
		}
		for _, suf := range secretSuffixes {
			if strings.HasSuffix(w, suf) {
				return true
			}
		}
	}
	v := strings.ToLower(value)
	for _, w := range secretValues {
		if strings.Contains(v, w) {
			return true
		}
	}
	return false
}

// Unknown is what to record as the actor of a login by a name that is not a user: the name may be a password typed into the wrong box,
// so it is never logged as typed, and it is not a plain hash either (that could be tested against a list of passwords by anyone who can
// read the records): it is keyed with the log's key. The same name always gives the same stand-in, so repeated attempts can still be
// correlated.
func (l *Log) Unknown(name string) string {
	return "unknown:" + mac(l.key, []byte("unknown|"+name))[:12]
}

func validate(e Event) (map[string]string, error) {
	if e.Actor == "" || e.Action == "" {
		return nil, errors.New("audit: an event needs an actor and an action")
	}
	if e.Result != ResultOK && e.Result != ResultDenied && e.Result != ResultError {
		return nil, fmt.Errorf("audit: result must be %q, %q or %q", ResultOK, ResultDenied, ResultError)
	}
	for _, s := range []string{e.Actor, e.Role, e.Source, e.Action, e.Target} {
		if err := clean(s); err != nil {
			return nil, err
		}
	}
	if len(e.Detail) > MaxDetails {
		return nil, fmt.Errorf("audit: more than %d detail entries", MaxDetails)
	}
	var d map[string]string
	if len(e.Detail) > 0 {
		d = make(map[string]string, len(e.Detail))
	}
	for k, v := range e.Detail {
		if k == "" {
			return nil, errors.New("audit: a detail entry has no name")
		}
		if err := clean(k); err != nil {
			return nil, err
		}
		if err := clean(v); err != nil {
			return nil, err
		}
		if masked(k, v) {
			v = "***"
		}
		d[k] = v
	}
	return d, nil
}

// Check says whether an event would be accepted by Append, so that a caller can find out before it changes anything.
func Check(e Event) error {
	_, err := validate(e)
	return err
}

// SafeText makes arbitrary text fit an audit field: every character that is not printable becomes a space (runs of them one space), and
// it is cut to at most max bytes at a character boundary.
func SafeText(s string, max int) string {
	var b strings.Builder
	space := false
	for _, c := range strings.ToValidUTF8(s, " ") {
		if c == utf8.RuneError || !unicode.IsPrint(c) {
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		if b.Len()+utf8.RuneLen(c) > max {
			break
		}
		b.WriteRune(c)
	}
	return strings.TrimSpace(b.String())
}

// Append writes one event and returns the record. The record is on disk (fsync) and the checkpoint updated before it returns. A write
// that fails is cut back off the file, so the chain is not broken; a failed fsync leaves a record of unknown state, so the log refuses
// to go on until it is reopened.
func (l *Log) Append(e Event) (Record, error) {
	detail, err := validate(e)
	if err != nil {
		return Record{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return Record{}, errors.New("audit: the log is closed")
	}
	if l.broken != nil {
		return Record{}, fmt.Errorf("audit: the log stopped after an earlier failure: %w", l.broken)
	}
	r := Record{Seq: l.seq + 1, Time: now(), Actor: e.Actor, Role: e.Role, Source: e.Source, Action: e.Action, Target: e.Target,
		Result: e.Result, Detail: detail, Prev: l.last}
	if r.MAC, err = recordMAC(l.key, r); err != nil {
		return Record{}, err
	}
	line, err := json.Marshal(r)
	if err != nil {
		return Record{}, err
	}
	fi, err := l.f.Stat()
	if err != nil {
		l.broken = err
		return Record{}, fmt.Errorf("audit: %w", err)
	}
	off := fi.Size()
	if _, err := l.write(append(line, '\n')); err != nil {
		if terr := l.f.Truncate(off); terr != nil {
			l.broken = terr
		}
		return Record{}, fmt.Errorf("audit: %w", err)
	}
	if err := l.sync(); err != nil {
		l.broken = err
		return Record{}, fmt.Errorf("audit: the record may not have reached the disk: %w", err)
	}
	l.seq, l.last = r.Seq, r.MAC
	if err := writeCheckpoint(l.dir, l.key, r.Seq, r.MAC); err != nil {
		// the record is on disk but its checkpoint is not: the log stops, so the checkpoint cannot fall further behind, and the caller
		// is told the event is not safely logged. A restart brings the checkpoint up to date.
		l.broken = err
		return r, fmt.Errorf("audit: the record was written but its checkpoint was not: %w", err)
	}
	return r, nil
}

func writeCheckpoint(dir string, key []byte, seq uint64, last string) error {
	b, err := json.Marshal(checkpoint{Seq: seq, Last: last, Chk: checkpointMAC(key, seq, last)})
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
	if err := os.Rename(name, filepath.Join(dir, CheckpointFile)); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	ok = true
	syncDir(dir)
	return nil
}

// readCheckpoint returns nil when there is no checkpoint file.
func readCheckpoint(dir string, key []byte) (*checkpoint, error) {
	f, err := os.OpenFile(filepath.Join(dir, CheckpointFile), os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the audit directory is the service's own
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: the checkpoint: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("audit: the checkpoint is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxChk+1))
	if err != nil || len(b) > maxChk {
		return nil, errors.New("audit: the checkpoint cannot be read or is too large")
	}
	var c checkpoint
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("audit: the checkpoint is not valid: %w", err)
	}
	if !hmac.Equal([]byte(checkpointMAC(key, c.Seq, c.Last)), []byte(c.Chk)) {
		return nil, errors.New("audit: the checkpoint was changed (its MAC does not match)")
	}
	return &c, nil
}

func isLogID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

var errLineTooLong = errors.New("audit: a line is longer than any record we write")

// readLine reads up to the next newline without ever holding more than maxLine bytes.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		part, err := br.ReadSlice('\n')
		buf = append(buf, part...)
		if len(buf) > maxLine {
			return nil, errLineTooLong
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err
	}
}

// verifyFile checks the checkpoint (read before and after) and every complete line of f once. An unfinished last line is not a record
// yet and is ignored (Open cuts it off); valid is the number of bytes of complete, verified lines. The checkpoint read before the pass
// must name a record the log has (records are never removed, so a log that lacks it was cut short). The one read after the pass must be at
// most one record behind the log's end: the service writes the checkpoint right after each record, so anything older than that is an old
// checkpoint put back; a newer one is a record written while we read.
func verifyFile(f *os.File, dir string, key []byte, keep func(Record)) (Result, int64, error) {
	var res Result
	cp1, err := readCheckpoint(dir, key)
	if err != nil {
		return res, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		return res, 0, fmt.Errorf("audit: %w", err)
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f, 0, fi.Size()), 64*1024)
	var prev, firstPrev, atCP1, beforeLast string
	var valid int64
	for {
		line, err := readLine(br)
		if errors.Is(err, errLineTooLong) {
			return res, valid, fmt.Errorf("audit: record %d is longer than any record we write", res.Records+1)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break // an unfinished last line (len(line) > 0) is not a record yet
			}
			return res, valid, fmt.Errorf("audit: reading the log: %w", err)
		}
		n := res.Records + 1
		body := line[:len(line)-1]
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		var r Record
		if err := dec.Decode(&r); err != nil {
			return res, valid, fmt.Errorf("audit: record %d is not a record: %w", n, err)
		}
		if canon, err := json.Marshal(r); err != nil || !bytes.Equal(canon, body) {
			return res, valid, fmt.Errorf("audit: record %d is not written the way this log writes records", n)
		}
		if r.Seq != uint64(n) { //nolint:gosec // n counts lines
			return res, valid, fmt.Errorf("audit: record %d has sequence number %d (a record is missing or moved)", n, r.Seq)
		}
		if n == 1 {
			if !isLogID(r.Prev) {
				return res, valid, errors.New("audit: record 1 does not carry a log id")
			}
			firstPrev = r.Prev
		} else if r.Prev != prev {
			return res, valid, fmt.Errorf("audit: record %d does not follow the record before it", n)
		}
		want, err := recordMAC(key, r)
		if err != nil || !hmac.Equal([]byte(want), []byte(r.MAC)) {
			return res, valid, fmt.Errorf("audit: record %d was changed (its MAC does not match)", n)
		}
		beforeLast = prev
		prev = r.MAC
		valid += int64(len(line))
		res = Result{Records: n, LastSeq: r.Seq, LastMAC: r.MAC}
		if cp1 != nil && r.Seq == cp1.Seq {
			atCP1 = r.MAC
		}
		if keep != nil {
			keep(r)
		}
	}
	// the checkpoint named before the pass
	if cp1 != nil {
		switch {
		case cp1.Seq > res.LastSeq:
			return res, valid, fmt.Errorf("audit: the log ends at record %d but its checkpoint says %d (the log was cut short)", res.LastSeq, cp1.Seq)
		case cp1.Seq == 0 && res.Records > 0 && cp1.Last != firstPrev, cp1.Seq == 0 && !isLogID(cp1.Last):
			return res, valid, errors.New("audit: the checkpoint belongs to another log")
		case cp1.Seq > 0 && atCP1 != cp1.Last:
			return res, valid, fmt.Errorf("audit: record %d is not the one the checkpoint names", cp1.Seq)
		}
	}
	// the checkpoint now
	cp2, err := readCheckpoint(dir, key)
	if err != nil {
		return res, valid, err
	}
	if cp2 == nil {
		if cp1 == nil && res.Records == 0 {
			return res, valid, nil // a log with nothing in it yet (Open writes its checkpoint)
		}
		return res, valid, errors.New("audit: the checkpoint file is missing")
	}
	if res.LastSeq > 0 && cp2.Seq+1 < res.LastSeq {
		return res, valid, fmt.Errorf("audit: the checkpoint (record %d) is %d records behind the log: an old checkpoint was put back", cp2.Seq, res.LastSeq-cp2.Seq)
	}
	switch {
	case cp2.Seq == res.LastSeq && res.LastSeq > 0:
		if cp2.Last != res.LastMAC {
			return res, valid, fmt.Errorf("audit: record %d is not the one the checkpoint names", cp2.Seq)
		}
	case res.LastSeq > 0 && cp2.Seq+1 == res.LastSeq:
		want := beforeLast
		if cp2.Seq == 0 {
			want = firstPrev
		}
		if cp2.Last != want {
			return res, valid, fmt.Errorf("audit: record %d is not the one the checkpoint names", cp2.Seq)
		}
	case cp2.Seq == 0 && res.Records == 0 && !isLogID(cp2.Last):
		return res, valid, errors.New("audit: the checkpoint of an empty log does not name a log")
	}
	return res, valid, nil
}

func openRead(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, LogFile), os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the audit directory is the service's own
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("audit: the log is not a regular file")
	}
	return f, nil
}

// Verify walks the log and its checkpoint under the key and reports how many records there are, or the first one that does not fit. It
// may run while the service writes.
func Verify(dir string, key []byte) (Result, error) {
	return verify(dir, key, nil)
}

func verify(dir string, key []byte, keep func(Record)) (Result, error) {
	if err := checkKey(key); err != nil {
		return Result{}, err
	}
	f, err := openRead(dir)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = f.Close() }()
	res, _, err := verifyFile(f, dir, key, keep)
	return res, err
}

// VerifyAnchored is Verify, and also requires the log to contain the anchor's record: a log rolled back past it, or replaced, does not.
func VerifyAnchored(dir string, key []byte, a Anchor) (Result, error) {
	if a.Seq == 0 {
		return Result{}, errors.New("audit: an anchor names a record, and record numbers start at 1")
	}
	a.MAC = strings.ToLower(a.MAC)
	var found bool
	res, err := verify(dir, key, func(r Record) {
		if r.Seq == a.Seq && hmac.Equal([]byte(r.MAC), []byte(a.MAC)) {
			found = true
		}
	})
	if err != nil {
		return res, err
	}
	if !found {
		return res, fmt.Errorf("audit: the log does not contain record %d with the anchor's MAC (it was rolled back or replaced)", a.Seq)
	}
	return res, nil
}

// Read returns up to limit of the newest records, newest first. The log is verified first.
func Read(dir string, key []byte, limit int) ([]Record, error) {
	if limit < 1 || limit > MaxRead {
		return nil, fmt.Errorf("audit: limit must be 1 to %d", MaxRead)
	}
	var all []Record
	if _, err := verify(dir, key, func(r Record) {
		all = append(all, r)
		if len(all) > limit {
			all = all[1:]
		}
	}); err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- {
		out = append(out, all[i])
	}
	return out, nil
}

var _ io.Closer = (*Log)(nil)
