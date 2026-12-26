// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// Where the management service leaves a request, and where the root helper (cmd/osbc-support) puts the bundle and its status: only root writes there, so what the
// service says of a bundle (its fingerprint, when it goes) is what the helper said.
const (
	DefaultSpool = "/var/spool/osbc-support" // 2770 osbc osbc
	DefaultState = "/var/lib/osbc-support"   // 2750 root osbc
	DefaultRun   = "/run/osbc-support"       // the RuntimeDirectory of osbc-support.service

	RequestFile = "request.json"
	StatusFile  = "status.json"
	BundleFile  = "bundle.osbcsup"
)

// metricsPrefix begins the names of the files with the numbers of the charts, which only the management service has: each is of one request.
const metricsPrefix = "metrics-"

// MetricsFile is the file with the numbers of the charts of a request.
func MetricsFile(id string) string { return metricsPrefix + id + ".json" }

// IsMetricsFile says that a file in the spool is one.
func IsMetricsFile(name string) bool { return strings.HasPrefix(name, metricsPrefix) }

const (
	DefaultWindow = 2 * time.Hour
	MaxWindow     = 7 * 24 * time.Hour
	Keep          = 24 * time.Hour // a bundle is deleted after this
	MaxRun        = 15 * time.Minute
	MaxText       = 4000 // characters of each of the texts of the person
	MaxMetrics    = 16 << 20
	MaxBundle     = 256 << 20 // bytes of the finished file

	maxRequest = 128 << 10
	maxStatus  = 512 << 10
	// slowStart is how long a request may wait before the service says that the helper does not run.
	slowStart = 30 * time.Second
)

// The actions of a request.
const (
	ActionMake   = "make"
	ActionDelete = "delete"
)

// Request is what the helper is asked for. Nothing in it names a file or a program.
type Request struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	By     string `json:"by"`
	// From and To are the time the logs and records are taken of.
	From     time.Time `json:"from,omitzero"`
	To       time.Time `json:"to,omitzero"`
	CallID   string    `json:"call_id,omitempty"`
	What     string    `json:"what,omitempty"`
	When     string    `json:"when,omitempty"`
	Expected string    `json:"expected,omitempty"`
}

var idRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Check says what is wrong with a request, in words for the person who made it.
func (r Request) Check(now time.Time) error {
	if !idRE.MatchString(r.ID) || !plainLine(r.By, 200) || r.By == "" {
		return errors.New("the request has no proper id or name")
	}
	switch r.Action {
	case ActionDelete:
		return nil
	case ActionMake:
	default:
		return errors.New("the action is make or delete")
	}
	switch {
	case r.From.IsZero() || r.To.IsZero() || !r.From.Before(r.To):
		return errors.New("the time begins before it ends")
	case r.To.Sub(r.From) > MaxWindow:
		return fmt.Errorf("the time is at most %d days", int(MaxWindow/(24*time.Hour)))
	case r.From.After(now):
		return errors.New("the time begins in the future")
	case !plainLine(r.CallID, 255):
		return errors.New("the Call-ID is one line of at most 255 characters")
	}
	for name, s := range map[string]string{"what happened": r.What, "when it happened": r.When, "what you expected": r.Expected} {
		if utf8.RuneCountInString(s) > MaxText || !utf8.ValidString(s) || strings.ContainsFunc(s, func(c rune) bool { return unicode.IsControl(c) && c != '\n' && c != '\r' && c != '\t' }) {
			return fmt.Errorf("%s is a text of at most %d characters", name, MaxText)
		}
	}
	return nil
}

func plainLine(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// The states of a bundle.
const (
	StateNone    = "none"
	StateWaiting = "waiting" // asked for, and the helper has not begun
	StateRunning = "running"
	StateDone    = "done"
	StateFailed  = "failed"
)

// PartReport is what became of a part.
type PartReport struct {
	ID    string `json:"id"`
	Files int    `json:"files"`
	Bytes int64  `json:"bytes"`
	// Removed is how many places were cut because they held a secret or looked like one.
	Removed int `json:"removed,omitempty"`
	// Notes say what is missing and why.
	Notes []string `json:"notes,omitempty"`
}

// Status is what the helper says of the bundle of this node.
type Status struct {
	State   string    `json:"state"`
	ID      string    `json:"id,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	By      string    `json:"by,omitempty"`
	From    time.Time `json:"from,omitzero"`
	To      time.Time `json:"to,omitzero"`
	CallID  string    `json:"call_id,omitempty"`
	Part    string    `json:"part,omitempty"` // the part that is being collected
	Started time.Time `json:"started,omitzero"`
	Ended   time.Time `json:"ended,omitzero"`
	Expires time.Time `json:"expires,omitzero"`
	// Name is the name the file is downloaded as; Size and SHA256 are of the finished file.
	Name   string `json:"name,omitempty"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
	// TestKey says that this build seals for the test key, which everybody can open.
	TestKey bool         `json:"test_key,omitempty"`
	Parts   []PartReport `json:"parts,omitempty"`
	// Ends is what became of the last requests, the newest last: also of one that was refused while an older bundle stays, and of one that another followed at once.
	Ends []End `json:"ends,omitempty"`
}

// End is what became of a request for a bundle.
type End struct {
	ID     string    `json:"id"`
	By     string    `json:"by,omitempty"`
	State  string    `json:"state"` // done or failed
	Detail string    `json:"detail,omitempty"`
	Size   int64     `json:"size,omitempty"`
	SHA256 string    `json:"sha256,omitempty"`
	At     time.Time `json:"at,omitzero"`
}

const maxEnds = 50

// End adds what the status says now to the ends.
func (s *Status) End() {
	e := End{ID: s.ID, By: s.By, State: s.State, Detail: s.Detail, Size: s.Size, SHA256: s.SHA256, At: s.Ended}
	s.Ends = append(slices.Clone(s.Ends), e)
	if len(s.Ends) > maxEnds {
		s.Ends = s.Ends[len(s.Ends)-maxEnds:]
	}
}

// EndOf is what became of the request with an id.
func (s Status) EndOf(id string) (End, bool) {
	for _, e := range slices.Backward(s.Ends) {
		if e.ID == id {
			return e, true
		}
	}
	if s.ID == id && (s.State == StateDone || s.State == StateFailed) {
		return End{ID: id, By: s.By, State: s.State, Detail: s.Detail, Size: s.Size, SHA256: s.SHA256, At: s.Ended}, true
	}
	return End{}, false
}

// Refused is the last request when it failed before the bundle that is here had to go for it.
func (s Status) Refused() *End {
	if n := len(s.Ends); s.State == StateDone && n > 0 && s.Ends[n-1].State == StateFailed && s.Ends[n-1].ID != s.ID {
		return &s.Ends[n-1]
	}
	return nil
}

// Interrupted is said of a bundle whose helper ended without a word: the SBC lost its power, or the helper was killed.
const Interrupted = "it was interrupted"

// FileName is the name of a bundle: the time and the beginning of its id, which tell two of them apart. The name of the SBC is not in it, because the name of a file
// is seen by everyone it is sent through; the status and the bundle say which SBC it is of.
func FileName(started time.Time, id string) string {
	return "osbc-support-" + started.UTC().Format("20060102-150405") + "-" + id[:8] + ".osbcsup"
}

// ErrBusy says that a bundle is being made.
var ErrBusy = errors.New("support: a bundle is being made")

// ErrNoBundle says that there is none to download.
var ErrNoBundle = errors.New("support: there is no bundle")

// Client is the side of whoever asks: the management service, or root on the command line.
type Client struct {
	Spool, State string
	// Run is a folder that is there while the helper works and gone when it ended, however it ended ("" when nobody can tell): a bundle that is "being made" without it
	// is not.
	Run string
	Now func() time.Time
}

func (c Client) working() bool {
	if c.Run == "" {
		return true
	}
	_, err := os.Stat(c.Run)
	return !errors.Is(err, fs.ErrNotExist)
}

func (c Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Status reads what the helper last said.
func (c Client) Status() (Status, error) {
	st, err := ReadStatus(c.State)
	if err != nil {
		return Status{}, err
	}
	if st.State == StateRunning && !c.working() { // it can have ended between the two: what it said last counts
		if st, err = ReadStatus(c.State); err != nil {
			return Status{}, err
		}
	}
	now := c.now()
	if st.State == StateRunning && (now.Sub(st.Started) > MaxRun+time.Minute || !c.working()) {
		st.State, st.Detail, st.Part = StateFailed, Interrupted, ""
	}
	if st.State == StateDone && now.After(st.Expires) {
		st = Status{State: StateNone, Ends: st.Ends}
	}
	if st.State != StateRunning {
		if at, ok := waiting(c.Spool); ok {
			w := Status{State: StateWaiting, Started: at, Ends: st.Ends}
			if now.Sub(at) > slowStart {
				w.Detail = "the helper has not begun: is osbc-support.path running?"
			}
			return w, nil
		}
	}
	return st, nil
}

// waiting says since when a request lies in the spool.
func waiting(spool string) (time.Time, bool) {
	r, err := os.OpenRoot(spool)
	if err != nil {
		return time.Time{}, false
	}
	defer func() { _ = r.Close() }()
	fi, err := r.Lstat(RequestFile)
	if err != nil {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}

// Pending is the request that waits, if there is one that can be read.
func (c Client) Pending() (Request, bool) {
	root, err := os.OpenRoot(c.Spool)
	if err != nil {
		return Request{}, false
	}
	defer func() { _ = root.Close() }()
	b, err := ReadFile(root, RequestFile, MaxRequest)
	if err != nil {
		return Request{}, false
	}
	r, err := ParseRequest(b, c.now())
	return r, err == nil
}

// Ask leaves a request; metrics may be nil. The request gets its id here, when it has none.
func (c Client) Ask(r Request, metrics []byte) (string, error) {
	if r.ID == "" {
		id, err := NewID()
		if err != nil {
			return "", err
		}
		r.ID = id
	}
	if err := r.Check(c.now()); err != nil {
		return "", err
	}
	st, err := c.Status()
	if err == nil && (st.State == StateRunning || st.State == StateWaiting) {
		return "", ErrBusy
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(c.Spool)
	if err != nil {
		return "", errors.New("support: this SBC has no folder for support bundles")
	}
	defer func() { _ = root.Close() }()
	if metrics != nil && r.Action == ActionMake && len(metrics) <= MaxMetrics {
		if err := WriteFile(root, MetricsFile(r.ID), metrics); err != nil {
			return "", err
		}
	}
	if err := writeFile(root, RequestFile, b, true); err != nil {
		_ = root.Remove(MetricsFile(r.ID))
		if errors.Is(err, fs.ErrExist) { // another request came at the same moment
			return "", ErrBusy
		}
		return "", err
	}
	return r.ID, nil
}

// Open opens the finished bundle.
func (c Client) Open() (*os.File, Status, error) {
	st, err := c.Status()
	if err != nil {
		return nil, st, err
	}
	if st.State != StateDone {
		return nil, st, ErrNoBundle
	}
	root, err := os.OpenRoot(c.State)
	if err != nil {
		return nil, st, ErrNoBundle
	}
	defer func() { _ = root.Close() }()
	f, err := openPlain(root, BundleFile, MaxBundle)
	if err != nil {
		return nil, st, ErrNoBundle
	}
	if fi, err := f.Stat(); err != nil || fi.Size() != st.Size {
		_ = f.Close()
		return nil, st, ErrNoBundle // it was replaced between the two
	}
	return f, st, nil
}

// ReadStatus reads the status in a folder. No status is the state none.
func ReadStatus(dir string) (Status, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return Status{State: StateNone}, nil
	}
	if err != nil {
		return Status{}, errors.New("support: the folder of the support bundles cannot be read")
	}
	defer func() { _ = root.Close() }()
	b, err := ReadFile(root, StatusFile, maxStatus)
	if errors.Is(err, fs.ErrNotExist) {
		return Status{State: StateNone}, nil
	}
	var st Status
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err != nil || st.State == "" {
		return Status{}, errors.New("support: the status of the support bundle cannot be read")
	}
	return st, nil
}

// ParseRequest reads a request strictly.
func ParseRequest(b []byte, now time.Time) (Request, error) {
	var r Request
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, errors.New("support: the request is not valid")
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return r, errors.New("support: the request has something after its end")
	}
	return r, r.Check(now)
}

// NewID makes the id of a request.
func NewID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// MaxRequest is the size of the largest request that is read.
const MaxRequest = maxRequest

// openPlain opens a plain file of at most max bytes: no link, and no pipe that would block.
func openPlain(root *os.Root, name string, max int64) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		_ = f.Close()
		return nil, errors.New("support: not a plain file of a size that is read")
	}
	return f, nil
}

// ReadFile reads a plain file of at most max bytes.
func ReadFile(root *os.Root, name string, max int64) ([]byte, error) {
	f, err := openPlain(root, name, max)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, max))
}

// WriteFile makes name hold body: a temporary file, renamed. Mode 0640: the group of the folder reads it.
func WriteFile(root *os.Root, name string, body []byte) error {
	return writeFile(root, name, body, false)
}

// writeFile is WriteFile; alone says that a file that is there stays, and is an error (fs.ErrExist): whoever makes the name first has it.
func writeFile(root *os.Root, name string, body []byte, alone bool) error {
	id, err := NewID()
	if err != nil {
		return err
	}
	tmp := ".tmp-" + id
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	if err = f.Chmod(0o640); err == nil {
		_, err = f.Write(body)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && alone {
		if err = root.Link(tmp, name); err == nil {
			_ = root.Remove(tmp) // (one that stays is swept)
			return nil
		}
	} else if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}
