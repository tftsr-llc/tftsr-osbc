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

	RequestFile = "request.json"
	MetricsFile = "metrics.json" // the numbers of the charts, which only the management service has
	StatusFile  = "status.json"
	BundleFile  = "bundle.osbcsup"
)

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
}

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
	Now          func() time.Time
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
	now := c.now()
	if st.State == StateRunning && now.Sub(st.Started) > MaxRun+time.Minute {
		st.State, st.Detail = StateFailed, "it was interrupted"
	}
	if st.State == StateDone && now.After(st.Expires) {
		st = Status{State: StateNone}
	}
	if st.State != StateRunning {
		if at, ok := waiting(c.Spool); ok {
			w := Status{State: StateWaiting, Started: at}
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

// Ask leaves a request; metrics may be nil. The request gets its id here.
func (c Client) Ask(r Request, metrics []byte) (string, error) {
	id, err := NewID()
	if err != nil {
		return "", err
	}
	r.ID = id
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
		if err := WriteFile(root, MetricsFile, metrics); err != nil {
			return "", err
		}
	}
	if metrics == nil {
		_ = root.Remove(MetricsFile) // those of a request that was never made are not of this one
	}
	return id, WriteFile(root, RequestFile, b)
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
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}
