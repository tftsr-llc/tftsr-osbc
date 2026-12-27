// SPDX-License-Identifier: AGPL-3.0-only

// Package upgradeweb is how the management service hands a release image to the root helper that upgrades the host (docs/UPGRADE.md, "From the web
// interface"). The service holds no privilege: it only stages the image in a spool directory of its own and leaves a request. The helper
// (cmd/osbc-upgrade-web) takes a copy of the image into a directory only root can write, checks that it is the image the request names, mounts that copy
// read-only (nodev, nosuid, noexec) and runs osbc-upgrade verify or apply on it. osbc-upgrade is the only judge of the image: it checks the signature
// of the release against the keys installed on the host. Nothing here fetches software, and nothing here decides whether an image is good.
package upgradeweb

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/tftsr-llc/tftsr-osbc/internal/upgrade"
)

// File names in the spool and limits.
const (
	RequestFile = "request.json"
	StatusFile  = "status.json"
	PartFile    = "medium.part"
	MediumFile  = "medium.iso"
	metaFile    = "medium.json"

	MaxRequest     = 4096
	MaxStatus      = 256 << 10
	MaxChunk       = 8 << 20
	DefaultMaxSize = 4 << 30
	MaxDrainWait   = 24 * 3600
	maxOutputLines = 200
	maxLineLen     = 400
)

// The operations a request may ask for.
const (
	OpVerify = "verify"
	OpApply  = "apply"
)

// The states a status may be in.
const (
	StateNone     = "none"
	StateRunning  = "running"
	StateVerified = "verified"
	StateDone     = "done"
	StateFailed   = "failed"
)

// Errors of the staging.
var (
	ErrNotBegun   = errors.New("upgradeweb: no upload was begun")
	ErrOffset     = errors.New("upgradeweb: the chunk does not follow the last one")
	ErrTooBig     = errors.New("upgradeweb: the image is larger than this host takes")
	ErrNoMedium   = errors.New("upgradeweb: no image is staged")
	ErrWrongImage = errors.New("upgradeweb: that is not the image that is staged")
	ErrBusy       = errors.New("upgradeweb: a request is waiting or running")
)

var (
	idRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Medium is a staged image: what the service saw while it was written.
type Medium struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Request is what the service leaves for the helper.
type Request struct {
	ID     string `json:"id"`
	Op     string `json:"op"`
	SHA256 string `json:"sha256"`
	// DrainWaitSeconds is how long an apply waits for calls to end (0: the tool's default); DropCalls ends the calls left when the wait is over.
	DrainWaitSeconds int  `json:"drain_wait_seconds,omitempty"`
	DropCalls        bool `json:"drop_calls,omitempty"`
	// ForceAccepted is the phrase that a person typed to force an apply (upgrade.ForcePhrase); empty: not forced.
	ForceAccepted string `json:"force_accepted,omitempty"`
	// ForceBy and ForceFrom are who forced it and from where, for the journal (the record that counts is the audit log's).
	ForceBy   string `json:"force_by,omitempty"`
	ForceFrom string `json:"force_from,omitempty"`
}

// maxWho bounds ForceBy and ForceFrom.
const maxWho = 64

// maxForceAge is how old a forced request may be when it is taken up: one that waited longer (the host went down first) is not what the person accepted.
const maxForceAge = 5 * time.Minute

// forceOK says whether the force of a request is one that is taken: none, or an apply with its phrase.
func (r Request) forceOK() bool {
	if len(r.ForceBy) > maxWho || len(r.ForceFrom) > maxWho {
		return false
	}
	return r.ForceAccepted == "" && r.ForceBy == "" && r.ForceFrom == "" || r.Op == OpApply && r.ForceAccepted == upgrade.ForcePhrase
}

// Status is what the helper says of the last request, for people to read.
type Status struct {
	State   string     `json:"state"`
	Op      string     `json:"op,omitempty"`
	ID      string     `json:"id,omitempty"`
	SHA256  string     `json:"sha256,omitempty"`
	Started *time.Time `json:"started,omitempty"`
	Ended   *time.Time `json:"ended,omitempty"`
	Detail  string     `json:"detail,omitempty"`
	// Test says that the image is a test medium: it can carry the keys of development.
	Test bool `json:"test,omitempty"`
	// Output is the end of what osbc-upgrade printed.
	Output []string `json:"output,omitempty"`
}

func validState(s string) bool {
	switch s {
	case StateRunning, StateVerified, StateDone, StateFailed:
		return true
	}
	return false
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ---- the service's side -------------------------------------------------------------------------

// Stager is the management service's side: it writes the image into the spool in chunks and leaves a request.
type Stager struct {
	Dir     string
	MaxSize int64 // DefaultMaxSize when zero
	mu      sync.Mutex
}

func (s *Stager) max() int64 {
	if s.MaxSize > 0 {
		return s.MaxSize
	}
	return DefaultMaxSize
}

func (s *Stager) open() (*os.Root, error) { return os.OpenRoot(s.Dir) }

func (s *Stager) requestWaiting(root *os.Root) bool {
	_, err := root.Lstat(RequestFile)
	return err == nil
}

// Begin starts an upload: a staged image, or an upload that was not finished, is forgotten. It refuses while a request waits.
func (s *Stager) Begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if s.requestWaiting(root) || s.running(root) {
		return ErrBusy
	}
	for _, n := range []string{PartFile, MediumFile, metaFile} {
		if err := root.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	f, err := root.OpenFile(PartFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Discard forgets the staged image or the upload; it refuses while a request waits or runs.
func (s *Stager) Discard() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if s.requestWaiting(root) || s.running(root) {
		return ErrBusy
	}
	for _, n := range []string{PartFile, MediumFile, metaFile} {
		if err := root.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Append adds a chunk at offset, which must be the size so far. It returns the new size.
func (s *Stager) Append(offset int64, data []byte) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(data) == 0 || len(data) > MaxChunk {
		return 0, fmt.Errorf("upgradeweb: a chunk is 1 byte to %d bytes", MaxChunk)
	}
	root, err := s.open()
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(PartFile, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, ErrNotBegun
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return 0, errors.New("upgradeweb: the upload is not a regular file")
	}
	if fi.Size() != offset {
		return fi.Size(), ErrOffset
	}
	if offset+int64(len(data)) > s.max() {
		return fi.Size(), ErrTooBig
	}
	if _, err := f.Write(data); err != nil {
		return 0, err
	}
	return offset + int64(len(data)), nil
}

// Finish ends the upload: the image is hashed and kept as the staged image.
func (s *Stager) Finish() (Medium, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if err != nil {
		return Medium{}, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(PartFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return Medium{}, ErrNotBegun
	}
	if err != nil {
		return Medium{}, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, s.max()+1))
	_ = f.Close()
	if err != nil {
		return Medium{}, err
	}
	if n == 0 {
		return Medium{}, errors.New("upgradeweb: the image is empty")
	}
	if n > s.max() {
		return Medium{}, ErrTooBig
	}
	m := Medium{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}
	meta, _ := json.Marshal(m)
	if err := writeFile(root, metaFile, meta); err != nil {
		return Medium{}, err
	}
	if err := root.Rename(PartFile, MediumFile); err != nil {
		return Medium{}, err
	}
	return m, nil
}

// Medium says which image is staged.
func (s *Stager) Medium() (Medium, error) {
	root, err := s.open()
	if err != nil {
		return Medium{}, err
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(MediumFile)
	if err != nil || !fi.Mode().IsRegular() {
		return Medium{}, ErrNoMedium
	}
	b, err := readSmall(root, metaFile, 512)
	if err != nil {
		return Medium{}, ErrNoMedium
	}
	var m Medium
	if err := json.Unmarshal(b, &m); err != nil || !shaRE.MatchString(m.SHA256) || m.Size != fi.Size() {
		return Medium{}, ErrNoMedium
	}
	return m, nil
}

// Uploading says how many bytes of an upload that is not finished are there (ok false when none is).
func (s *Stager) Uploading() (int64, bool) {
	root, err := s.open()
	if err != nil {
		return 0, false
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(PartFile)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, false
	}
	return fi.Size(), true
}

// Ask leaves a request for the helper. sha must be the hash of the staged image: a request is for one image only.
func (s *Stager) Ask(r Request) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Op != OpVerify && r.Op != OpApply {
		return "", errors.New("upgradeweb: the operation is verify or apply")
	}
	if r.DrainWaitSeconds < 0 || r.DrainWaitSeconds > MaxDrainWait {
		return "", fmt.Errorf("upgradeweb: the wait for calls is 0 to %d seconds", MaxDrainWait)
	}
	r.ForceBy, r.ForceFrom = upgrade.CleanLine(r.ForceBy, maxWho), upgrade.CleanLine(r.ForceFrom, maxWho)
	if !r.forceOK() {
		return "", errors.New("upgradeweb: an upgrade is forced only with its phrase")
	}
	m, err := s.Medium()
	if err != nil {
		return "", err
	}
	if r.SHA256 != m.SHA256 {
		return "", ErrWrongImage
	}
	id, err := newID()
	if err != nil {
		return "", err
	}
	r.ID = id
	body, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	root, err := s.open()
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	if s.requestWaiting(root) || s.running(root) {
		return "", ErrBusy
	}
	if err := writeFile(root, RequestFile, body); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Stager) running(root *os.Root) bool {
	st, err := statusOf(root)
	return err == nil && st.State == StateRunning
}

// Status reads what the helper last said. A host the helper has not run on says none.
func (s *Stager) Status() (Status, error) {
	root, err := s.open()
	if err != nil {
		return Status{}, err
	}
	defer func() { _ = root.Close() }()
	return statusOf(root)
}

// statusOf reads the status. A run that is "running" for longer than a run can last was cut off (a power loss, a kill): it is said so, and does not
// block the next upload for good.
func statusOf(root *os.Root) (Status, error) {
	st, err := readStatus(root)
	if err == nil && st.State == StateRunning && st.Started != nil && time.Since(*st.Started) > MaxRun {
		ended := st.Started.Add(MaxRun)
		st.State, st.Detail, st.Ended = StateFailed, "the run was interrupted: it did not end (the host may have lost power or the helper was stopped)", &ended
	}
	return st, err
}

func readStatus(root *os.Root) (Status, error) {
	b, err := readSmall(root, StatusFile, MaxStatus)
	if errors.Is(err, fs.ErrNotExist) {
		return Status{State: StateNone}, nil
	}
	if err != nil {
		return Status{}, err
	}
	var st Status
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || !validState(st.State) {
		return Status{}, errors.New("upgradeweb: the status is not in the form the helper writes")
	}
	if len(st.Output) > maxOutputLines {
		st.Output = st.Output[len(st.Output)-maxOutputLines:]
	}
	return st, nil
}

// writeFile makes name hold body: a temporary file, renamed. Mode 0640: the group of the spool (the service's) and the helper read it.
func writeFile(root *os.Root, name string, body []byte) error {
	id, err := newID()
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

func readSmall(root *os.Root, name string, max int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("upgradeweb: not a regular file of a size that is read")
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

// ---- the helper's side --------------------------------------------------------------------------

// Env is what the helper uses of the host, so that a test can stand in for it.
type Env struct {
	// Work is a directory only root can write, for the helper's copy of the image; MountPoint is where that copy is mounted.
	Work       string
	MountPoint string
	// Owner is the user id of the management service: the spool and the files in it must be its own.
	Owner int
	// Mount mounts the image read-only with nodev, nosuid and noexec; Unmount undoes it.
	Mount   func(image, point string) error
	Unmount func(point string) error
	// Run runs osbc-upgrade with the arguments and returns what it printed.
	Run func(args []string) (string, error)
	Now func() time.Time
	// MaxSize is the largest image the helper copies (DefaultMaxSize when zero): the service's own cap is not the helper's to trust.
	MaxSize int64
	// Free says how many bytes can still be written in the directory (the file system's free space when nil).
	Free func(dir string) (uint64, error)
}

// copyMargin is what must stay free on the file system of the helper's copy after the copy is made.
const copyMargin = 256 << 20

// MaxRun is how long a run may last before the service takes a "running" status to be a run that was cut off (the helper's own limit is shorter).
const MaxRun = 27 * time.Hour

func freeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil //nolint:gosec // a block count and a block size
}

func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// ErrNoRequest says there was nothing to do.
var ErrNoRequest = errors.New("upgradeweb: no request is waiting")

// Handle takes the request that waits in the spool and carries it out. The outcome of the run is in the status; the error is for a request that
// was not acted on at all (it is not valid, or it is not the service's).
func Handle(dir string, env Env) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || !ownedBy(fi, env.Owner) || fi.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("upgradeweb: %s must be a directory of the service user that others cannot reach", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	id, err := newID()
	if err != nil {
		return err
	}
	taken := ".taken-" + id
	if err := root.Rename(RequestFile, taken); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNoRequest
		}
		return err
	}
	defer func() { _ = root.Remove(taken) }()
	req, err := readRequest(root, taken, env.Owner)
	if err != nil {
		return err
	}
	now := env.Now
	if now == nil {
		now = time.Now
	}
	started := now().UTC()
	st := Status{State: StateRunning, Op: req.Op, ID: req.ID, SHA256: req.SHA256, Started: &started}
	if err := writeStatus(root, st); err != nil {
		return err
	}
	finish := func(state, detail string, out string) {
		ended := now().UTC()
		st.State, st.Detail, st.Ended, st.Output = state, clip(detail), &ended, tailLines(out)
		_ = writeStatus(root, st)
	}
	// the request keeps the time it was written when it is taken up
	if req.ForceAccepted != "" {
		fi, err := root.Lstat(taken)
		if err != nil || now().Sub(fi.ModTime()).Abs() > maxForceAge {
			finish(StateFailed, "the forced upgrade was asked for too long ago, or the clock was changed since: nothing was done; ask for it again", "")
			return nil
		}
	}
	copyPath, err := takeCopy(root, env, req.SHA256)
	if err != nil {
		finish(StateFailed, err.Error(), "")
		return nil
	}
	defer func() { removeCopy(env) }()
	if err := env.Mount(copyPath, env.MountPoint); err != nil {
		finish(StateFailed, "the image could not be mounted: "+err.Error(), "")
		return nil
	}
	defer func() { _ = env.Unmount(env.MountPoint) }()
	args := []string{req.Op, "-iso", env.MountPoint}
	if req.Op == OpApply {
		if req.DrainWaitSeconds > 0 {
			args = append(args, "-drain-wait", fmt.Sprintf("%ds", req.DrainWaitSeconds))
		}
		if req.DropCalls {
			args = append(args, "-drop-calls")
		}
		if req.ForceAccepted != "" {
			args = append(args, "-force", "-accept", req.ForceAccepted)
			if req.ForceBy != "" {
				args = append(args, "-by", req.ForceBy)
			}
			if req.ForceFrom != "" {
				args = append(args, "-from", req.ForceFrom)
			}
		}
	}
	out, err := env.Run(args)
	st.Test = strings.Contains(out, upgrade.TestMark)
	switch {
	case err != nil:
		finish(StateFailed, req.Op+" did not succeed: "+err.Error(), out)
	case req.Op == OpVerify:
		finish(StateVerified, "the image is a release this host may install", out)
	default:
		finish(StateDone, "the upgrade is done", out)
		_ = root.Remove(MediumFile)
		_ = root.Remove(metaFile)
	}
	return nil
}

func readRequest(root *os.Root, name string, owner int) (Request, error) {
	li, err := root.Lstat(name)
	if err != nil || !li.Mode().IsRegular() {
		return Request{}, errors.New("upgradeweb: the request is not a regular file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Request{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, li) {
		return Request{}, errors.New("upgradeweb: the request changed while it was opened")
	}
	if !ownedBy(fi, owner) || fi.Mode().Perm()&0o022 != 0 {
		return Request{}, errors.New("upgradeweb: the request is not the service user's, or others can write it")
	}
	if fi.Size() > MaxRequest {
		return Request{}, errors.New("upgradeweb: the request is too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxRequest+1))
	if err != nil || len(b) > MaxRequest {
		return Request{}, errors.New("upgradeweb: the request cannot be read")
	}
	var r Request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Request{}, fmt.Errorf("upgradeweb: the request is not valid: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Request{}, errors.New("upgradeweb: the request has data after its document")
	}
	if !idRE.MatchString(r.ID) || !shaRE.MatchString(r.SHA256) || (r.Op != OpVerify && r.Op != OpApply) || r.DrainWaitSeconds < 0 || r.DrainWaitSeconds > MaxDrainWait || !r.forceOK() {
		return Request{}, errors.New("upgradeweb: the request is not one this helper takes")
	}
	return r, nil
}

// takeCopy copies the image of the spool into the helper's own directory, hashing it as it goes, and checks that it is the image the request names.
// What is mounted and verified is that copy: the file in the spool is the service's, and it could change while it is read.
func takeCopy(root *os.Root, env Env, want string) (string, error) {
	wd, err := os.Lstat(env.Work)
	if err != nil || !wd.IsDir() || !ownedBy(wd, os.Geteuid()) || wd.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the helper's work directory is not safe to use")
	}
	wr, err := os.OpenRoot(env.Work)
	if err != nil {
		return "", err
	}
	defer func() { _ = wr.Close() }()
	_ = wr.Remove(MediumFile)
	li, err := root.Lstat(MediumFile)
	if err != nil || !li.Mode().IsRegular() {
		return "", errors.New("no image is staged")
	}
	// not blocking: a pipe put in the place of the image must not hold the helper
	src, err := root.OpenFile(MediumFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = src.Close() }()
	fi, err := src.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, li) || !ownedBy(fi, env.Owner) || fi.Mode().Perm()&0o022 != 0 {
		return "", errors.New("the staged image is not the service user's, or others can write it")
	}
	limit := env.MaxSize
	if limit <= 0 {
		limit = DefaultMaxSize
	}
	if fi.Size() > limit {
		return "", fmt.Errorf("the staged image is too big (%d bytes; at most %d)", fi.Size(), limit)
	}
	free := env.Free
	if free == nil {
		free = freeBytes
	}
	if avail, ferr := free(env.Work); ferr != nil || avail < uint64(fi.Size())+copyMargin { //nolint:gosec // size is not negative here
		return "", errors.New("there is not enough room for the helper's copy of the image")
	}
	dst, err := wr.OpenFile(MediumFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, fi.Size()))
	if err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = wr.Remove(MediumFile)
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		_ = wr.Remove(MediumFile)
		return "", errors.New("the staged image does not match the one the request names")
	}
	return strings.TrimRight(env.Work, "/") + "/" + MediumFile, nil
}

func removeCopy(env Env) {
	if wr, err := os.OpenRoot(env.Work); err == nil {
		_ = wr.Remove(MediumFile)
		_ = wr.Close()
	}
}

func writeStatus(root *os.Root, st Status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFile(root, StatusFile, b)
}

func clip(s string) string {
	s = cleanText(s)
	if len(s) > 1000 {
		return strings.ToValidUTF8(s[:1000], "?")
	}
	return s
}

// cleanText leaves out control characters: what a program printed is shown to people, never as markup or as a terminal's commands.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

func tailLines(out string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		l = cleanText(l)
		if strings.TrimSpace(l) == "" {
			continue
		}
		if len(l) > maxLineLen {
			l = strings.ToValidUTF8(l[:maxLineLen], "?")
		}
		lines = append(lines, l)
	}
	if len(lines) > maxOutputLines {
		lines = lines[len(lines)-maxOutputLines:]
	}
	return lines
}
