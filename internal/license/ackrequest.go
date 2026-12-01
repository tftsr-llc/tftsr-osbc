// SPDX-License-Identifier: AGPL-3.0-only

package license

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// An administrator acknowledges a clock rollback through the management service, which runs as an unprivileged user and cannot write the guard's
// state. It leaves a small request in a directory both can reach, and the root helper that keeps the state (the license publisher) takes it. The
// request names who asked (the service has already checked their role and audited the call) and when, so that an old one never acknowledges a later
// rollback.

// AckRequestFile is the name of the request in the spool directory.
const AckRequestFile = "ack-clock.json"

const (
	maxAckRequest = 512
	// ackRequestAge is how far from now a request may be dated: a request that has waited longer was not made for the rollback now in front of it.
	ackRequestAge = 15 * time.Minute
)

type ackRequest struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// WriteAckRequest leaves a request, in dir, to acknowledge the clock for the user by (0660, atomically; the last request wins).
func WriteAckRequest(dir, by string, now time.Time) error {
	name := printableName(by)
	if name == "" {
		return errors.New("license: an acknowledgement needs the name of the user who asks")
	}
	b, err := json.Marshal(ackRequest{By: name, At: now.UTC()})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ack-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o660); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, AckRequestFile)); err != nil {
		return err
	}
	ok = true
	return nil
}

// TakeAckRequest takes the request in dir, if there is one, and removes it. The request is trusted for who wrote it, not for what it says: it must be
// a regular file (never a link) of root or of one of owners, not writable by everybody, small, strictly the document WriteAckRequest writes, dated
// within ackRequestAge of now and naming a printable user. A request that is not like that is removed and ok is false.
func TakeAckRequest(dir string, now time.Time, owners ...int) (by string, ok bool, err error) {
	// the request is first moved to a name of this process: what is read and removed is then that file, and a new request that arrives meanwhile (or is
	// put in the place of the old one) is left for the next run instead of being removed unread
	sweepStale(dir, now)
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", false, err
	}
	taken := filepath.Join(dir, ".taking-"+strconv.Itoa(os.Getpid())+"-"+hex.EncodeToString(rnd[:])) // not a name that can be planted
	request := filepath.Join(dir, AckRequestFile)
	if err := ackRename(request, taken); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		// a request that cannot be moved would stay and start the helper again and again: it is removed (the administrator asks again)
		_ = os.Remove(request)
		return "", false, err
	}
	defer func() { _ = os.Remove(taken) }() // taken or not, it is not kept: a refused one must not be tried again at every look (a directory that is not empty stays: nothing here walks a tree the service's user made)
	path := taken
	fi, err := os.Lstat(path)
	if err != nil {
		return "", false, err
	}
	if ackAfterLstat != nil {
		ackAfterLstat(path)
	}
	if !fi.Mode().IsRegular() {
		return "", false, errors.New("license: the acknowledgement request is not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the spool path
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o002 != 0 || !ownedByAny(st, owners) || !singleLink(st) {
		return "", false, errors.New("license: the acknowledgement request is not from the service")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxAckRequest+1))
	if err != nil {
		return "", false, err
	}
	if len(b) > maxAckRequest {
		return "", false, errors.New("license: the acknowledgement request is too large")
	}
	var r ackRequest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return "", false, errors.New("license: the acknowledgement request is not valid")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", false, errors.New("license: data after the acknowledgement request")
	}
	if d := now.Sub(r.At); d > ackRequestAge || d < -ackRequestAge {
		return "", false, errors.New("license: the acknowledgement request is not from now")
	}
	name := printableName(r.By)
	if name == "" || name != r.By {
		return "", false, errors.New("license: the acknowledgement request has no usable name")
	}
	return name, true, nil
}

// sweepStale removes the temporary files that a run killed half way left behind (regular files only, and only old ones: a request is being written
// under such a name for a moment).
func sweepStale(dir string, now time.Time) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || (!strings.HasPrefix(n, ".taking-") && !strings.HasPrefix(n, ".ack-")) {
			continue
		}
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > staleTemp {
			_ = os.Remove(filepath.Join(dir, n))
		}
	}
}

// staleTemp is how old a temporary name must be to be swept.
const staleTemp = 10 * time.Minute

// ackRename moves the request to its private name (a test replaces it to make that fail).
var ackRename = os.Rename

// ackAfterLstat is a test hook: it runs between the look at the request and its opening, where an attacker who can write the directory would swap it.
var ackAfterLstat func(path string)

// singleLink says the file has one name: a request that is another name for a file of root (a hard link into the spool) is not the service's.
func singleLink(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}

func ownedByAny(fi os.FileInfo, owners []int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if st.Uid == 0 {
		return true
	}
	for _, o := range owners {
		if int(st.Uid) == o {
			return true
		}
	}
	return false
}
