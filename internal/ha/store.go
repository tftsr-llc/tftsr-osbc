// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// openDir opens the directory of a file once and checks that same directory (a real directory, owned by the service user, not writable by group or
// others): everything is then done through the handle, so a directory swapped in afterwards, or a link in an ancestor, changes nothing (the ancestors are
// followed once, at the open: an ancestor that another user can replace gives them a directory they own, which the owner check refuses). Access control lists are
// not looked at: the deployment must not grant any on these directories.
func openDir(dir string) (*os.Root, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("ha: %w", err)
	}
	fi, err := r.Stat(".")
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("ha: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || fi.Mode().Perm()&0o022 != 0 || int(st.Uid) != os.Geteuid() {
		_ = r.Close()
		return nil, fmt.Errorf("ha: %s must be a real directory, owned by the service and not writable by others (mode %04o: use 0700)", dir, fi.Mode().Perm())
	}
	return r, nil
}

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// openNoLink opens a file of the directory for reading if it is not a link: os.Root follows links that stay inside the directory, so the name is looked at first
// (Lstat) and the file that was opened must be that same file (a link swapped in between is another file).
func openNoLink(r *os.Root, name string) (*os.File, error) {
	before, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("is a symbolic link")
	}
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		_ = f.Close()
		return nil, errors.New("the file changed while it was opened")
	}
	return f, nil
}

func syncRoot(r *os.Root) error {
	d, err := r.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// GenerateKey makes the shared key of the pair: KeySize random bytes in a new file that only this user can read. It never overwrites a file; the same bytes are
// then copied to the peer over the pairing channel by the operator tooling (the key is never sent in a heartbeat).
func GenerateKey(path string) ([]byte, error) {
	r, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	name := filepath.Base(path)
	k := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, err
	}
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ha: the key file: %w", err)
	}
	if _, err := f.Write(k); err != nil {
		_ = f.Close()
		_ = r.Remove(name)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = r.Remove(name)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = r.Remove(name)
		return nil, err
	}
	if err := syncRoot(r); err != nil {
		return nil, fmt.Errorf("ha: the key directory could not be flushed: %w", err)
	}
	return k, nil
}

// LoadKey reads the shared key: a regular file (the checks are of the file that is read, not of the name) of exactly KeySize bytes, owned by the service user,
// that no other user can read or write, in a directory that others cannot write.
func LoadKey(path string) ([]byte, error) {
	r, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := openNoLink(r, filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("ha: the key file %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !ownedByUs(fi) {
		return nil, fmt.Errorf("ha: the key file %s is not a regular file owned by the service", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ha: the key file %s is readable or writable by others (mode %04o: use 0600)", path, fi.Mode().Perm())
	}
	b := make([]byte, KeySize+1)
	n, err := io.ReadFull(f, b)
	if n != KeySize || (err != nil && !errors.Is(err, io.ErrUnexpectedEOF)) {
		return nil, fmt.Errorf("ha: the key file %s is not %d bytes", path, KeySize)
	}
	return b[:KeySize], nil
}

// NextStoredEpoch is the epoch of a process that starts now: higher than the last one stored (NextEpoch), written to the file and flushed before it is returned,
// so a crash right after a start cannot leave the same epoch to be taken again. A file that is missing means no earlier epoch (the peer takes a lower epoch once
// its path of the epoch held is gone). Anything else that is not a sane stored epoch is an error and the node does not start its heartbeat on it: a file that
// cannot be read, that others can write, that is not a number (a number out of range, negative, too long), or that is beyond any clock (it could not grow, and a
// node would reuse its epoch). The operator deletes a damaged file to start from the clock; restoring one from a backup is not supported.
func NextStoredEpoch(path string, now time.Time) (uint64, error) {
	r, err := openDir(filepath.Dir(path))
	if err != nil {
		return 0, err
	}
	defer func() { _ = r.Close() }()
	name := filepath.Base(path)
	var last uint64
	f, err := openNoLink(r, name)
	switch {
	case err == nil:
		fi, serr := f.Stat()
		if serr != nil || !fi.Mode().IsRegular() || !ownedByUs(fi) || fi.Mode().Perm()&0o022 != 0 {
			_ = f.Close()
			return 0, errors.New("ha: the epoch file is not a regular file owned by the service and closed to others")
		}
		b, rerr := io.ReadAll(io.LimitReader(f, 65))
		_ = f.Close()
		if rerr != nil {
			return 0, fmt.Errorf("ha: the epoch file cannot be read: %w", rerr)
		}
		v, perr := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if len(b) > 64 || perr != nil {
			return 0, errors.New("ha: the epoch file does not hold an epoch: delete it to start from the clock")
		}
		last = v
	case errors.Is(err, os.ErrNotExist):
	default:
		return 0, fmt.Errorf("ha: the epoch file: %w", err)
	}
	if last >= math.MaxInt64 {
		return 0, errors.New("ha: the stored epoch is beyond any clock: the file is damaged or was changed: delete it to start from the clock")
	}
	e := NextEpoch(last, now)
	if err := replaceFile(r, name, strconv.FormatUint(e, 10)+"\n"); err != nil {
		return 0, fmt.Errorf("ha: the epoch file: %w", err)
	}
	return e, nil
}

// replaceFile replaces a file of the directory whole and durably: a new file, flushed, renamed over the old one, and the directory flushed.
func replaceFile(r *os.Root, name, content string) error {
	var tmp *os.File
	var tmpName string
	for i := 0; i < 16 && tmp == nil; i++ {
		var rnd [8]byte
		if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
			return err
		}
		tmpName = fmt.Sprintf(".%s-%x", name, rnd)
		var err error
		if tmp, err = r.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	if tmp == nil {
		return errors.New("no free name for a new file")
	}
	fail := func(err error) error { _ = tmp.Close(); _ = r.Remove(tmpName); return err }
	if _, err := tmp.WriteString(content); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = r.Remove(tmpName)
		return err
	}
	if err := r.Rename(tmpName, name); err != nil {
		_ = r.Remove(tmpName)
		return err
	}
	if err := syncRoot(r); err != nil {
		return fmt.Errorf("the directory could not be flushed: %w", err)
	}
	return nil
}
