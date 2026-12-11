// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package spool

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ErrInsecure is wrapped by every refusal of a spool path whose kind, owner or mode is not the private one this package makes.
var ErrInsecure = errors.New("i3 spool: path is not a private file or directory of this service")

// noFollow makes opening a link fail instead of following it, and opening a pipe not wait for a writer (the check of the open file then refuses it).
const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func ownedByUs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid())
}

// checkPrivate refuses anything that is not a regular file (or, when dir, a directory) owned by this user with no access for group and others.
func checkPrivate(fi os.FileInfo, dir bool) error {
	if dir && !fi.IsDir() || !dir && !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: wrong kind", ErrInsecure)
	}
	if !ownedByUs(fi) {
		return fmt.Errorf("%w: owner", ErrInsecure)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: mode %v", ErrInsecure, fi.Mode().Perm())
	}
	return nil
}

// openFile opens a regular file without following a link and checks it. It does not create.
func openFile(path string, flag int) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, flag|noFollow, 0o600) //nolint:gosec // path is under the spool directory
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		err = checkPrivate(fi, false)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// createFile makes a new 0600 file (O_EXCL: never an existing one, never through a link).
func createFile(path string, flag int) (*os.File, error) {
	return os.OpenFile(path, flag|os.O_CREATE|os.O_EXCL|noFollow, 0o600) //nolint:gosec // path is under the spool directory
}

// ensureDir makes the directory 0700 if it is missing, and refuses one that is a link or is not private.
func ensureDir(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symbolic link", ErrInsecure)
	}
	return checkPrivate(fi, true)
}

func syncDir(path string) error {
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0) //nolint:gosec // under the spool directory
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// freeBytes is the space a process that is not root may still use on the file system of path.
func freeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil //nolint:gosec // both are non-negative
}
