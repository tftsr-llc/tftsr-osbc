// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/render"
)

// The state of the quiesce (docs/MAINTENANCE.md) has two locks beside it. stateLock is held while the file is written or repaired.
// pairLock is held by whoever changes whether this host is quiesced or a node of a pair, so that neither happens during the other;
// it is taken before stateLock, never after.
const (
	stateLock = ".osbc_maint.lock"
	pairLock  = ".osbc_pair.lock"
	lockWait  = 10 * time.Second
)

// LockPair takes the pair lock, waiting at most wait.
func LockPair(root string, wait time.Duration) (unlock func(), err error) {
	return lockFile(root, pairLock, wait)
}

func lockFile(root, name string, wait time.Duration) (func(), error) {
	dir := path.Dir(targets["maint.dbtext"].path)
	if _, err := ensureDirs(root, dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(root, dir, name), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // a fixed name in a directory checked above
	if err != nil {
		return nil, fmt.Errorf("deploy: %w", err)
	}
	fd := int(f.Fd()) //nolint:gosec // a file descriptor fits an int
	for deadline := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil // closing releases the lock
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("deploy: another change of the maintenance state or of the configuration is running (%s): %w", name, err)
		}
	}
}

// SetMaintenance writes the state: code 0 takes calls, a code of render.DrainCodes refuses them with it. The file is replaced
// whole, so the signalling service never reads half of one.
func SetMaintenance(root string, code int) error {
	content, err := render.MaintenanceTable(code)
	if err != nil {
		return fmt.Errorf("deploy: %w", err)
	}
	unlock, err := lockFile(root, stateLock, lockWait)
	if err != nil {
		return err
	}
	defer unlock()
	return replaceState(root, content)
}

// replaceState is called with stateLock held.
func replaceState(root, content string) error {
	const name = "maint.dbtext"
	dest := filepath.Join(root, targets[name].path)
	tmp, err := writeTemp(root, filepath.Dir(dest), name, content)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil { //nolint:gosec // a path of the install table under the installer's root
		_ = os.Remove(tmp) //nolint:gosec // the file this function made
		return fmt.Errorf("deploy: %w", err)
	}
	syncDir(filepath.Dir(dest))
	return nil
}

// ReadMaintenance is the code of the saved state, 0 when calls are taken or nothing was ever saved. A file that is not one the
// product writes is an error: it says nothing about the state.
func ReadMaintenance(root string) (int, error) {
	f, err := os.OpenFile(filepath.Join(root, targets["maint.dbtext"].path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a path of the install table
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("deploy: the maintenance state: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return 0, errors.New("deploy: the maintenance state is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return 0, fmt.Errorf("deploy: the maintenance state: %w", err)
	}
	for _, code := range append([]int{0}, render.DrainCodes...) {
		if t, err := render.MaintenanceTable(code); err == nil && t == string(b) {
			return code, nil
		}
	}
	return 0, errors.New("deploy: the maintenance state is damaged")
}
