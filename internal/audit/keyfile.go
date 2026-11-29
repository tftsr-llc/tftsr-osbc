// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// KeyBytes is the size of a generated key.
const KeyBytes = 32

// GenerateKey writes a new random key (hex text, one line) to path with mode 0600. It never replaces a file that exists.
func GenerateKey(path string) error {
	raw := make([]byte, KeyBytes)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the path is the operator's
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	if _, err := f.WriteString(hex.EncodeToString(raw) + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("audit: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("audit: %w", err)
	}
	return f.Close()
}

// LoadKey reads a key file: a regular file (not a link) owned by the user running the service, closed to everyone else (mode 0600 or
// 0400), holding at least MinKeyLen bytes as hex text.
func LoadKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the path is the operator's
	if err != nil {
		return nil, fmt.Errorf("audit: key file %s: %w (a link is refused)", path, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat() // the checks are made on the file that was opened, not on a name that can be swapped
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("audit: key file %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("audit: key file %s (mode %04o) can be used by others; use 0600", path, fi.Mode().Perm())
	}
	if !ownedByUs(fi) {
		return nil, fmt.Errorf("audit: key file %s is not owned by the user running the service", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, errors.New("audit: the key file must hold the key as hexadecimal text")
	}
	if err := checkKey(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
