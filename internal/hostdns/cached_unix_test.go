// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package hostdns

import (
	"path/filepath"
	"syscall"
	"testing"
)

func pipe(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
