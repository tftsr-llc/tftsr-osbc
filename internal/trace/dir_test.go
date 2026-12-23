// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"os"
	"testing"
)

// shortDir is a directory whose name is short enough for a unix socket (104 bytes on some systems).
func shortDir(t *testing.T) (string, error) {
	d, err := os.MkdirTemp("/tmp", "tr")
	if err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(d) })
	}
	return d, err
}
