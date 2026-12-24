// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A support bundle reads the history of a store that the management service has open.
func TestTheHistoryIsReadWithoutOpeningTheStore(t *testing.T) {
	if _, err := ReadHistory(filepath.Join(t.TempDir(), "none")); !errors.Is(err, ErrNoRunning) {
		t.Errorf("no folder: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHistory(dir); !errors.Is(err, ErrNoRunning) {
		t.Errorf("no state: %v", err)
	}
	s, err := Open(dir, &fakeApplier{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for port := range 2 {
		mustCommit(t, s, 5060+port)
	}
	h, err := ReadHistory(dir)
	if err != nil || len(h.Versions) != 2 || h.Running != h.Versions[1].Digest {
		t.Fatalf("%+v %v", h, err)
	}
	b, err := ReadDocument(dir, h.Versions[0].Digest)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := config.Parse(bytes.NewReader(b)); err != nil || c.Trunks[0].Port != 5060 {
		t.Errorf("%+v %v", c.Trunks, err)
	}
	for _, d := range []string{"", "../state", "../../etc/passwd"} {
		if _, err := ReadDocument(dir, d); err == nil {
			t.Errorf("%q was read", d)
		}
	}
}
