// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin || linux

package cli

import (
	"os"
	"testing"
)

func TestPendingInputCountsWhatWasReceivedAndNotRead(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	if n := PendingInput(r); n != 0 {
		t.Errorf("nothing was written: %d", n)
	}
	if _, err := w.WriteString("rollback 3\r"); err != nil {
		t.Fatal(err)
	}
	if n := PendingInput(r); n != 11 {
		t.Errorf("11 bytes are waiting: %d", n)
	}
	buf := make([]byte, 4)
	_, _ = r.Read(buf)
	if n := PendingInput(r); n != 7 {
		t.Errorf("7 bytes are left: %d", n)
	}
	gone, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	_ = gone.Close()
	if n := PendingInput(gone); n != -1 {
		t.Errorf("a terminal that cannot say: %d", n)
	}
}
