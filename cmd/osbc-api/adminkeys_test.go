// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/api"
	"github.com/tftsr-llc/tftsr-osbc/internal/console/spool"
)

func TestAKeyOfOsbcadminIsTakenAwayByTheHelper(t *testing.T) {
	d := t.TempDir()
	a := &adminKeys{list: filepath.Join(d, "list"), ask: filepath.Join(d, "ask"), owner: os.Getuid(), wait: 5 * time.Second}
	// helper answers the next request with why
	helper := func(why string) chan spool.RemoveKey {
		got := make(chan spool.RemoveKey, 1)
		go func() {
			for range 400 {
				if r, err := spool.ReadRemoveKey(a.ask, os.Getuid()); err == nil {
					b, _ := json.Marshal(spool.AdminKeys{Answer: r.ID, Error: why})
					_ = os.WriteFile(a.list, b, 0o600)
					got <- r
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			close(got)
		}()
		return got
	}
	got := helper("")
	if err := a.Remove(t.Context(), "SHA256:x", "alice"); err != nil {
		t.Fatal(err)
	}
	if r := <-got; r.Fingerprint != "SHA256:x" || r.By != "alice" || time.Since(r.At) > time.Minute {
		t.Errorf("%+v", r)
	}
	if es, _ := os.ReadDir(d); len(es) != 1 {
		t.Errorf("the request stays: %v", es)
	}
	helper("the only key")
	var no *api.ErrAdminKeyRefused
	if err := a.Remove(t.Context(), "SHA256:x", "alice"); !errors.As(err, &no) || no.Why != "the only key" {
		t.Error(err)
	}
	a.wait = 50 * time.Millisecond
	if err := a.Remove(t.Context(), "SHA256:x", "alice"); err == nil || errors.As(err, &no) {
		t.Error("without a helper it says that the key is gone:", err)
	}
	if err := os.Chmod(a.list, 0o666); err != nil { //nolint:gosec // the test
		t.Fatal(err)
	}
	if _, err := a.List(); err == nil {
		t.Error("a list that anybody can write is believed")
	}
}
