// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTheStatusIsWrittenWholeAndReadBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	now := time.Date(2026, 12, 17, 14, 30, 0, 0, time.UTC)
	if err := PublishStatus(p, Stats{Started: 3, Unrecorded: 1, Active: 2}, now); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStatus(p, now.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if got.Stats.Started != 3 || got.Stats.Unrecorded != 1 || !got.Time.Equal(now) {
		t.Fatalf("%+v", got)
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("leftovers: %v", ents)
	}
}

func TestAStaleOrDamagedStatusIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	now := time.Now()
	_ = PublishStatus(p, Stats{}, now)
	if _, err := ReadStatus(p, now.Add(10*time.Minute)); err == nil {
		t.Fatal("a status ten minutes old was taken as current")
	}
	_ = os.WriteFile(p, []byte("{not json"), 0o644)
	if _, err := ReadStatus(p, now); err == nil {
		t.Fatal("a damaged status was accepted")
	}
	if _, err := ReadStatus(filepath.Join(t.TempDir(), "none"), now); err == nil {
		t.Fatal("no file, no error")
	}
}
