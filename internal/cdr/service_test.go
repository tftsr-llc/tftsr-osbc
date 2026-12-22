// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type lockedTable struct {
	mu sync.Mutex
	fakeTable
}

func (l *lockedTable) rpc(m string, a ...any) ([]any, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fakeTable.rpc(m, a...)
}

func runFor(t *testing.T, o ServiceOptions, until func() bool) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, o) }()
	for end := time.Now().Add(5 * time.Second); !until(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			cancel()
			t.Log(<-done)
			t.Fatal("the service did not get there")
		}
	}
	cancel()
	return <-done
}

func TestTheServiceDrainsAndPublishesItsStatus(t *testing.T) {
	dir := t.TempDir()
	a := rec(1)
	tbl := &lockedTable{fakeTable: fakeTable{entries: map[string]string{a.ID: queueValue(map[string]string{"id": a.ID})}}}
	o := ServiceOptions{StateDir: dir, ConfigPath: filepath.Join(dir, "none.json"), RPC: tbl.rpc, Interval: 10 * time.Millisecond, StatusEvery: 20 * time.Millisecond}
	err := runFor(t, o, func() bool {
		st, err := ReadStatus(filepath.Join(dir, "status.json"), time.Now())
		return err == nil && st.Written == 1
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(Options{Dir: dir, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p, _ := s.Query(Filter{}, "", 10); len(p.Records) != 1 {
		t.Fatalf("%d stored", len(p.Records))
	}
	if fi, err := os.Stat(filepath.Join(dir, "status.json")); err != nil || fi.Mode().Perm()&0o007 != 0 {
		t.Fatalf("status mode %v %v", fi, err)
	}
}

func TestTheServiceSaysWhenTheStoreFailsAndKeepsTheQueue(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.WriteFile(state, []byte("a file where the directory should be"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := rec(1)
	tbl := &lockedTable{fakeTable: fakeTable{entries: map[string]string{a.ID: queueValue(map[string]string{"id": a.ID})}}}
	status := filepath.Join(dir, "status.json")
	o := ServiceOptions{StateDir: state, StatusFile: status, ConfigPath: filepath.Join(dir, "none.json"), RPC: tbl.rpc, Interval: 10 * time.Millisecond, StatusEvery: 20 * time.Millisecond}
	err := runFor(t, o, func() bool {
		st, err := ReadStatus(status, time.Now())
		return err == nil && st.Failing
	})
	if err != nil {
		t.Fatal(err)
	}
	tbl.mu.Lock()
	defer tbl.mu.Unlock()
	if len(tbl.entries) != 1 {
		t.Fatal("the queue was emptied though nothing was written")
	}
}

func TestTheServiceReadsItsLimitsAndKeepsDefaultsForBadOnes(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"enabled":true,"retention_days":30,"max_total_mb":256,"file_mb":8,"fsync":"always"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := LoadLimits(good)
	if err != nil || l.RetentionDays != 30 || l.MaxTotalMB != 256 || l.FileMB != 8 || l.Fsync != FsyncAlways || !l.Enabled {
		t.Fatalf("%+v %v", l, err)
	}
	for name, body := range map[string]string{"junk": `not json`, "range": `{"enabled":true,"retention_days":999999,"max_total_mb":1,"file_mb":1,"fsync":"x"}`, "unknown": `{"enabled":true,"bogus":1}`} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := LoadLimits(p)
		if err == nil || l.RetentionDays != DefaultRetentionDays || !l.Enabled {
			t.Errorf("%s: %+v %v", name, l, err)
		}
	}
	l, err = LoadLimits(filepath.Join(dir, "absent.json"))
	if err != nil || !l.Enabled || l.RetentionDays != DefaultRetentionDays {
		t.Fatalf("absent: %+v %v", l, err)
	}
}
