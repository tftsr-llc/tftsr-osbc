// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func TestTheRecordsAreReadFromBothStoresAndOnlyWhileTheyAreKept(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "own")
	w, err := cdr.Open(cdr.Options{Dir: local})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	r := cdr.Record{ID: "000000000000000000000001", CallID: "c@x", StartTime: start, EndTime: start.Add(time.Minute), TotalSeconds: 60, CallerNumber: "1", CalledNumber: "2", CalledNumberOriginal: "2",
		Direction: cdr.DirOutbound, Src: "192.0.2.1:5060", SrcTransport: "udp", Status: 200, Answered: true, EndCause: cdr.CauseCallerHangup}
	if _, err := w.Append([]cdr.Record{r}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	on := true
	cfg := config.Config{}
	running := func() (config.Config, bool) { return cfg, on }
	set, err := openCDR(filepath.Join(dir, "state"), local, "node2", running)
	if err != nil {
		t.Fatal(err)
	}
	defer set.close()
	if got := set.stores(); len(got) != 2 {
		t.Fatalf("%d stores", len(got))
	}
	recs, err := set.source(0, 10)
	if err != nil || len(recs) != 1 || recs[0].ID != r.ID {
		t.Fatalf("%v %v", recs, err)
	}
	// the standby takes a record of the other node: it goes to the copy, never to the node's own store
	if err := set.adopt([]cdr.Record{func() cdr.Record { x := r; x.ID = "000000000000000000000002"; return x }()}); err != nil {
		t.Fatal(err)
	}
	if p, _ := cdr.QueryAll(context.Background(), set.stores(), cdr.Filter{}, "", 10); len(p.Records) != 2 {
		t.Fatalf("%d records", len(p.Records))
	}
	// ... and gives the active node its own, not what it was told
	marks, err := set.own(true)
	if err != nil || len(marks) != 1 || marks[0].ID != r.ID {
		t.Fatalf("%v %v", marks, err)
	}
	if more, err := set.own(false); err != nil || len(more) != 0 {
		t.Fatalf("%v %v", more, err)
	}
	if recs, err := set.give(marks); err != nil || len(recs) != 1 || recs[0].ID != r.ID {
		t.Fatalf("%v %v", recs, err)
	}
	// the other node says another call under an identifier of this node: this node's record is shown, and the log says so once
	var logs []string
	set.logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	if err := set.adopt([]cdr.Record{func() cdr.Record { x := r; x.CallerNumber = "3"; return x }()}); err != nil {
		t.Fatal(err)
	}
	if x, ok, err := cdr.GetAll(context.Background(), set.stores(), r.ID); err != nil || !ok || x.CallerNumber != "1" {
		t.Fatalf("%+v %v", x, err)
	}
	set.maintain()
	set.maintain()
	if len(logs) != 1 || !strings.Contains(logs[0], "1 call records of the other node have the identifier") {
		t.Errorf("the log: %q", logs)
	}
	off := false
	cfg.CDR = &config.CDR{Enabled: &off}
	if set.stores() != nil {
		t.Fatal("records are served while the section says there are none")
	}
}

func peerRec(id string, end time.Time) cdr.Record {
	return cdr.Record{ID: id, CallID: "c@x", StartTime: end.Add(-time.Minute), EndTime: end, TotalSeconds: 60, CallerNumber: "1", CalledNumber: "2", CalledNumberOriginal: "2",
		Direction: cdr.DirOutbound, Src: "192.0.2.1:5060", SrcTransport: "udp", Status: 200, Answered: true, EndCause: cdr.CauseCallerHangup}
}

func peerFiles(t *testing.T, dir string) (closed int, openBytes int64) {
	t.Helper()
	ents, _ := os.ReadDir(filepath.Join(dir, "cdr-peer"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "cdr-") {
			closed++
		}
		if e.Name() == "current.jsonl" {
			if i, err := e.Info(); err == nil {
				openBytes = i.Size()
			}
		}
	}
	return
}

// M6: the copy of the other node's records is pruned on a timer, with the limits of the configuration that is running now, whether or not records are kept.
func TestThePeerCopyIsPrunedByTheClockAndWithTheLimitsOfTheRunningConfiguration(t *testing.T) {
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now := base
	cdrNow = func() time.Time { return now }
	defer func() { cdrNow = time.Now }()
	dir := t.TempDir()
	local := filepath.Join(dir, "own")
	cfg := config.Config{}
	running := func() (config.Config, bool) { return cfg, true }
	set, err := openCDR(dir, local, "node2", running)
	if err != nil {
		t.Fatal(err)
	}
	defer set.close()
	if err := set.adopt([]cdr.Record{peerRec("000000000000000000000001", base)}); err != nil {
		t.Fatal(err)
	}
	// a day and a bit later, with no record coming: the open file is closed
	now = base.Add(26 * time.Hour)
	set.maintain()
	if closed, open := peerFiles(t, dir); closed != 1 || open != 0 {
		t.Fatalf("%d closed files, %d bytes open", closed, open)
	}
	// the configuration now keeps a day, and says no records are kept: the copy is still pruned
	off := false
	cfg.CDR = &config.CDR{Enabled: &off, RetentionDays: 1}
	now = base.Add(4 * 24 * time.Hour)
	set.maintain()
	if closed, _ := peerFiles(t, dir); closed != 0 {
		t.Fatalf("%d files past the retention", closed)
	}
}

func TestTheMaintenanceRunsOnATimer(t *testing.T) {
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	now := base
	var mu sync.Mutex
	cdrNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	defer func() { cdrNow = time.Now }()
	dir := t.TempDir()
	set, err := openCDR(dir, filepath.Join(dir, "own"), "node2", func() (config.Config, bool) { return config.Config{}, true })
	if err != nil {
		t.Fatal(err)
	}
	defer set.close()
	if err := set.adopt([]cdr.Record{peerRec("000000000000000000000001", base)}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	now = base.Add(30 * time.Hour)
	mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { set.run(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(patience)
	for time.Now().Before(deadline) {
		if closed, _ := peerFiles(t, dir); closed == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if closed, _ := peerFiles(t, dir); closed != 1 {
		t.Fatalf("the timer did not prune: %d closed files", closed)
	}
}
