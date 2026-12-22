// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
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
	if p, _ := cdr.QueryAll(set.stores(), cdr.Filter{}, "", 10); len(p.Records) != 2 {
		t.Fatalf("%d records", len(p.Records))
	}
	off := false
	cfg.CDR = &config.CDR{Enabled: &off}
	if set.stores() != nil {
		t.Fatal("records are served while the section says there are none")
	}
}
