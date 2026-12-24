// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// histRig is an active node with a history of n records, one each ten seconds until just now, and a standby with a store of its own.
type histRig struct {
	*rig
	own, peer *cdr.Store
	order     []string // the identifiers the standby was sent as old, in order
	live      []string // ... and as live
	asks      int
	oldPeer   bool // the standby is of the release before
	fail      error
}

func callRec(n int, end time.Time) cdr.Record {
	a := end.Add(-50 * time.Second)
	return cdr.Record{ID: fmt.Sprintf("%024x", n), CallID: "c@x", StartTime: end.Add(-time.Minute), AnswerTime: &a, EndTime: end, DurationSeconds: 50, TotalSeconds: 60, CallerNumber: "100",
		CalledNumber: "911", CalledNumberOriginal: "911", Direction: cdr.DirInbound, Src: "192.0.2.1:5060", SrcTransport: "udp", Status: 200, Answered: true, EndCause: cdr.CauseCallerHangup}
}

func newHistRig(t *testing.T, n int) *histRig {
	t.Helper()
	h := &histRig{rig: newRig(t)}
	open := func() *cdr.Store {
		s, err := cdr.Open(cdr.Options{Dir: t.TempDir(), MaxFileBytes: 64 << 10, Fsync: cdr.FsyncNone, Now: func() time.Time { return h.now }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	h.own, h.peer = open(), open()
	for i := n; i > 0; i-- {
		h.add(t, callRec(i, h.now.Add(-time.Duration(i)*10*time.Second)))
	}
	h.s.CDR, h.s.CDRHistory = h.own.Since, h.own.Walk
	h.answer = func(op string) ([]byte, error) {
		m := h.calls[len(h.calls)-1]
		if h.fail != nil && (op == "cdr" || op == "cdrold" || op == "cdrlack") {
			return nil, h.fail
		}
		var recs []cdr.Record
		_ = json.Unmarshal(m["cdr"], &recs)
		if h.oldPeer {
			if op == "cdrlack" {
				return nil, &ha.SyncRefused{Reason: PeerPrefix + "the request is not a replication request"}
			}
			for _, r := range recs {
				if len(r.Unknown) > 0 {
					return nil, &ha.SyncRefused{Reason: PeerPrefix + "cdr: the records are not a list of records, or too many"}
				}
			}
		}
		switch op {
		case "cdr":
			for _, r := range recs {
				h.live = append(h.live, r.ID)
			}
			_, err := h.peer.AdoptPeer(recs, "node1")
			return []byte(`{"status":"adopted"}`), err
		case "cdrold":
			for _, r := range recs {
				h.order = append(h.order, r.ID)
			}
			_, err := h.peer.AdoptOld(recs, "node1")
			return []byte(`{"status":"adopted"}`), err
		case "cdrlack":
			h.asks++
			var b []byte
			_ = json.Unmarshal(m["marks"], &b)
			marks, err := cdr.ParseMarks(b)
			if err != nil {
				return nil, err
			}
			lack, err := h.peer.Lack(marks)
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"status": "told", "lack": cdr.LackBytes(lack)})
		}
		return []byte(`{"status":"ok"}`), nil
	}
	return h
}

func (h *histRig) add(t *testing.T, r cdr.Record) {
	t.Helper()
	if n, err := h.own.Append([]cdr.Record{r}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func (h *histRig) steps(n int) {
	for range n {
		h.step()
		h.now = h.now.Add(Tick)
	}
}

func (h *histRig) missing(t *testing.T) int {
	t.Helper()
	n := 0
	for w := h.own.Walk(); ; {
		marks, err := w.Next(cdr.MaxMarks)
		if err != nil {
			t.Fatal(err)
		}
		if len(marks) == 0 {
			return n
		}
		lack, err := h.peer.Lack(marks)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lack {
			if l {
				n++
			}
		}
	}
}

// After a restart the newest records are on the standby with the first step, and the rest follows from the newest to the oldest.
func TestAStandbyThatHasNothingGetsTheNewestRecordsFirst(t *testing.T) {
	h := newHistRig(t, 9000)
	h.steps(1)
	have := map[string]bool{}
	for _, id := range append(append([]string{}, h.live...), h.order...) {
		have[id] = true
	}
	for i := 1; i <= 1000; i++ {
		if !have[fmt.Sprintf("%024x", i)] {
			t.Fatalf("record %d of the newest is not there after the first step (%d live, %d old)", i, len(h.live), len(h.order))
		}
	}
	for i := 1; i < len(h.order); i++ {
		if h.order[i] < h.order[i-1] { // the identifiers count from the newest
			t.Fatalf("an older record was sent before a newer one: %s before %s", h.order[i-1], h.order[i])
		}
	}
	h.steps(12)
	if n := h.missing(t); n != 0 {
		t.Errorf("%d records are still missing", n)
	}
}

// A restart of the management service sends nothing that is there: it asks.
func TestARestartSendsNothingTheStandbyHas(t *testing.T) {
	h := newHistRig(t, 9000)
	h.steps(12)
	s := h.s // what is configured; the state of the sender is gone with the process
	h.s = &Sender{Running: s.Running, Role: s.Role, Call: s.Call, CDR: s.CDR, CDRHistory: s.CDRHistory, Now: s.Now, Logf: s.Logf}
	h.order, h.live, h.asks = nil, nil, 0
	h.steps(12)
	if len(h.order) != 0 {
		t.Errorf("%d records were sent that were there", len(h.order))
	}
	if len(h.live) > 40 {
		t.Errorf("%d records of the last minutes were sent again", len(h.live))
	}
	if h.asks < 3 || h.asks > 100 {
		t.Errorf("%d questions for 9000 records", h.asks)
	}
}

// What ends from now on is told at once, before the past, and in the order it ended.
func TestNewRecordsDoNotWaitForThePast(t *testing.T) {
	h := newHistRig(t, 9000)
	h.steps(1)
	h.live = nil
	h.add(t, callRec(100001, h.now))
	h.steps(1)
	if len(h.live) == 0 || h.live[len(h.live)-1] != fmt.Sprintf("%024x", 100001) {
		t.Errorf("the record that has just ended was not told: %v", h.live)
	}
}

// A standby that is rebuilt while this node goes on, and a record that was written late, are found by the look at the newest records every few minutes.
func TestAGapThatComesLaterIsFound(t *testing.T) {
	h := newHistRig(t, 9000)
	h.steps(12)
	h.add(t, callRec(200001, h.now.Add(-20*time.Minute))) // the CDR service was held up
	h.now = h.now.Add(ReofferEvery)
	h.steps(2)
	if n := h.missing(t); n != 0 {
		t.Errorf("the record that was written late is missing (%d)", n)
	}
	fresh, err := cdr.Open(cdr.Options{Dir: t.TempDir(), Fsync: cdr.FsyncNone, Now: func() time.Time { return h.now }})
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	h.peer = fresh
	h.now = h.now.Add(ReofferEvery)
	h.steps(12)
	if n := h.missing(t); n != 0 {
		t.Errorf("a rebuilt standby misses %d records", n)
	}
}

// A standby of the release before does not know the question: it is told the newest records, the last ones it can recognise, without what it cannot read; and all of it once it is upgraded.
func TestAStandbyOfTheReleaseBeforeGetsTheNewestRecords(t *testing.T) {
	h := newHistRig(t, 1500)
	odd := callRec(300001, h.now)
	odd.Unknown = []string{cdr.UnknownRing}
	h.add(t, odd)
	h.oldPeer = true
	h.steps(10)
	if n := h.missing(t); n != 0 {
		t.Fatalf("%d records are missing", n)
	}
	sent := len(h.live)
	if h.live[0] == fmt.Sprintf("%024x", 1500) {
		t.Error("the oldest record went first")
	}
	h.now = h.now.Add(2 * ReofferEvery)
	h.steps(3)
	if len(h.live) > sent+40 {
		t.Errorf("%d records were sent again", len(h.live)-sent)
	}
	h.oldPeer = false
	h.now = h.now.Add(2 * ReofferEvery)
	h.steps(3)
	if h.asks == 0 {
		t.Error("the upgraded standby is not asked")
	}
}

// A failure holds the history back and is logged once; nothing is skipped by it. A standby takes no part of it.
func TestAFailureDoesNotSkipAnything(t *testing.T) {
	h := newHistRig(t, 3000)
	logs := 0
	h.s.Logf = func(string, ...any) { logs++ }
	h.steps(1)
	h.fail = errors.New("no route")
	h.steps(8)
	if logs > 2 {
		t.Errorf("%d lines in the log", logs)
	}
	h.fail = nil
	h.steps(12)
	if n := h.missing(t); n != 0 {
		t.Errorf("%d records are missing", n)
	}
	h2 := newHistRig(t, 100)
	h2.role = "standby"
	h2.steps(3)
	if len(h2.live)+len(h2.order)+h2.asks != 0 {
		t.Error("a standby told its history")
	}
}

// More calls than can be told one after the other: the newest are not kept waiting behind them.
func TestALiveStreamThatFallsBehindGoesOnAtTheNewest(t *testing.T) {
	h := newHistRig(t, 10)
	h.steps(2)
	h.role = "unknown"
	h.steps(2) // less than HoldUnknown: the cursor stays
	for i := range 4000 {
		h.add(t, callRec(400000+i, h.now.Add(time.Duration(i)*50*time.Millisecond)))
	}
	h.now = h.now.Add(200 * time.Second)
	h.role = "active"
	h.steps(2)
	if lack, err := h.peer.Lack([]cdr.Mark{{ID: fmt.Sprintf("%024x", 400000+3999), End: h.now.Add(-Tick).Unix()}}); err != nil || lack[0] {
		t.Errorf("the newest record waits behind the others: %v", err)
	}
	h.steps(10)
	if n := h.missing(t); n != 0 {
		t.Errorf("%d records are missing", n)
	}
}
