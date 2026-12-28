// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/ha"
)

// histRig is an active node with a history of n records, one each ten seconds until just now, and a standby with a store of its own.
type histRig struct {
	*rig
	own, peer *cdr.Store
	theirs    *cdr.Store // what the standby made itself
	copied    *cdr.Store // the copy of it on this node
	walk      *cdr.Walk
	asked     []string // the operations the standby was asked, but for the live stream
	cut       int      // the most records an answer holds; 0: a batch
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
	h.own, h.peer, h.theirs, h.copied = open(), open(), open(), open()
	for i := n; i > 0; i-- {
		h.add(t, callRec(i, h.now.Add(-time.Duration(i)*10*time.Second)))
	}
	h.s.CDR, h.s.CDRHistory, h.s.CDRLack = h.own.Since, h.own.Walk, h.copied.Lack
	h.s.CDRAdopt = func(r []cdr.Record) error { _, err := h.copied.AdoptOld(r, "node2"); return err }
	h.answer = func(op string) ([]byte, error) {
		m := h.calls[len(h.calls)-1]
		if h.fail != nil && slices.Contains([]string{"cdr", "cdrold", "cdrlack", "cdrown", "cdrgive"}, op) {
			return nil, h.fail
		}
		var recs []cdr.Record
		_ = json.Unmarshal(m["cdr"], &recs)
		if h.oldPeer {
			if op == "cdrlack" || op == "cdrown" {
				return nil, &ha.SyncRefused{Reason: PeerPrefix + "the request is not a replication request"}
			}
			for _, r := range recs {
				if len(r.Unknown) > 0 {
					return nil, &ha.SyncRefused{Reason: PeerPrefix + "cdr: the records are not a list of records, or too many"}
				}
			}
		}
		if op != "cdr" {
			h.asked = append(h.asked, op)
		}
		switch op {
		case "cdrown":
			var start bool
			_ = json.Unmarshal(m["start"], &start)
			if start {
				h.walk = h.theirs.Walk()
			}
			marks, err := h.walk.Next(cdr.MaxMarks)
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"status": "told", "marks": cdr.MarkBytes(marks)})
		case "cdrgive":
			var b []byte
			_ = json.Unmarshal(m["marks"], &b)
			marks, err := cdr.ParseMarks(b)
			if err != nil {
				return nil, err
			}
			recs, err := h.theirs.Walk().Fetch(marks, slices.Repeat([]bool{true}, len(marks)))
			if h.cut > 0 && len(recs) > h.cut {
				recs = recs[:h.cut]
			}
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"status": "told", "cdr": recs})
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

func (h *histRig) made(t *testing.T, recs ...cdr.Record) {
	t.Helper()
	if n, err := h.theirs.Append(recs); err != nil || n != len(recs) {
		t.Fatal(n, err)
	}
}

// uncopied is how many of the standby's own records the active node lacks.
func (h *histRig) uncopied(t *testing.T) int {
	t.Helper()
	n := 0
	for w := h.theirs.Walk(); ; {
		marks, err := w.Next(cdr.MaxMarks)
		if err != nil {
			t.Fatal(err)
		}
		if len(marks) == 0 {
			return n
		}
		lack, err := h.copied.Lack(marks)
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

// The standby has records that the active node does not (they ended on it in the last seconds it was active, or after): the active node fetches them, once, and finds one that comes later.
func TestTheActiveNodeFetchesTheRecordsThatOnlyTheStandbyHas(t *testing.T) {
	h := newHistRig(t, 10)
	h.cut = 70 // an answer that holds fewer than were asked for: the rest is asked for again
	for i := range 9000 {
		h.made(t, callRec(500000+i, h.now.Add(-time.Duration(i)*10*time.Second)))
	}
	h.steps(1)
	if lack, err := h.copied.Lack([]cdr.Mark{{ID: fmt.Sprintf("%024x", 500000), End: h.now.Add(-Tick).Unix()}}); err != nil || lack[0] {
		t.Errorf("the newest record did not come first: %v", err)
	}
	h.steps(12)
	if n := h.uncopied(t); n != 0 {
		t.Fatalf("%d records are only on the standby", n)
	}
	h.asked = nil
	h.steps(12)
	if len(h.asked) != 0 {
		t.Errorf("asked again though all is there: %v", h.asked)
	}
	h.made(t, callRec(600000, h.now))
	h.now = h.now.Add(ReofferEvery)
	h.steps(2)
	if n := h.uncopied(t); n != 0 {
		t.Errorf("the record that came later is only on the standby (%d)", n)
	}
	if n := len(h.asked); n > 8 {
		t.Errorf("%d requests for one record", n)
	}
	// what was fetched is not told back
	for _, id := range append(h.live, h.order...) {
		if id >= fmt.Sprintf("%024x", 500000) {
			t.Fatalf("%s went back to the node it is from", id)
		}
	}
}

// A record that the standby removed between the two questions is not asked for again; a failure skips nothing; a standby asks for nothing.
func TestTheFetchGoesOnAfterAFailureAndPastWhatIsGone(t *testing.T) {
	h := newHistRig(t, 1)
	h.made(t, callRec(500001, h.now), callRec(500002, h.now.Add(-time.Second)))
	h.role = "standby"
	h.steps(2)
	if len(h.asked) != 0 {
		t.Fatalf("a standby asked: %v", h.asked)
	}
	h.role = "active"
	h.fail = errors.New("no route")
	h.steps(3)
	h.fail = nil
	h.steps(12)
	if n := h.uncopied(t); n != 0 {
		t.Errorf("%d records are only on the standby after a failure", n)
	}
	h.s.pull.again, h.s.pull.walking = h.now.Add(time.Hour), true
	h.s.pull.want = []cdr.Mark{{ID: fmt.Sprintf("%024x", 700000), End: h.now.Unix()}}
	h.asked = nil
	h.steps(4)
	if n := len(slices.DeleteFunc(h.asked, func(op string) bool { return op != "cdrgive" })); n != 1 {
		t.Errorf("a record that is gone was asked for %d times", n)
	}
}

// A standby of the release before does not know the question: that is no failure, and it is asked again later.
func TestAStandbyOfTheReleaseBeforeIsNotAskedForItsOwnRecords(t *testing.T) {
	h := newHistRig(t, 1)
	h.made(t, callRec(500001, h.now))
	var logs []string
	h.s.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	h.oldPeer = true
	h.steps(5)
	if len(logs) != 0 {
		t.Errorf("the log: %q", logs)
	}
	h.oldPeer = false
	h.now = h.now.Add(ReofferEvery)
	h.steps(2)
	if n := h.uncopied(t); n != 0 {
		t.Errorf("the upgraded standby was not asked (%d)", n)
	}
}

// The role is looked at again before each request: a node that lost it in the middle of a step tells and asks nothing more.
func TestANodeThatLosesItsRoleInTheMiddleOfAStepStops(t *testing.T) {
	for _, op := range []string{"cdr", "cdrold", "cdrown"} {
		h := newHistRig(t, 3000)
		for i := range 600 {
			h.made(t, callRec(500000+i, h.now.Add(-time.Duration(i)*time.Second)))
		}
		if op == "cdr" { // more than one batch in the live stream
			for i := range 900 {
				h.add(t, callRec(800000+i, h.now))
			}
		}
		before := h.answer
		after := 0
		h.answer = func(o string) ([]byte, error) {
			if h.role != "active" && strings.HasPrefix(o, "cdr") {
				after++
			}
			if o == op {
				h.role = "standby"
			}
			return before(o)
		}
		h.step()
		if h.role == "active" {
			t.Fatalf("%s was never sent", op)
		}
		if after != 0 {
			t.Errorf("%d requests after the role was lost during %s", after, op)
		}
	}
}

// An end that is seen after the record said that nobody saw it is told too.
func TestTheRealEndIsToldAfterALostOne(t *testing.T) {
	for _, off := range []time.Duration{time.Second, -20 * time.Second} { // told as it ends; found by the look at the newest
		h := newHistRig(t, 1)
		lost := callRec(900001, h.now)
		lost.EndCause, lost.Unknown = cdr.CauseError, []string{cdr.UnknownDuration, cdr.UnknownEnd}
		h.add(t, lost)
		h.steps(1)
		found := callRec(900001, h.now)
		found.StartTime, found.AnswerTime, found.EndTime = lost.StartTime, lost.AnswerTime, lost.EndTime.Add(off)
		h.add(t, found)
		h.live = nil
		h.steps(2)
		if off > 0 && !slices.Contains(h.live, lost.ID) {
			t.Error("the end was not told as it was written")
		}
		h.now = h.now.Add(ReofferEvery)
		h.steps(2)
		if r, ok, err := h.peer.Get(lost.ID); err != nil || !ok || r.EndCause != cdr.CauseCallerHangup {
			t.Errorf("%v: the standby has %+v, %v", off, r, err)
		}
	}
}
