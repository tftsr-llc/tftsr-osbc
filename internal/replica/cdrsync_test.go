// SPDX-License-Identifier: AGPL-3.0-only

package replica

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
)

type cdrSrc struct {
	recs  []cdr.Record
	asked []int64
	err   error
}

func mk(n int) cdr.Record {
	t := time.Date(2026, 12, 5, 11, 0, n, 0, time.UTC)
	return cdr.Record{ID: fmt.Sprintf("%024x", n+1), CallID: "c", StartTime: t, EndTime: t.Add(time.Second)}
}

func withCDR(r *rig, a *cdrSrc) {
	r.s.CDR = func(after int64, max int) ([]cdr.Record, error) {
		a.asked = append(a.asked, after)
		if a.err != nil {
			return nil, a.err
		}
		var out []cdr.Record
		for _, x := range a.recs {
			if x.EndTime.Unix() >= after && len(out) < max {
				out = append(out, x)
			}
		}
		return out, nil
	}
}

func TestCDRsAreSealedOneBatchAScheduleAndAdvance(t *testing.T) {
	r := newRig(t)
	a := &cdrSrc{recs: []cdr.Record{mk(1), mk(2)}}
	withCDR(r, a)
	r.step()
	if !strings.HasSuffix(r.ops(), ",cdr") {
		t.Fatalf("%s", r.ops())
	}
	last := len(r.calls) - 1
	if r.sealed[len(r.sealed)-1] != last {
		t.Fatalf("the records did not go in the sealed class: %v", r.sealed)
	}
	if !strings.Contains(string(r.calls[last]["cdr"]), mk(2).ID) {
		t.Fatalf("%s", r.calls[last]["cdr"])
	}
	// nothing new: nothing sent, but asked again from just before the last end (overlap)
	n := len(r.calls)
	r.now = r.now.Add(5 * time.Second)
	r.step()
	for _, c := range r.calls[n:] {
		if string(c["op"]) == `"cdr"` {
			t.Fatal("an old batch was sent again")
		}
	}
	if got, want := a.asked[len(a.asked)-1], mk(2).EndTime.Unix()-2; got != want {
		t.Fatalf("asked from %d, want %d", got, want)
	}
}

func TestCDRNotToldWhenStandbyOrNoSource(t *testing.T) {
	r := newRig(t)
	a := &cdrSrc{recs: []cdr.Record{mk(1)}}
	withCDR(r, a)
	r.role = "standby"
	r.step()
	if len(a.asked) != 0 || strings.Contains(r.ops(), "cdr") {
		t.Fatalf("a standby told records: %s", r.ops())
	}
	r2 := newRig(t)
	r2.step()
	if strings.Contains(r2.ops(), "cdr") {
		t.Fatal(r2.ops())
	}
}

func TestCDRSkipsRecordsThatCameFromTheOtherNode(t *testing.T) {
	r := newRig(t)
	from := mk(1)
	from.SourceNode = "node2"
	a := &cdrSrc{recs: []cdr.Record{from}}
	withCDR(r, a)
	r.step()
	if strings.Contains(r.ops(), "cdr") {
		t.Fatalf("a record of the peer was sent back: %s", r.ops())
	}
}

func TestCDRFailureBacksOffAndLogsOnce(t *testing.T) {
	r := newRig(t)
	var logs []string
	r.s.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	a := &cdrSrc{recs: []cdr.Record{mk(1)}}
	withCDR(r, a)
	r.answer = func(op string) ([]byte, error) {
		if op == "cdr" {
			return nil, errors.New("boom")
		}
		return []byte(`{"status":"ok"}`), nil
	}
	r.step()
	r.now = r.now.Add(5 * time.Second)
	r.step() // inside the back-off: not tried
	r.now = r.now.Add(authRetry)
	r.step()
	n := 0
	for _, l := range logs {
		if strings.Contains(l, "records of calls") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d log lines: %v", n, logs)
	}
	if got := strings.Count(r.ops(), "cdr"); got != 2 {
		t.Fatalf("tried %d times: %s", got, r.ops())
	}
	for _, l := range logs {
		if strings.Contains(l, mk(1).ID) {
			t.Fatal("a record leaked into the log")
		}
	}
	// a source that fails is not an alarm and does not break the push
	a.err = errors.New("disk")
	r.now = r.now.Add(authRetry)
	r.step()
}
