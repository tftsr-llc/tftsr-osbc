// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// value is a queue value with some of its 24 tokens changed (by position, 0 is the version).
func value(change map[int]string) string {
	tok := strings.Split("v1 0123456789abcdef01234567 1700000000 1700000003 1700000005 1700000065 200 4f4b bye_caller inbound 192.0.2.7 5060 udp - 6361 6361 63616c6c 31 - 393131 393131 number 1 6e6f646532", " ")
	for i, v := range change {
		tok[i] = v
	}
	return strings.Join(tok, " ")
}

// A node that took a call over may not know everything of it: what the script marks with "?" is named in the record, never filled in.
func TestWhatIsNotKnownIsNamed(t *testing.T) {
	r, err := ParseQueueValue(value(nil))
	if err != nil || r.Unknown != nil {
		t.Fatalf("a whole record: %v, unknown %v", err, r.Unknown)
	}
	for name, tc := range map[string]struct {
		change map[int]string
		want   []string
		check  func(Record) bool
	}{
		"ring": {map[int]string{3: "?"}, []string{UnknownRing}, func(r Record) bool { return r.RingTime == nil && r.PDDSeconds == nil && r.DurationSeconds == 60 }},
		"answer": {map[int]string{4: "?"}, []string{UnknownAnswer, UnknownDuration}, func(r Record) bool {
			return r.Answered && r.AnswerTime == nil && r.DurationSeconds == 0 && r.TotalSeconds == 65
		}},
		"dst":      {map[int]string{13: "?"}, []string{UnknownDst}, func(r Record) bool { return r.Dst == "" }},
		"egress":   {map[int]string{15: "?"}, []string{UnknownEgress}, func(r Record) bool { return r.EgressTrunk == "" }},
		"recorded": {map[int]string{22: "?"}, []string{UnknownRecorded}, func(r Record) bool { return !r.Recorded }},
		"end of an answered call": {map[int]string{8: "lost"}, []string{UnknownDuration, UnknownEnd},
			func(r Record) bool {
				return r.Answered && r.EndCause == CauseError && r.DurationSeconds == 0 && r.TotalSeconds == 0
			}},
		"end of a call that rang": {map[int]string{3: "?", 4: "-", 6: "408", 8: "lost"}, []string{UnknownRing, UnknownStatus, UnknownEnd},
			func(r Record) bool { return !r.Answered && r.EndCause == CauseError }},
	} {
		r, err := ParseQueueValue(value(tc.change))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !reflect.DeepEqual(r.Unknown, tc.want) || !tc.check(r) {
			t.Errorf("%s: unknown %v, want %v; %+v", name, r.Unknown, tc.want, r)
		}
		line, err := r.Line()
		if err != nil {
			t.Fatal(err)
		}
		if back, err := ParseLine(line); err != nil || !reflect.DeepEqual(back.Unknown, tc.want) {
			t.Errorf("%s: read back: %v %v", name, back.Unknown, err)
		}
	}
}

// Only the fields a takeover can lose may be unknown; and a line of the store names only words of the set.
func TestAnUnknownWhereItCannotBeIsRefused(t *testing.T) {
	for _, i := range []int{1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 14, 16, 17, 18, 19, 20, 21, 23} {
		if _, err := ParseQueueValue(value(map[int]string{i: "?"})); err == nil {
			t.Errorf("token %d may be unknown", i)
		}
	}
	r, _ := ParseQueueValue(value(nil))
	r.Unknown = []string{"<script>"}
	line, _ := r.Line()
	if _, err := ParseLine(line); err == nil {
		t.Error("a line with an unknown field of no name of the set was taken")
	}
	r.Unknown = []string{UnknownRing, UnknownRing}
	line, _ = r.Line()
	if _, err := ParseLine(line); err == nil {
		t.Error("a field that is unknown twice was taken")
	}
}

// The export says what is not known: a zero in a column would be read as a value.
func TestTheExportNamesWhatIsNotKnown(t *testing.T) {
	end := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	r := Record{ID: "000000000000000000000001", CallID: "c@x", StartTime: end, EndTime: end, Unknown: []string{UnknownAnswer, UnknownDuration}}
	var b strings.Builder
	w := NewCSV(&b)
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(b.String(), "\r\n")
	if !strings.HasSuffix(rows[0], ",node,unknown") || !strings.HasSuffix(rows[1], ",answer_time duration_seconds") {
		t.Errorf("%q", rows)
	}
}

// The clocks of two nodes: a duration that cannot be is not known, and is never a number.
func TestADurationThatCannotBeIsNotKnown(t *testing.T) {
	for name, tc := range map[string]struct {
		end  string
		want bool
	}{
		"the end is before the answer": {"1700000004", true},
		"the end is before the start":  {"1699990000", true},
		"two days, the longest call":   {"1700172805", false},
		"a call of weeks":              {"1702000000", false},
		"longer than ten years":        {"2015400000", true},
	} {
		r, err := ParseQueueValue(value(map[int]string{5: tc.end}))
		if err != nil {
			t.Fatal(err)
		}
		if got := !r.knows(UnknownDuration); got != tc.want || tc.want && r.DurationSeconds != 0 || !r.Answered || r.AnswerTime == nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
