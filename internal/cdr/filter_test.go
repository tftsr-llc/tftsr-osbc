// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseFilter(t *testing.T) {
	f, err := ParseFilter(url.Values{"from": {"2026-12-20T00:00:00Z"}, "to": {"2026-12-21T00:00:00Z"}, "number": {"+1555"}, "match": {"prefix"}, "direction": {"inbound"},
		"end_cause": {"busy"}, "trunk": {"carrier-a"}, "emergency": {"true"}, "result": {"failed"}, "call_id": {"abc@host"}})
	if err != nil {
		t.Fatal(err)
	}
	if !f.Prefix || f.Number != "+1555" || f.Direction != DirInbound || f.EndCause != CauseBusy || f.Trunk != "carrier-a" || f.Emergency == nil || !*f.Emergency || f.Result != "failed" || f.CallID != "abc@host" {
		t.Fatalf("%+v", f)
	}
	for name, v := range map[string]url.Values{
		"time":      {"from": {"yesterday"}},
		"order":     {"from": {"2026-12-21T00:00:00Z"}, "to": {"2026-12-20T00:00:00Z"}},
		"number":    {"number": {"55 5; DROP"}},
		"long":      {"number": {strings.Repeat("1", 33)}},
		"match":     {"match": {"regex"}},
		"direction": {"direction": {"up"}},
		"cause":     {"end_cause": {"angry"}},
		"emergency": {"emergency": {"maybe"}},
		"result":    {"result": {"half"}},
		"call id":   {"call_id": {"a b"}},
		"trunk":     {"trunk": {"a\nb"}},
		"unknown":   {"surprise": {"1"}},
		"twice":     {"number": {"1", "2"}},
	} {
		if _, err := ParseFilter(v); err == nil {
			t.Errorf("%s: a filter was taken", name)
		}
	}
	// the paging parameters belong to the route, not to the filter
	if _, err := ParseFilterAllowing(url.Values{"limit": {"5"}, "cursor": {"x"}}, "limit", "cursor"); err != nil {
		t.Fatal(err)
	}
}

func TestCSVProtectsCells(t *testing.T) {
	var b bytes.Buffer
	w := NewCSV(&b)
	r := rec(1, func(r *Record) {
		r.CallerNumber = "=HYPERLINK(1)"
		r.CalledNumber = "+1555"
		r.Reason = "@SUM(1)"
		r.CallerPAI = "-2+3"
		r.Node = "a,b\"c\nd"
	})
	if err := w.Write(r); err != nil {
		t.Fatal(err)
	}
	_ = w.Flush()
	out := b.String()
	lines := strings.Split(strings.TrimRight(out, "\r\n"), "\r\n")
	if len(lines) < 2 {
		t.Fatalf("%q", out)
	}
	if !strings.HasPrefix(lines[0], "id,call_id,") {
		t.Fatalf("header: %q", lines[0])
	}
	for _, bad := range []string{",=HYPERLINK", ",+1555", ",@SUM", ",-2+3"} {
		if strings.Contains(out, bad) {
			t.Errorf("a cell starts with a formula character: %q in %q", bad, out)
		}
	}
	for _, want := range []string{"'=HYPERLINK(1)", "'+1555", "'@SUM(1)", "'-2+3"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	// a record is one CSV row: the embedded newline is inside quotes
	if strings.Count(out, "\r\n") < 2 {
		t.Fatalf("%q", out)
	}
}

func TestRecordMatchIgnoresCaseOfTrunkNot(t *testing.T) {
	f := Filter{Trunk: "carrier-a"}
	if !f.Match(rec(1)) || f.Match(rec(1, func(r *Record) { r.EgressTrunk, r.IngressTrunk = "x", "y" })) {
		t.Fatal("trunk match")
	}
	if (Filter{From: t0.Add(time.Hour)}).Match(rec(1)) {
		t.Fatal("time")
	}
}
