// SPDX-License-Identifier: AGPL-3.0-only

package cdr

import (
	"bytes"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func hx(s string) string {
	if s == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

// queueValue builds a version 1 queue value the way the script writes it.
func queueValue(f map[string]string) string {
	def := map[string]string{
		"id": "0123456789abcdef01234567", "t0": "1766400000", "tr": "1766400002", "ta": "1766400005", "te": "1766400065",
		"status": "200", "reason": hx("OK"), "cause": "bye_caller", "dir": "outbound",
		"sip": "192.0.2.10", "sport": "5060", "sproto": "udp", "du": hx("sip:198.51.100.7:5060;transport=tls"),
		"in": hx("cad-1"), "out": hx("carrier-a"), "cid": hx("abc123@192.0.2.10"), "from": hx("+15551230001"), "pai": hx("+15551230002"),
		"to": hx("15551230003"), "oto": hx("5551230003"), "emk": "-", "rec": "0", "node": hx("node1"),
	}
	for k, v := range f {
		def[k] = v
	}
	order := []string{"id", "t0", "tr", "ta", "te", "status", "reason", "cause", "dir", "sip", "sport", "sproto", "du", "in", "out", "cid", "from", "pai", "to", "oto", "emk", "rec", "node"}
	parts := []string{"v1"}
	for _, k := range order {
		parts = append(parts, def[k])
	}
	return strings.Join(parts, " ")
}

func TestParseAnsweredCall(t *testing.T) {
	r, err := ParseQueueValue(queueValue(nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "0123456789abcdef01234567" || r.CallID != "abc123@192.0.2.10" || r.CallerNumber != "+15551230001" || r.CallerPAI != "+15551230002" ||
		r.CalledNumber != "15551230003" || r.CalledNumberOriginal != "5551230003" {
		t.Fatalf("identity fields: %+v", r)
	}
	if !r.Answered || r.Status != 200 || r.Reason != "OK" || r.Direction != DirOutbound || r.IngressTrunk != "cad-1" || r.EgressTrunk != "carrier-a" {
		t.Fatalf("result fields: %+v", r)
	}
	if r.Src != "192.0.2.10:5060" || r.SrcTransport != "udp" || r.Dst != "198.51.100.7:5060" || r.DstTransport != "tls" {
		t.Fatalf("addresses: %+v", r)
	}
	if r.DurationSeconds != 60 || r.TotalSeconds != 65 || r.PDDSeconds == nil || *r.PDDSeconds != 2 {
		t.Fatalf("times: dur %d total %d pdd %v", r.DurationSeconds, r.TotalSeconds, r.PDDSeconds)
	}
	if r.StartTime.Unix() != 1766400000 || r.EndTime.Unix() != 1766400065 || r.AnswerTime == nil || r.RingTime == nil || r.StartTime.Location().String() != "UTC" {
		t.Fatalf("instants: %+v", r)
	}
	if r.EndCause != CauseCallerHangup || r.Node != "node1" || r.Emergency || r.Recorded {
		t.Fatalf("cause: %+v", r)
	}
}

func TestParseFailedCalls(t *testing.T) {
	cases := []struct {
		name  string
		f     map[string]string
		cause string
		ans   bool
	}{
		{"cancelled", map[string]string{"cause": "cancel", "status": "487", "reason": hx("Request Terminated"), "ta": "-", "te": "1766400010"}, CauseCancelled, false},
		{"busy", map[string]string{"cause": "failed", "status": "486", "reason": hx("Busy Here"), "ta": "-", "te": "1766400010"}, CauseBusy, false},
		{"no answer", map[string]string{"cause": "failed", "status": "408", "reason": hx("Request Timeout"), "ta": "-", "te": "1766400040"}, CauseNoAnswer, false},
		{"rejected", map[string]string{"cause": "failed", "status": "603", "reason": hx("Decline"), "ta": "-", "te": "1766400010"}, CauseRejected, false},
		{"refused", map[string]string{"cause": "refused", "status": "403", "reason": hx("Forbidden"), "ta": "-", "tr": "-", "te": "1766400000"}, CauseSBCRefused, false},
		{"media", map[string]string{"cause": "refused", "status": "503", "reason": hx("Media Unavailable"), "ta": "-", "tr": "-", "te": "1766400000"}, CauseMediaFailed, false},
		{"callee bye", map[string]string{"cause": "bye_callee"}, CauseCalleeHangup, true},
		{"preempted", map[string]string{"cause": "preempt"}, CausePreempted, true},
		{"forced", map[string]string{"cause": "sys", "te": "1766400100"}, CauseForced, true},
		{"length limit", map[string]string{"cause": "limit", "ta": "1766400005", "te": "1766403605"}, CauseMaxDuration, true},
	}
	for _, c := range cases {
		r, err := ParseQueueValue(queueValue(c.f))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if r.EndCause != c.cause || r.Answered != c.ans {
			t.Errorf("%s: cause %q answered %v, want %q %v", c.name, r.EndCause, r.Answered, c.cause, c.ans)
		}
		if !r.Answered && r.DurationSeconds != 0 {
			t.Errorf("%s: an unanswered call has a connected time of %d", c.name, r.DurationSeconds)
		}
	}
}

func TestParseEmergencyAndRecorded(t *testing.T) {
	r, err := ParseQueueValue(queueValue(map[string]string{"emk": "uri", "rec": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Emergency || r.EmergencyMarker != "uri" || !r.Recorded {
		t.Fatalf("%+v", r)
	}
	if _, err := ParseQueueValue(queueValue(map[string]string{"emk": "bogus"})); err == nil {
		t.Fatal("a marker outside the closed set was taken")
	}
}

// A header can hold anything: the value is parsed for the structure it has, and a field is never taken for structure.
func TestParseHostileFields(t *testing.T) {
	evil := "x\"},{\"id\":\"forged\"}\n\x00\x1b[31m=cmd|' /C calc'!A0 \u202e é"
	r, err := ParseQueueValue(queueValue(map[string]string{"from": hx(evil), "cid": hx(strings.Repeat("A", 300)), "reason": hx(evil), "node": hx(evil), "in": hx(evil)}))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{r.CallerNumber, r.Reason, r.Node, r.IngressTrunk} {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] > 0x7e {
				t.Fatalf("a byte outside printable ASCII survived: %q", s)
			}
		}
	}
	if len(r.CallID) > MaxCallID || len(r.CallerNumber) > MaxNumber {
		t.Fatalf("lengths: %d %d", len(r.CallID), len(r.CallerNumber))
	}
	line, err := r.Line()
	if err != nil || strings.Count(string(line), "\n") != 1 || !strings.HasSuffix(string(line), "\n") {
		t.Fatalf("a record is one line: %q %v", line, err)
	}
}

func TestParseRefusesMalformed(t *testing.T) {
	good := queueValue(nil)
	bad := []string{
		"", "v2 " + good[3:], good + " extra", strings.Join(strings.Fields(good)[:20], " "),
		queueValue(map[string]string{"id": "XYZ"}), queueValue(map[string]string{"id": "0123"}),
		queueValue(map[string]string{"t0": "abc"}), queueValue(map[string]string{"t0": "99"}), queueValue(map[string]string{"status": "99"}),
		queueValue(map[string]string{"status": "700"}), queueValue(map[string]string{"cause": "nonsense"}), queueValue(map[string]string{"dir": "sideways"}),
		queueValue(map[string]string{"from": "zz"}), queueValue(map[string]string{"rec": "2"}), queueValue(map[string]string{"sip": "not an ip"}),
		queueValue(map[string]string{"sport": "70000"}), queueValue(map[string]string{"sproto": "carrier-pigeon"}),
		strings.Repeat("a", MaxQueueValue+1),
	}
	for i, v := range bad {
		if _, err := ParseQueueValue(v); err == nil {
			t.Errorf("case %d was taken: %.80q", i, v)
		}
	}
}

func TestClockSkewIsClamped(t *testing.T) {
	r, err := ParseQueueValue(queueValue(map[string]string{"te": "1766399000"}))
	if err != nil {
		t.Fatal(err)
	}
	if r.EndTime.Before(r.StartTime) || r.TotalSeconds < 0 || r.DurationSeconds < 0 {
		t.Fatalf("an end before the start: %+v", r)
	}
}

func TestDestinationParsing(t *testing.T) {
	for in, want := range map[string][3]string{
		"sip:198.51.100.7:5060;transport=tls": {"198.51.100.7:5060", "tls", ""},
		"sip:[2001:db8::7]:5061":              {"[2001:db8::7]:5061", "udp", ""},
		"sip:198.51.100.7":                    {"198.51.100.7:5060", "udp", ""},
		"sips:198.51.100.7":                   {"198.51.100.7:5061", "tls", ""},
		"sip:user@host.example;transport=tcp": {"host.example:5060", "tcp", ""},
		"garbage":                             {"", "", ""},
	} {
		addr, proto := destination(in)
		if addr != want[0] || proto != want[1] {
			t.Errorf("%q: got %q %q, want %q %q", in, addr, proto, want[0], want[1])
		}
	}
}

// A call refused before it was routed, from a source that is not a trunk, has no direction to tell: "unknown" is in the closed set everywhere it is checked.
func TestTheUnknownDirectionIsInTheSet(t *testing.T) {
	r, err := ParseQueueValue(queueValue(map[string]string{"dir": "unknown", "in": "-", "out": "-"}))
	if err != nil || r.Direction != DirUnknown {
		t.Fatalf("%+v %v", r, err)
	}
	if !in(DirUnknown, Directions()) {
		t.Fatal("not in the set")
	}
	if _, err := ParseFilter(url.Values{"direction": {"unknown"}}); err != nil {
		t.Fatal(err)
	}
	rec := r
	rec.SrcTransport, rec.Src = "udp", "192.0.2.1:5060"
	if _, err := validPeer(rec, "node2", rec.EndTime); err != nil {
		t.Fatalf("a record of the peer: %v", err)
	}
	var b bytes.Buffer
	w := NewCSV(&b)
	_ = w.Header()
	_ = w.Write(r)
	if err := w.Flush(); err != nil || !strings.Contains(b.String(), ",unknown,") {
		t.Fatalf("%v %q", err, b.String())
	}
}
