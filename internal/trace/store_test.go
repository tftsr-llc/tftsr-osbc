// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func at(s int) time.Time { return time.Unix(1_800_000_000+int64(s), 0).UTC() }

func invite(call string) Copy {
	return Copy{Time: at(1), Out: false, From: "udp:192.0.2.1:5060", To: "udp:192.0.2.2:5060", CallID: call,
		Text: "INVITE sip:5551234@sbc SIP/2.0\r\nFrom: <sip:alice@x>;tag=1\r\nTo: <sip:5551234@sbc>\r\nCSeq: 1 INVITE\r\n\r\n"}
}

func TestAFilterIsChecked(t *testing.T) {
	for _, f := range []Filter{{Kind: "number", Value: "911"}, {Kind: "number", Value: "+13145551234"}, {Kind: "call_id", Value: "a84b4c76e66710@pc33"}, {Kind: "trunk", Value: "carrier-a"}} {
		f.Minutes = 10
		if err := f.Validate(); err != nil {
			t.Errorf("%+v: %v", f, err)
		}
	}
	for _, f := range []Filter{{}, {Kind: "all", Value: "x", Minutes: 1}, {Kind: "number", Value: "12", Minutes: 1}, {Kind: "number", Value: "1234567890123456", Minutes: 1},
		{Kind: "number", Value: "12a4", Minutes: 1}, {Kind: "number", Value: "911"}, {Kind: "number", Value: "911", Minutes: 61}, {Kind: "call_id", Value: "", Minutes: 1},
		{Kind: "call_id", Value: "a b", Minutes: 1}, {Kind: "call_id", Value: "a\x00", Minutes: 1}, {Kind: "call_id", Value: strings.Repeat("a", 257), Minutes: 1}, {Kind: "trunk", Value: "../x", Minutes: 1}} {
		if f.Validate() == nil {
			t.Errorf("%+v was taken", f)
		}
	}
}

func TestTheStoreKeepsTheLadderOfEachCall(t *testing.T) {
	s := NewStore(DefaultLimits)
	s.Add(invite("a"))
	r := invite("a")
	r.Time, r.Out, r.From, r.To = at(2), true, r.To, r.From
	r.Text = "SIP/2.0 180 Ringing\r\nCSeq: 1 INVITE\r\n\r\n"
	s.Add(r)
	s.Add(invite("b"))
	calls := s.Calls()
	if len(calls) != 2 || calls[0].CallID != "a" || calls[0].Messages != 2 || calls[0].Caller != "alice" || calls[0].Called != "5551234" || calls[0].LastStatus != 180 {
		t.Fatalf("%+v", calls)
	}
	c, ok := s.Call(calls[0].ID)
	if !ok || len(c.Ladder) != 2 || c.Ladder[0].Summary != "INVITE" || c.Ladder[1].Summary != "180 Ringing (INVITE)" || !c.Ladder[1].Out || c.Ladder[1].To != "udp:192.0.2.1:5060" {
		t.Fatalf("%+v", c)
	}
	if _, ok := s.Call("nothing"); ok {
		t.Error("a call that is not there")
	}
}

// The number called is where the call goes (the Request-URI); To is what the caller wrote, and can be anything.
func TestTheNumberCalledIsThatOfTheRequest(t *testing.T) {
	for uri, want := range map[string]string{"sip:911@sbc": "911", "urn:service:sos": "urn:service:sos", "sip:sbc.example.net": "someone", "tel:+13145551234": "+13145551234"} {
		h := parseHead("INVITE " + uri + " SIP/2.0\nTo: <sip:someone@x>\n")
		if h.to != want {
			t.Errorf("%s: %q", uri, h.to)
		}
	}
}

func TestTheStoreKeepsNothingThatIsCutOut(t *testing.T) {
	s := NewStore(DefaultLimits)
	m := invite("a")
	m.Text = "INVITE sip:911@sbc SIP/2.0\r\nContent-Type: application/pidf+xml\r\n\r\nSECRETPLACE"
	s.Add(m)
	if strings.Contains(fmt.Sprintf("%+v", s.calls["a"]), "SECRETPLACE") {
		t.Error("the location is in the store")
	}
}

func TestTheStoreIsBounded(t *testing.T) {
	s := NewStore(Limits{Calls: 2, Messages: 3, Message: 200, Bytes: 100000})
	for _, c := range []string{"a", "b", "c"} {
		s.Add(invite(c))
	}
	if st := s.Stats(); st.Calls != 2 || st.DroppedCalls != 1 {
		t.Errorf("calls: %+v", st)
	}
	for range 5 {
		s.Add(invite("a"))
	}
	if st := s.Stats(); st.DroppedMessages != 3 {
		t.Errorf("messages of a call: %+v", st)
	}
	long := invite("b")
	long.Text += strings.Repeat("x", 300)
	s.Add(long)
	if st := s.Stats(); st.DroppedLong != 1 {
		t.Errorf("a long message: %+v", st)
	}
	f := NewStore(Limits{Calls: 100, Messages: 100, Message: 1000, Bytes: 700})
	for i := range 50 {
		f.Add(invite(fmt.Sprint(i)))
	}
	if st := f.Stats(); st.Bytes > 700 || st.DroppedFull == 0 {
		t.Errorf("all: %+v", st)
	}
}

func TestACopyIsReadFromTheKeyOfTheQueue(t *testing.T) {
	c, err := ParseCopy("tk", "tk|1800000001.000250|in|udp:192.0.2.1:5060|tls:[2001:db8::1]:5061|a|b@c", "INVITE x SIP/2.0\r\n\r\n")
	if err != nil || c.CallID != "a|b@c" || c.Out || c.From != "udp:192.0.2.1:5060" || c.To != "tls:[2001:db8::1]:5061" || !c.Time.Equal(at(1).Add(250*time.Microsecond)) {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := ParseCopy("tk", "old|1800000001.1|in|udp:192.0.2.1:5060|udp:192.0.2.1:5060|a", "x"); !errors.Is(err, errOther) {
		t.Errorf("a copy of another trace: %v", err)
	}
	for _, k := range []string{"", "x|in|udp:1.1.1.1:1|udp:1.1.1.1:1|a", "1.1|up|udp:1.1.1.1:1|udp:1.1.1.1:1|a", "1.1|in|1.1.1.1|udp:1.1.1.1:1|a", "1.1|in|udp:1.1.1.1:1|udp:1.1.1.1:1", "1.1|in|udp:1.1.1.1:1|udp:1.1.1.1:1|",
		"1.1|in|udp:<b>:1|udp:1.1.1.1:1|a"} {
		if _, err := ParseCopy("tk", "tk|"+k, ""); err == nil {
			t.Errorf("%q was taken", k)
		}
	}
}

func TestTheCallerIsShownWithoutAPassword(t *testing.T) {
	if got := user("<sip:[2001:db8::1]:5060>"); strings.HasPrefix(got, "[2001") && got != "[2001:db8::1]" {
		t.Errorf("%q", got)
	}
	if got := user("<sip:alice:secret@example.net>"); got != "alice" {
		t.Errorf("%q", got)
	}
}
