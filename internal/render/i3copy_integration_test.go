// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The copies of the SIP of an emergency call that the signalling service sends to the logging service (docs/I3-LOGGING.md).

type i3Got struct {
	Failed, ID string
	Bad        int
	Copies     []struct{ Dir, Kind, Cause, CallID, IncidentID, Peer, SIPCallID, SIP string }
}

const i3Second = "10.219.0.9"

var i3CSeq = regexp.MustCompile(`(?m)^CSeq: *\d+ +([A-Z]+)`)

func i3Call(t *testing.T, s *sbc, name string) i3Got {
	t.Helper()
	got := s.probe("i3-call:" + name)
	var r i3Got
	if err := json.Unmarshal([]byte(got), &r); err != nil {
		t.Fatalf("%s: %q", name, got)
	}
	if r.Failed != "" || r.Bad != 0 {
		t.Fatalf("%s: the call: %q, %d copies that do not decode", name, r.Failed, r.Bad)
	}
	return r
}

// kinds is what was copied, as "incoming INVITE", "outgoing 200 BYE".
func (r i3Got) kinds() []string {
	var out []string
	for _, c := range r.Copies {
		if c.Kind != "" { // a mark of the call, not a message
			out = append(out, c.Kind)
			continue
		}
		first, _, _ := strings.Cut(c.SIP, "\r\n")
		f := strings.Fields(first)
		kind := f[0]
		if kind == "SIP/2.0" {
			m := i3CSeq.FindStringSubmatch(c.SIP)
			kind = f[1] + " " + m[1]
		}
		out = append(out, c.Dir+" "+kind)
	}
	return out
}

func TestEveryMessageOfAnEmergencyCallIsCopiedToTheLoggingService(t *testing.T) {
	s := startI3(t)
	for _, name := range []string{"emergency", "test", "large"} {
		r := i3Call(t, s, name)
		kinds := r.kinds()
		for _, want := range []string{
			"incoming INVITE", "outgoing INVITE", "incoming 180 INVITE", "outgoing 180 INVITE", "incoming 200 INVITE", "outgoing 200 INVITE",
			"incoming ACK", "outgoing ACK", "incoming BYE", "outgoing BYE", "incoming 200 BYE", "outgoing 200 BYE",
		} {
			if !slices.Contains(kinds, want) {
				t.Errorf("%s: no copy of %s in %q", name, want, kinds)
			}
		}
		var callID, incident string
		for i, c := range r.Copies {
			if callID == "" {
				callID, incident = c.CallID, c.IncidentID
			}
			if c.CallID != callID || c.IncidentID != incident || c.SIPCallID != r.ID || !strings.HasSuffix(c.CallID, ":"+i3Element) {
				t.Errorf("%s: copy %d is filed under %q %q %q", name, i, c.CallID, c.IncidentID, c.SIPCallID)
			}
			if c.Peer == "" || strings.HasPrefix(c.Peer, "127.") {
				t.Errorf("%s: copy %d names the other element %q", name, i, c.Peer)
			}
			first, _, _ := strings.Cut(c.SIP, "\r\n")
			// what goes out carries the identifiers made; what came in is as it came
			if strings.HasPrefix(first, "INVITE ") {
				if has := strings.Contains(c.SIP, callID); has != (c.Dir == "outgoing") {
					t.Errorf("%s: the %s INVITE has the identifier: %v", name, c.Dir, has)
				}
				if !strings.Contains(c.SIP, "\r\n\r\nv=0\r\n") {
					t.Errorf("%s: the %s INVITE is without its body", name, c.Dir)
				}
				if name == "large" && !strings.Contains(c.SIP, strings.Repeat("c", 3000)) {
					t.Errorf("%s: the %s INVITE is cut: %d bytes", name, c.Dir, len(c.SIP))
				}
			}
		}
	}
	if r := i3Call(t, s, "plain"); len(r.Copies) != 0 {
		t.Errorf("a call that is not an emergency call was copied: %q", r.kinds())
	}
}

// A capture feed shares the sending module and the event routes: each still gets its own copies.
func TestI3CopiesBesideACaptureFeed(t *testing.T) {
	s := startI3(t, func(c *config.Config) {
		// nothing listens there: what is asserted is the logging service's copies, and that the feed's were made
		c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "ops", Type: config.CaptureTypeHEP, Address: "192.0.2.9:9060",
			Transport: config.CaptureUDP, InsecurePlaintext: true, SIP: true}}}
	})
	r := i3Call(t, s, "emergency")
	for _, want := range []string{"incoming INVITE", "outgoing INVITE", "outgoing 200 INVITE", "incoming BYE", "outgoing 200 BYE"} {
		if !slices.Contains(r.kinds(), want) {
			t.Errorf("no copy of %s in %q", want, r.kinds())
		}
	}
	for _, c := range r.Copies {
		if c.SIPCallID != r.ID || !strings.HasPrefix(c.CallID, "urn:emergency:uid:callid:") {
			t.Errorf("a copy that is not the service's own: %q %q", c.CallID, c.SIPCallID)
		}
	}
	if out := s.kamcmd("htable.dump", "stats"); !strings.Contains(out, "cap_ops_offered") {
		t.Errorf("the feed was offered nothing:\n%s", out)
	}
}

// Whoever knows the Call-ID of an emergency call must not fill its record, or file messages into it.
func TestOthersCannotFillOrForgeTheRecordOfAnEmergencyCall(t *testing.T) {
	s := startI3(t)
	marked := func(r i3Got, name string) (n int) {
		for _, c := range r.Copies {
			if strings.Contains(c.SIP, "X-Probe: "+name) {
				n++
			}
		}
		return n
	}
	bye := func(r i3Got, name string) {
		t.Helper()
		for _, want := range []string{"incoming BYE", "outgoing BYE", "outgoing 200 BYE"} {
			if !slices.Contains(r.kinds(), want) {
				t.Errorf("%s: the call's own %s is missing from its record", name, want)
			}
		}
	}

	r := i3Call(t, s, "flood")
	// 200 sent in one burst: at most 50 a second each way are filed (a burst can straddle two seconds)
	in, out := 0, 0
	for _, c := range r.Copies {
		if strings.HasPrefix(c.SIP, "OPTIONS ") && c.Dir == "incoming" {
			in++
		}
		if strings.HasPrefix(c.SIP, "OPTIONS ") && c.Dir == "outgoing" {
			out++
		}
	}
	if in == 0 || in > 100 || out > 100 {
		t.Errorf("flood: %d received and %d sent copies of 200 messages", in, out)
	}
	bye(r, "flood")
	if got := s.kamcmd("htable.get", "stats", "i3_dropped"); !regexp.MustCompile(`value:\s+[1-9]`).MatchString(got) {
		t.Errorf("flood: nothing was counted as not copied: %s", got)
	}

	r = i3Call(t, s, "forged")
	if a, b := marked(r, "forged-address"), marked(r, "forged-tag"); a != 0 || b != 0 {
		t.Errorf("forged: %d from another address and %d with another tag are in the record", a, b)
	}
	bye(r, "forged")

	r = i3Call(t, s, "second")
	if n := marked(r, "second"); n != 0 {
		t.Errorf("second: %d copies of another call's messages are in the record", n)
	}
	ids := map[string]bool{}
	for _, c := range r.Copies {
		// the refused attempt is a call of its own: the query made for it is filed under its own identifiers
		if !strings.HasPrefix(c.Kind, "Lost") {
			ids[c.CallID] = true
		}
	}
	if len(ids) != 1 {
		t.Errorf("second: the record has the identifiers of %d calls", len(ids))
	}
	bye(r, "second")

	// an entry is as small as it can be: its name does not grow with the Call-ID
	dump := s.kamcmd("htable.dump", "i3call")
	if strings.Contains(dump, "@probe") && regexp.MustCompile(`name:\s*\S*@probe`).MatchString(dump) {
		t.Errorf("an entry is named by the Call-ID itself:\n%s", dump)
	}
}

// The SBC takes messages from every address a trunk is configured to send from, so the record has them too (a PSAP that answers from its second node).
func TestAnAnswerFromATrunksOtherAddressIsInTheRecord(t *testing.T) {
	s := startI3(t, func(c *config.Config) {
		// (not the first trunk: in this container the caller has its address, which is what lets it mark an emergency call)
		for i := range c.Trunks[1:] {
			c.Trunks[1+i].Sources = []string{i3Second}
		}
	})
	if out, err := run(30*time.Second, "", nil, "docker", "exec", "--privileged", s.name, "ip", "addr", "add", i3Second+"/32", "dev", "lo"); err != nil {
		t.Fatalf("a second address: %v\n%s", err, out)
	}
	r := i3Call(t, s, "secondsource")
	found := false
	for _, c := range r.Copies {
		if c.Dir == "incoming" && strings.HasPrefix(c.SIP, "SIP/2.0 200 ") && strings.HasPrefix(c.Peer, i3Second+":") {
			found = true
		}
	}
	if !found {
		t.Errorf("no copy of the answer from the trunk's other address: %q", r.kinds())
	}
}

// One CallStart and one CallEnd a call, whether it was answered and hung up, the trunk refused it or the caller gave up.
func TestACallHasOneStartAndOneEndInTheRecord(t *testing.T) {
	s := startI3(t)
	for _, name := range []string{"emergency", "test", "busy", "cancel"} {
		r := i3Call(t, s, name)
		starts, ends := 0, 0
		ids := map[string]bool{}
		for _, c := range r.Copies {
			switch c.Kind {
			case "start":
				starts++
			case "end":
				ends++
			default:
				continue
			}
			ids[c.CallID+" "+c.IncidentID+" "+c.SIPCallID] = true
			if c.Peer == "" || c.SIPCallID != r.ID {
				t.Errorf("%s: the %s names %q of %q", name, c.Kind, c.Peer, c.SIPCallID)
			}
		}
		if starts != 1 || ends != 1 || len(ids) != 1 {
			t.Errorf("%s: %d starts, %d ends, %d calls in %q", name, starts, ends, len(ids), r.kinds())
		}
	}
}

// i3Marks counts the starts and ends of the record.
func i3Marks(r i3Got) (starts, ends int) {
	for _, c := range r.Copies {
		switch c.Kind {
		case "start":
			starts++
		case "end":
			ends++
		}
	}
	return starts, ends
}

// A call the SBC refuses after it admitted it (its media relay is down) has no dialog to end, and its record still ends.
func TestARefusedCallHasItsEndInTheRecord(t *testing.T) {
	s := startI3(t)
	if out, err := s.exec("sh", "-c", "for p in /proc/[0-9]*; do grep -qx rtpengine $p/comm 2>/dev/null && kill ${p#/proc/}; done; sleep 1"); err != nil {
		t.Fatalf("stopping the media relay: %v\n%s", err, out)
	}
	r := i3Call(t, s, "refused")
	if starts, ends := i3Marks(r); starts != 1 || ends != 1 {
		t.Errorf("%d starts, %d ends in %q", starts, ends, r.kinds())
	}
}

// A call the SBC ends itself has one end, though the caller then hangs up too.
func TestACallTheSBCEndsHasOneEndInTheRecord(t *testing.T) {
	s := startI3(t)
	ended := make(chan error, 1)
	go func() { // as an operator does (kamcmd dlg.end_dlg), once the call is up
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
			out := s.kamcmd("dlg.list")
			h, id := i3HEntry.FindStringSubmatch(out), i3HID.FindStringSubmatch(out)
			if h == nil || id == nil || !strings.Contains(out, "state: 4") {
				continue
			}
			s.kamcmd("dlg.end_dlg", h[1], id[1])
			ended <- nil
			return
		}
		ended <- errors.New("no call to end")
	}()
	r := i3Call(t, s, "held")
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if starts, ends := i3Marks(r); starts != 1 || ends != 1 {
		t.Errorf("%d starts, %d ends in %q", starts, ends, r.kinds())
	}
}

var (
	i3HEntry = regexp.MustCompile(`h_entry:\s*(\d+)`)
	i3HID    = regexp.MustCompile(`h_id:\s*(\d+)`)
)

// A retry after a refusal has the same Call-ID and, behind an element that names the call, the same identifier: each attempt has its start and its end.
func TestARetriedCallHasItsOwnEndInTheRecord(t *testing.T) {
	s := startI3(t)
	r := i3Call(t, s, "retry")
	if starts, ends := i3Marks(r); starts != 2 || ends != 2 {
		t.Errorf("%d starts, %d ends in %q", starts, ends, r.kinds())
	}
}

// The record says where a call was sent and why (Route): once for each address it went to, naming the URI it was sent to there.
func TestTheRecordSaysWhereACallWasSent(t *testing.T) {
	s := startI3(t, func(c *config.Config) {
		c.Trunks[1].Alternates = []config.Alternate{{Host: c.Listen.Address, Port: 5083}}
	})
	for _, c := range []struct {
		name   string
		causes []string
	}{
		{"emergency", []string{"lost"}},
		{"nolocation", []string{"default"}},
		{"failover", []string{"lost", "failover"}},
		{"plain", nil},
	} {
		r := i3Call(t, s, c.name)
		var causes, sent, routed []string
		for _, m := range r.Copies {
			switch {
			case m.Kind == "route":
				causes = append(causes, m.Cause)
				routed = append(routed, m.Peer)
				if m.Dir != "outgoing" || !strings.HasPrefix(m.SIP, "sip:") && !strings.HasPrefix(m.SIP, "urn:") || strings.ContainsAny(m.SIP, " \r\n") {
					t.Errorf("%s: a route %q to %q", c.name, m.Dir, m.SIP)
				}
			case m.Kind == "" && m.Dir == "outgoing" && strings.HasPrefix(m.SIP, "INVITE "):
				if !slices.Contains(sent, m.Peer) {
					sent = append(sent, m.Peer)
				}
			}
		}
		if !slices.Equal(causes, c.causes) || !slices.Equal(routed, sent) {
			t.Errorf("%s: routes %q to %q, the INVITE went to %q", c.name, causes, routed, sent)
		}
	}
}

// The query that routed a call by location, and its answer, are in the record of the call.
func TestTheLoSTQueryOfACallIsInTheRecord(t *testing.T) {
	s := startI3(t)
	r := i3Call(t, s, "emergency")
	var call string
	found := map[string]string{}
	for _, c := range r.Copies {
		switch c.Kind {
		case "start":
			call = c.CallID
		case "LostQueryLogEvent", "LostResponseLogEvent":
			if _, twice := found[c.Kind]; twice {
				t.Errorf("two of %s", c.Kind)
			}
			found[c.Kind] = c.CallID
			if c.SIPCallID != r.ID || c.Peer == "" || !strings.Contains(c.SIP, "findService") {
				t.Errorf("%s: %q %q %s", c.Kind, c.SIPCallID, c.Peer, c.SIP)
			}
		}
	}
	if call == "" || found["LostQueryLogEvent"] != call || found["LostResponseLogEvent"] != call {
		t.Errorf("the call %q has %v in %q", call, found, r.kinds())
	}
}

// The cause says what decided: the move to the default trunk is "overflow", whether the chosen trunk was full or failed; and nothing is added to the record of
// a call that has ended, though its Call-ID and tag are used again.
func TestTheRouteOfACallThatMovesOrEnds(t *testing.T) {
	s := startI3(t, func(c *config.Config) { c.Trunks[1].MaxCalls = 1 })
	for _, c := range []struct {
		name   string
		causes []string
	}{
		{"reuse", []string{"lost"}},
		{"moved", []string{"lost", "overflow"}},
		{"full", []string{"overflow"}},
	} {
		r := i3Call(t, s, c.name)
		var causes []string
		for _, m := range r.Copies {
			if m.Kind == "route" && m.SIPCallID == r.ID {
				causes = append(causes, m.Cause)
			}
		}
		if !slices.Equal(causes, c.causes) {
			t.Errorf("%s: routes %q, want %q, in %q", c.name, causes, c.causes, r.kinds())
		}
	}
}
