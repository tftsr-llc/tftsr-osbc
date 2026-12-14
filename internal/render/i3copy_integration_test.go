// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The copies of the SIP of an emergency call that the signalling service sends to the logging service (docs/I3-LOGGING.md).

type i3Got struct {
	Failed, ID string
	Bad        int
	Copies     []struct{ Dir, CallID, IncidentID, Peer, SIPCallID, SIP string }
}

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
