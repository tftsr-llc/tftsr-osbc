// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/siprec"
)

func recordConfig(record bool, rule bool) func(*config.Config) {
	return func(c *config.Config) {
		c.SIPREC = &config.SIPREC{Servers: []string{"192.0.2.20:5060"}}
		if rule {
			c.Routing = []config.RoutingRule{{Name: "rec", Prefix: "1555", To: []string{c.Trunks[0].Name}, Record: record}}
		} else {
			c.Trunks[0].Record = record
		}
	}
}

// An answered call that a trunk or a routing rule records is listed for the recording service as long as it stands, by its Call-ID; one that nothing records is
// never listed.
func TestAnAnsweredCallThatARuleRecordsIsListedUntilItEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		record, rule bool
		want         int
	}{"a trunk": {true, false, 1}, "a rule": {true, true, 1}, "a trunk that does not": {false, false, 0}, "a rule that does not": {false, true, 0}} {
		t.Run(name, func(t *testing.T) {
			s := newSBC(t)
			ent := nenaLicense()
			ent.Features = append(ent.Features, license.FeatureSIPREC)
			s.ent = &ent
			s.boot(recordConfig(tc.record, tc.rule), nil, nil)
			result := s.probeAsync("hold-call")
			s.waitFor("established", 20*time.Second)
			ids, err := siprec.PendingCalls(s.rpc)
			if tc.want == 0 {
				// nothing records: the script has no table of marked calls at all
				if err == nil {
					t.Fatalf("listed %+v from a table that should not exist", ids)
				}
			} else if err != nil || len(ids) != tc.want {
				t.Fatalf("listed %+v, %v, want %d", ids, err, tc.want)
			}
			s.signal("continue")
			if got := result(); got != "OK" {
				t.Fatalf("%s", got)
			}
			if tc.want == 0 {
				return
			}
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
				if ids, _ := siprec.PendingCalls(s.rpc); len(ids) == 0 {
					return
				}
				if time.Now().After(end) {
					t.Fatal("the call ended but is still listed")
				}
			}
		})
	}
}

// The codecs of a call that is recorded are kept with the list of marked calls, and are on the other node of the pair, also when a re-INVITE changed
// them, and not
// when the re-INVITE was refused; they go when the call ends. A call that nothing records has none.
func TestTheCodecsOfARecordedCallAreOnTheOtherNode(t *testing.T) {
	a, b := startPairWith(t, func(c *config.Config) {
		recordConfig(true, false)(c)
		c.SIPREC.Servers = []string{"198.51.100.20:5060"}
	}, license.FeatureSIPREC)
	wait(t, 30*time.Second, "the nodes see each other", func() bool {
		return strings.Count(a.kamcmd("dmq.list_nodes"), "status: active") >= 2 && strings.Count(b.kamcmd("dmq.list_nodes"), "status: active") >= 2
	})
	const amr = "104 AMR-WB/16000 octet-align=1;mode-change-capability=2"
	result := a.probeAsync("hold-codec-call:PCMU,AMR-WB,opus,telephone-event:AMR-WB,telephone-event:G722!PCMU,opus")
	a.waitFor("established", 20*time.Second)
	var ids []siprec.Pending
	wait(t, 10*time.Second, "the other node has the call in its list", func() bool {
		ids, _ = siprec.PendingCalls(b.rpc)
		return len(ids) == 1
	})
	is := func(n *sbc, want siprec.CallCodecs) func() bool {
		return func() bool {
			got, err := siprec.CodecsOf(n.rpc, ids[0].CallID)
			if err != nil {
				t.Fatal(err)
			}
			return got == want
		}
	}
	first := siprec.CallCodecs{Caller: "0 PCMU/8000|" + amr + "|96 opus/48000/2|101 telephone-event/8000", Callee: amr + "|101 telephone-event/8000"}
	for name, n := range map[string]*sbc{"this": a, "the other": b} {
		got, _ := siprec.CodecsOf(n.rpc, ids[0].CallID)
		t.Logf("%s node: %+v", name, got)
		wait(t, 5*time.Second, name+" node has the codecs of both sides", is(n, first))
	}
	a.signal("continue")
	a.waitFor("refused", 20*time.Second)
	time.Sleep(500 * time.Millisecond)
	for name, n := range map[string]*sbc{"this": a, "the other": b} {
		if got, err := siprec.CodecsOf(n.rpc, ids[0].CallID); err != nil || got != first {
			t.Errorf("%s node: the codecs of a re-INVITE that was refused are kept: %+v %v", name, got, err)
		}
	}
	a.signal("again")
	a.waitFor("reinvited", 20*time.Second)
	wait(t, 5*time.Second, "the other node has the codecs of the re-INVITE", is(b, siprec.CallCodecs{Caller: "0 PCMU/8000", Callee: "0 PCMU/8000|96 opus/48000/2"}))
	a.signal("finish")
	if got := result(); !strings.Contains(got, "status=200") {
		t.Fatal(got)
	}
	for _, n := range []*sbc{a, b} {
		wait(t, 10*time.Second, "the codecs go with the call", is(n, siprec.CallCodecs{}))
	}
}
