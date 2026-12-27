// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// A session without a call record that carries audio is audio that would be lost, whatever the count of calls and the standby say.
func TestLeftoverSessionsAreAudioAtRisk(t *testing.T) {
	const sos = relay.ConfirmReleaseEmergency
	active := NodeStatus{Role: "active"}
	standby := NodeStatus{Role: "standby"}
	for name, c := range map[string]struct {
		loss   AudioLoss
		pair   bool
		node   NodeStatus
		left   relay.Leftovers
		phrase string
		says   string
	}{
		"none":                        {AudioLoss{}, false, NodeStatus{}, relay.Leftovers{}, "", ""},
		"one, no calls":               {AudioLoss{}, false, NodeStatus{}, relay.Leftovers{Sessions: 1}, "1 CALL LOSES ITS AUDIO", "without a call record"},
		"with calls":                  {allOf(3), false, NodeStatus{}, relay.Leftovers{Sessions: 2}, "5 CALLS LOSE THEIR AUDIO", "2 of them"},
		"a 911 one":                   {AudioLoss{}, false, NodeStatus{}, relay.Leftovers{Sessions: 1, Emergency: 1}, sos, "1 of them emergency"},
		"a 911 one beside calls":      {allOf(3), false, NodeStatus{}, relay.Leftovers{Sessions: 1, Emergency: 1}, sos, "4 calls"},
		"911, calls not counted":      {allOf(-1), false, NodeStatus{}, relay.Leftovers{Sessions: 1, Emergency: 1}, sos, "911"},
		"relay not answering":         {AudioLoss{}, false, NodeStatus{}, relay.Leftovers{Sessions: -1}, "CALLS MAY LOSE THEIR AUDIO", "not known"},
		"not answering, but saw 911":  {AudioLoss{}, false, NodeStatus{}, relay.Leftovers{Sessions: -1, Emergency: 1}, sos, "911"},
		"the standby":                 {AudioLoss{}, true, standby, relay.Leftovers{Sessions: 1, Emergency: 1}, "", ""},
		"a hand-over that is as good": {AudioLoss{}, true, active, relay.Leftovers{Sessions: 1}, "1 CALL LOSES ITS AUDIO", "without a call record"},
		"the standby lacks two":       {AudioLoss{Calls: 2, Emergency: 0}, true, active, relay.Leftovers{Sessions: 1}, "3 CALLS LOSE THEIR AUDIO", "not known"},
	} {
		got := c.loss.WithLeftovers(c.pair, c.node, c.left)
		if got.Phrase() != c.phrase || !strings.Contains(got.String(), c.says) && c.says != "" {
			t.Errorf("%s: %q %q", name, got.Phrase(), got)
		}
		if strings.Contains(got.String(), "none of them emergency") && c.left != (relay.Leftovers{}) && c.phrase != "" {
			t.Errorf("%s: no mark does not say that it is no 911 call: %s", name, got)
		}
		if !got.Confirmed(got.Phrase()) {
			t.Errorf("%s: its own phrase is refused", name)
		}
		if c.phrase != "" && !strings.Contains(got.Refusal(), `confirm with "`+c.phrase+`"`) {
			t.Errorf("%s: %s", name, got.Refusal())
		}
		if c.phrase == sos {
			for _, said := range []string{"", "4 CALLS LOSE THEIR AUDIO", "1 CALL LOSES ITS AUDIO", "CALLS MAY LOSE THEIR AUDIO", relay.ConfirmRelease} {
				if got.Confirmed(said) {
					t.Errorf("%s: a 911 session is confirmed with %q", name, said)
				}
			}
		} else if got.Confirmed(sos) && c.phrase != "" {
			t.Errorf("%s: the 911 phrase confirms no 911", name)
		}
	}
	for said, want := range map[string]bool{sos: true, "3 CALLS LOSE THEIR AUDIO": true, "hunter2": false, relay.ConfirmRelease: false, "": false} {
		if IsAudioPhrase(said) != want {
			t.Error(said)
		}
	}
}
