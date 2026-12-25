// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func preemptConfig(c *config.Config) {
	emergencyCfg(8, 200, "")(c)
	c.Trunks[0].MaxCalls, c.Trunks[0].Preemption = 3, true
	c.Routes = append(c.Routes, config.Route{Name: "emergency", Prefix: "9", Trunk: "carrier-a"})
}

// No call is ever ended for another: at a full trunk the regular call gets 503, and every emergency call with a strong marker (or to 911 from a trusted source) goes
// over the limit, nothing being cancelled or sent a BYE; the key preemption has no effect.
func TestAnEmergencyCallAtAFullTrunkGoesOverTheLimitAndEndsNothing(t *testing.T) {
	for name, preemption := range map[string]bool{"with the key preemption": true, "without it": false} {
		t.Run(name, func(t *testing.T) {
			s := startSBCConfig(t, func(c *config.Config) {
				preemptConfig(c)
				c.Trunks[0].Preemption = preemption
			}, nil)
			got := s.probe("preempt")
			for _, want := range []string{
				"D=503,trunk=false",
				"E:cancel=false", "eAtTrunk=true,e200=true",
				"F:byeTrunk=false", "fAtTrunk=true,noByeForA=true,noCancelForF=true,noByeForE=true",
				"G:byeTrunk=false,byeCaller=false,gAtTrunk=true,noEndForEmergency=true",
				"H:hAtTrunk=false,h200=false,noEnd=true", // the marker on a call to an ordinary number
				`W:first="SIP/2.0 503 Service Unavailable",wAtTrunk=false,noEnd=true`,
				"I:iAtTrunk=true,i200=true,noEnd=true",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("want %q in\n%s", want, got)
				}
			}
			for stat, want := range map[string]string{"cac_refused": "value: 1", "cac_refused_emergency": "value: 2", "cac_exceeded_emergency": "value: 4"} {
				if out := s.kamcmd("htable.get", "stats", stat); !strings.Contains(out, want) {
					t.Errorf("%s = %q, want %q", stat, out, want)
				}
			}
		})
	}
}
