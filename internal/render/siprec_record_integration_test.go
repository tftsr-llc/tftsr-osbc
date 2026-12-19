// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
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
					t.Fatalf("listed %q from a table that should not exist", ids)
				}
			} else if err != nil || len(ids) != tc.want {
				t.Fatalf("listed %q, %v, want %d", ids, err, tc.want)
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
