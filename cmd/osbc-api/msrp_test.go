// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"slices"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/msrp"
)

// What the relay says of lists is believed only for the contexts the configuration gives it, once each: it cannot name alarms or labels of its own, and one it
// leaves out is one it does not hold.
func TestTheRelaysListsAreThoseOfTheConfiguration(t *testing.T) {
	urls := []string{"http://crl.example.com/a.crl"}
	c := config.Config{
		TLSContexts: []config.TLSContext{{Name: "relay", CRLURLs: urls}, {Name: "psap", CRLURLs: urls}, {Name: "plain"}, {Name: "sip", CRLURLs: urls}},
		MSRP:        &config.MSRP{TLSContext: "relay"},
		Trunks:      []config.Trunk{{Name: "a", MSRPTLSContext: "psap"}, {Name: "b", MSRPTLSContext: "plain"}},
	}
	said := []msrp.ListState{{Context: "psap", Loaded: true, NextUpdate: time.Unix(5, 0)}, {Context: "psap"}, {Context: "sip", Error: "x"}, {Context: "invented", Error: "y"}}
	got := configuredLists(c, said)
	want := []msrp.ListState{{Context: "relay"}, {Context: "psap", Loaded: true, NextUpdate: time.Unix(5, 0)}}
	if !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}
