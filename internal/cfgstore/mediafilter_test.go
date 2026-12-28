// SPDX-License-Identifier: AGPL-3.0-only

package cfgstore

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// closedCfg is netCfg whose trunk states where its audio comes from, by a host name.
func closedCfg(name string) config.Config {
	c := netCfg(5060)
	c.ProxySets = []config.ProxySet{{Name: "nodes", Elements: []config.ProxyElement{{Address: name, Protocols: []string{"rtp"}}}}}
	c.Trunks[0].MediaFromSIP, c.Trunks[0].ProxySets = true, []string{"nodes"}
	return c
}

func TestTheAddressesOfTheNamesAreThereBeforeTheRulesAreLoaded(t *testing.T) {
	a, st, f := newFirewallApplier(t)
	a.MediaFilter = func(context.Context) error { f.note("media-filter"); return nil }
	if err := a.Apply(netCfg(5060)); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(f.log, "media-filter") {
		t.Fatalf("nothing is closed: %v", f.log)
	}
	f.log = nil
	if err := a.Apply(closedCfg("one.carrier.example")); err != nil {
		t.Fatal(err)
	}
	restarts := st.restarts
	if got := strings.Join(f.log, ","); !strings.Contains(got, "media-filter,nft-load") {
		t.Fatalf("order %s", got)
	}
	// another name: the rules and the file of the names change, and nothing restarts
	f.log = nil
	if err := a.Apply(closedCfg("two.carrier.example")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.log, ","); !strings.HasSuffix(got, "media-filter,nft-load") || st.restarts != restarts {
		t.Fatalf("a change of the names of the filter: %s, %d restarts more", got, st.restarts-restarts)
	}
}

func TestAFailedMediaFilterDoesNotUndoTheConfiguration(t *testing.T) {
	a, _, f := newFirewallApplier(t)
	a.MediaFilter = func(context.Context) error { return context.DeadlineExceeded }
	if err := a.Apply(closedCfg("one.carrier.example")); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.log, "nft-load") {
		t.Fatalf("%v", f.log)
	}
}
